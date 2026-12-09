import { execFileSync, spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { cli, compile } from './rehearsal.js';

const SOURCE = fileURLToPath(new URL('../fixtures/native/', import.meta.url));

export const DUAL_MODES = ['normal', 'takeover', 'takeover-legacy', 'gap', 'failback'];

function run(file, args, cwd) {
  return execFileSync(file, args, { cwd, encoding: 'utf8', timeout: 60000, maxBuffer: 2 * 1024 * 1024 });
}

export function compileDual(root) {
  // 同时编译 legacy.so / candidate.so 与普通单进程 rehearsal，保留旧演练用法。
  compile(root);
  run('gcc', [
    '-O0', '-Wall', '-Wextra', '-Werror',
    join(SOURCE, 'dual_worker.c'), '-ldl', '-o', join(root, 'dual-worker'),
  ], root);
}

function startWorker(root, role, rowsPath) {
  const child = spawn(join(root, 'dual-worker'), [role, rowsPath], {
    cwd: root,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const rl = createInterface({ input: child.stdout });
  const waiters = [];
  const stderrChunks = [];
  rl.on('line', line => {
    if (line.trim() === 'OK') {
      waiters.shift()?.resolve();
    }
  });
  child.stderr.on('data', chunk => stderrChunks.push(chunk.toString()));
  child.on('exit', code => {
    const error = code === 0 ? null : new Error(role + ' 工作进程退出码 ' + code + '\n' + stderrChunks.join(''));
    for (const waiter of waiters.splice(0)) {
      if (error) {
        waiter.reject(error);
      } else {
        waiter.resolve();
      }
    }
  });
  return {
    send(command) {
      return new Promise((resolve, reject) => {
        waiters.push({ resolve, reject });
        child.stdin.write(command + '\n', error => {
          if (error) {
            const index = waiters.findIndex(item => item.resolve === resolve);
            if (index >= 0) {
              waiters.splice(index, 1);
            }
            reject(error);
          }
        });
      });
    },
    async close() {
      child.stdin.end();
      await new Promise((resolve, reject) => {
        child.once('exit', code => {
          if (code === 0) {
            resolve();
          } else {
            reject(new Error(role + ' 工作进程退出码 ' + code + '\n' + stderrChunks.join('')));
          }
        });
      });
    },
  };
}

async function collectDual(root, mode, runId) {
  if (!DUAL_MODES.includes(mode)) {
    throw new Error('未知双进程演练模式：' + mode);
  }
  const source = await mkdir(join(root, runId + '-dual-markers'), { recursive: true });
  const policy = JSON.parse(await readFile(join(SOURCE, 'dual-policy.json'), 'utf8'));
  for (const alias of ['legacy', 'candidate']) {
    await writeFile(join(source, alias + '.so'), await readFile(join(root, alias + '.so')));
  }

  const primaryRows = join(source, 'primary.rows');
  const backupRows = join(source, 'backup.rows');
  const primary = startWorker(root, 'primary', primaryRows);
  const backup = startWorker(root, 'backup', backupRows);
  const workers = { primary, backup };
  const rowFiles = { primary: primaryRows, backup: backupRows };
  const seen = new Map();
  const rows = [];

  async function step(workerName, command) {
    const worker = workers[workerName];
    const path = rowFiles[workerName];
    await worker.send(command);
    const text = await readFile(path, 'utf8');
    const lines = text.split('\n').filter(line => line.length > 0);
    const prior = seen.get(path) ?? 0;
    for (const line of lines.slice(prior)) {
      rows.push(line);
    }
    seen.set(path, lines.length);
  }

  // 两个真实工作进程都先打开；备进程在所有场景中都做一次同符号预热。
  await step('primary', 'OPEN');
  await step('backup', 'OPEN');
  await step('backup', 'WARM legacy warmup warm-1 warm-map-1');

  if (mode === 'normal') {
    // 正常分工：主进程办理全部业务，备进程只有预热，从未接到业务职责。
    await step('primary', 'SERVE REQ-N1 negotiate neg-n1 legacy map-neg-n1');
    await step('primary', 'SERVE REQ-N1 seal seal-n1 candidate map-seal-n1');
    await step('primary', 'SERVE REQ-N2 negotiate neg-n2 legacy map-neg-n2');
    await step('primary', 'SERVE REQ-N2 seal seal-n2 candidate map-seal-n2');
  } else if (mode === 'takeover' || mode === 'takeover-legacy' || mode === 'gap') {
    // 真实切换：REQ-T1 尚未提交的 seal 阶段由主进程交出、备进程继续；
    // 主进程恢复后独立承接 REQ-T2。takeover-legacy 让接管段仍走旧提供方，
    // 与 takeover（候选提供方）保持相同角色标签和记录规模，只换真实密码路径。
    const backupAlias = mode === 'takeover-legacy' ? 'legacy' : 'candidate';
    await step('primary', 'SERVE REQ-T1 negotiate neg-t1 legacy map-neg-t1');
    await step('backup', 'HANDOFF REQ-T1 seal neg-t1 seal-t1-b failover primary backup');
    const loss = mode === 'gap' ? ' loss' : '';
    await step('backup', `SERVE REQ-T1 seal seal-t1-b ${backupAlias} map-seal-t1-b${loss}`);
    await step('primary', 'SERVE REQ-T2 negotiate neg-t2 legacy map-neg-t2');
    await step('primary', 'SERVE REQ-T2 seal seal-t2-p candidate map-seal-t2-p');
  } else if (mode === 'failback') {
    // 完整切换—倒回弧线：REQ-F1 由备进程接管完成；主进程恢复办理 REQ-F2；
    // 倒回时 REQ-F3 的 seal 先在备进程开始（探针迟到），交接给主进程后
    // 主进程产出自己的业务探针，随后备进程的迟到观察才到达。
    await step('primary', 'SERVE REQ-F1 negotiate neg-f1 legacy map-neg-f1');
    await step('backup', 'HANDOFF REQ-F1 seal neg-f1 seal-f1-b failover primary backup');
    await step('backup', 'SERVE REQ-F1 seal seal-f1-b candidate map-seal-f1-b');
    await step('primary', 'SERVE REQ-F2 negotiate neg-f2 legacy map-neg-f2');
    await step('primary', 'SERVE REQ-F2 seal seal-f2-p candidate map-seal-f2-p');
    await step('backup', 'BEGIN REQ-F3 seal seal-f3-b candidate map-seal-f3-b');
    await step('primary', 'HANDOFF REQ-F3 seal seal-f3-b seal-f3-p failback backup primary');
    await step('primary', 'SERVE REQ-F3 seal seal-f3-p candidate map-seal-f3-p');
    await step('backup', 'CALL-PENDING');
    await step('backup', 'END-PENDING');
  }

  await step('primary', 'CLOSE');
  await step('backup', 'CLOSE');
  await Promise.all([primary.close(), backup.close()]);

  const markersText = ['CIPHER-MARKERS\t1', ...rows, `COMPLETE\t${rows.length}`].join('\n') + '\n';
  const markers = join(source, 'markers.tsv');
  await writeFile(markers, markersText);
  const session = join(source, 'session.json');
  await writeFile(session, JSON.stringify({
    schema: 1,
    run: runId,
    markers: 'markers.tsv',
    images: ['legacy', 'candidate'].map(alias => ({ alias, role: alias, path: alias + '.so' })),
    policy,
  }, null, 2) + '\n');
  return { session, source, markers, events: rows.length };
}

export async function prepareDual(root, mode, runId = 'dual-' + mode) {
  const input = await collectDual(root, mode, runId);
  const assembled = cli('assemble', input.session, join(root, runId + '-dual-bundle'));
  return { ...input, ...assembled };
}
