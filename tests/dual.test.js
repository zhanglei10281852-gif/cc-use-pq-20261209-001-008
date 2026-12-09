import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AuditPolicy } from '../src/audit/policy.js';
import { Coverage } from '../src/audit/coverage.js';
import { compareReports } from '../src/dossier/compare.js';
import { analyze } from '../src/dossier/analyze.js';
import { saveReport, readReport } from '../src/dossier/archive.js';
import { explainRequest } from '../src/dossier/explain.js';
import { cli, temporary } from '../scripts/rehearsal.js';
import { compileDual, prepareDual } from '../scripts/dual-rehearsal.js';

function dualConfig() {
  return {
    id: 'dual-unit-rules',
    topology: { primary: 'primary', backup: 'backup' },
    stages: [
      {
        process: 'primary', phase: 'negotiate', episodes: 1, minimum: 1,
        required: [{ role: 'legacy', symbol: 'sign' }],
        forbidden: [{ role: 'candidate', symbol: 'sign' }], context: [],
      },
      {
        process: 'primary', phase: 'seal', episodes: 1, minimum: 1,
        required: [{ role: 'candidate', symbol: 'sign' }],
        forbidden: [{ role: 'legacy', symbol: 'sign' }], context: [],
      },
      {
        process: 'backup', phase: 'warmup', episodes: 1, minimum: 1,
        required: [{ role: 'legacy', symbol: 'sign' }],
        forbidden: [], context: [],
      },
      {
        process: 'backup', phase: 'seal', episodes: 1, minimum: 1, transfer: true,
        required: [{ role: 'candidate', symbol: 'sign' }],
        forbidden: [{ role: 'legacy', symbol: 'sign' }], context: [],
      },
    ],
  };
}

function rig(policy = new AuditPolicy(dualConfig())) {
  const coverage = new Coverage(policy);
  const primary = { key: '10.1', role: 'primary' };
  const backup = { key: '11.1', role: 'backup' };
  let seq = 0;
  function send(kind, data = {}, instance = primary, attribution) {
    const event = {
      kind, seq: ++seq, ns: BigInt(seq) * 1000n,
      pid: instance.key.startsWith('11') ? 11 : 10, ...data,
    };
    return coverage.observe(event, instance, attribution);
  }
  const open = instance => send('process-open', {}, instance);
  const close = instance => send('process-close', {}, instance);
  const enter = (instance, phase, episode, request, tid = 1) => send(
    'phase-enter', { tid, phase, episode, ...(request ? { request } : {}) }, instance,
  );
  const leave = (instance, episode, request, tid = 1) => send(
    'phase-leave', { tid, episode, ...(request ? { request } : {}) }, instance,
  );
  const probe = (instance, options = {}) => {
    const {
      tid = 1, role = 'candidate', symbols = ['sign'],
      pc = 0x7f0000001040n, status = 'attributed',
    } = options;
    const attribution = status === 'attributed'
      ? { status, role, symbols, image: 'abcdef0123456789', mapId: 'code', virtual: '1040', fileOffset: '20' }
      : { status };
    return send('probe', { tid, pc }, instance, attribution);
  };
  const handoff = (instance, fields) => send('handoff', fields, instance);
  return {
    coverage, primary, backup, open, close, enter, leave, probe, handoff,
    report: () => coverage.report([]),
  };
}

function envelope(report, run = 'case') {
  return {
    digest: 'digest-' + run,
    report: {
      ...report,
      run,
      capture: { machine: 'x86_64', clock: 'monotonic-ns', events: 200, sha256: 'a'.repeat(64) },
      policy: new AuditPolicy(dualConfig()).identity(),
      images: [],
    },
  };
}

function normalReport() {
  const r = rig();
  r.open(r.primary);
  r.open(r.backup);
  r.enter(r.backup, 'warmup', 'warm-1');
  r.probe(r.backup, { role: 'legacy' });
  r.leave(r.backup, 'warm-1');
  r.enter(r.primary, 'negotiate', 'neg-n1', 'REQ-N1', 2);
  r.probe(r.primary, { tid: 2, role: 'legacy' });
  r.leave(r.primary, 'neg-n1', 'REQ-N1', 2);
  r.enter(r.primary, 'seal', 'seal-n1', 'REQ-N1', 2);
  r.probe(r.primary, { tid: 2, role: 'candidate' });
  r.leave(r.primary, 'seal-n1', 'REQ-N1', 2);
  r.close(r.primary);
  r.close(r.backup);
  return r.report();
}

function takeoverReport({ backupPath = 'candidate', loss = false } = {}) {
  const r = rig();
  r.open(r.primary);
  r.open(r.backup);
  r.enter(r.backup, 'warmup', 'warm-1');
  r.probe(r.backup, { role: 'legacy' });
  r.leave(r.backup, 'warm-1');
  r.enter(r.primary, 'negotiate', 'neg-t1', 'REQ-T1', 2);
  r.probe(r.primary, { tid: 2, role: 'legacy' });
  r.leave(r.primary, 'neg-t1', 'REQ-T1', 2);
  r.handoff(r.backup, {
    request: 'REQ-T1', phase: 'seal', fromEpisode: 'neg-t1', toEpisode: 'seal-t1-b',
    cause: 'failover', fromProcess: 'primary', toProcess: 'backup',
  });
  r.enter(r.backup, 'seal', 'seal-t1-b', 'REQ-T1', 3);
  if (loss) {
    r.probe(r.backup, { tid: 3, status: 'mapping-loss' });
  } else {
    r.probe(r.backup, { tid: 3, role: backupPath });
  }
  r.leave(r.backup, 'seal-t1-b', 'REQ-T1', 3);
  r.enter(r.primary, 'seal', 'seal-t2-p', 'REQ-T2', 4);
  r.probe(r.primary, { tid: 4, role: 'candidate' });
  r.leave(r.primary, 'seal-t2-p', 'REQ-T2', 4);
  r.close(r.primary);
  r.close(r.backup);
  return r.report();
}

test('正常分工只记录主进程办理，备进程预热符号不能算作接管承诺', () => {
  const report = normalReport();
  assert.equal(report.verdict, 'pass');
  assert.equal(report.handoffReview.disposition, 'no-transfer');
  assert.equal(report.handoffReview.backupDuty, 'never-handed');
  const backupSeal = report.stages.find(stage => stage.process === 'backup' && stage.phase === 'seal');
  assert.equal(backupSeal.applicability, 'transferred');
  assert.equal(backupSeal.active, false);
  assert.equal(backupSeal.verdict, 'pass');
  assert.equal(backupSeal.episodes.length, 0);
  const warmup = report.stages.find(stage => stage.process === 'backup' && stage.phase === 'warmup');
  assert.deepEqual(warmup.episodes[0].counts, { required: 1 });
  const request = report.requests[0];
  assert.equal(request.request, 'REQ-N1');
  assert.equal(request.verdict, 'pass');
  assert.equal(request.segments.length, 2);
  assert.ok(request.segments.every(segment => segment.authoritative === true));
});

test('接管后同一请求按实际承接者分段追踪，预热观察不并入接管段', () => {
  const report = takeoverReport();
  assert.equal(report.verdict, 'pass');
  assert.equal(report.handoffReview.disposition, 'pass');
  assert.equal(report.handoffReview.backupDuty, 'verified');
  assert.equal(report.handoffReview.takeovers, 1);
  const handoff = report.handoffReview.transfers[0];
  assert.equal(handoff.valid, true);
  assert.deepEqual(handoff.issues, []);
  assert.equal(handoff.direction, 'primary->backup');
  assert.equal(handoff.from.instance, '10.1');
  assert.equal(handoff.to.instance, '11.1');

  const t1 = report.requests.find(request => request.request === 'REQ-T1');
  assert.equal(t1.verdict, 'pass');
  const negotiate = t1.segments.find(segment => segment.episode === 'neg-t1');
  const takeover = t1.segments.find(segment => segment.episode === 'seal-t1-b');
  assert.equal(negotiate.transferRole, 'outgoing');
  assert.equal(negotiate.authoritative, true, '交接前的协商段对自身阶段仍有效');
  assert.equal(takeover.transferRole, 'incoming');
  assert.equal(takeover.authoritative, true);
  assert.equal(takeover.process, 'backup');
  assert.equal(t1.segments.some(segment => segment.episode === 'warm-1'), false);
  const backupSeal = report.stages.find(stage => stage.process === 'backup' && stage.phase === 'seal');
  assert.deepEqual(backupSeal.episodes[0].counts, { required: 1 });
  assert.equal(backupSeal.episodes[0].evidence.required[0].role, 'candidate');

  const t2 = report.requests.find(request => request.request === 'REQ-T2');
  assert.equal(t2.verdict, 'pass');
  assert.equal(t2.segments.length, 1);
  assert.equal(t2.segments[0].process, 'primary');
});

test('备份接管但证据缺失是 incomplete，与从未交接的 pass 结论明确不同', () => {
  const normal = normalReport();
  const gap = takeoverReport({ loss: true });
  assert.equal(normal.handoffReview.backupDuty, 'never-handed');
  assert.equal(gap.verdict, 'incomplete');
  assert.equal(gap.handoffReview.disposition, 'incomplete');
  assert.equal(gap.handoffReview.backupDuty, 'insufficient-evidence');
  const t1 = gap.requests.find(request => request.request === 'REQ-T1');
  assert.equal(t1.verdict, 'incomplete');
  const takeover = t1.segments.find(segment => segment.episode === 'seal-t1-b');
  assert.ok(takeover.reasons.includes('mapping-loss'));
  const t2 = gap.requests.find(request => request.request === 'REQ-T2');
  assert.equal(t2.verdict, 'pass', '同一时段其他请求独立完成的判断不受影响');
});

test('倒回后旧承接者迟到观察只标记旧段，不能给新承接者段补足覆盖', () => {
  const r = rig();
  r.open(r.primary);
  r.open(r.backup);
  r.enter(r.backup, 'seal', 'seal-f3-b', 'REQ-F3', 3);
  r.handoff(r.primary, {
    request: 'REQ-F3', phase: 'seal', fromEpisode: 'seal-f3-b', toEpisode: 'seal-f3-p',
    cause: 'failback', fromProcess: 'backup', toProcess: 'primary',
  });
  r.enter(r.primary, 'seal', 'seal-f3-p', 'REQ-F3', 4);
  r.probe(r.primary, { tid: 4, role: 'candidate' });
  r.leave(r.primary, 'seal-f3-p', 'REQ-F3', 4);
  r.probe(r.backup, { tid: 3, role: 'candidate' });
  r.leave(r.backup, 'seal-f3-b', 'REQ-F3', 3);
  r.close(r.primary);
  r.close(r.backup);
  const report = r.report();

  assert.equal(report.handoffReview.failbacks, 1);
  assert.equal(report.handoffReview.lateObservations, 1);
  const request = report.requests[0];
  const primarySegment = request.segments.find(segment => segment.episode === 'seal-f3-p');
  const backupSegment = request.segments.find(segment => segment.episode === 'seal-f3-b');
  assert.equal(primarySegment.authoritative, true);
  assert.equal(primarySegment.lateProbes, 0);
  assert.equal(primarySegment.counts.required, 1);
  assert.equal(backupSegment.authoritative, false);
  assert.equal(backupSegment.lateProbes, 1);
  assert.equal(backupSegment.evidence.required[0].late, true);
  const handoff = report.handoffReview.transfers[0];
  assert.equal(handoff.lateProbeCount, 1);
  assert.equal(handoff.lateObservations[0].seq, backupSegment.evidence.required[0].seq);
  assert.ok(primarySegment.evidence.required[0].seq < handoff.lateObservations[0].seq);
  assert.equal(request.verdict, 'pass');
  const primarySealStage = report.stages.find(stage => stage.process === 'primary' && stage.phase === 'seal');
  const backupSealStage = report.stages.find(stage => stage.process === 'backup' && stage.phase === 'seal');
  assert.equal(primarySealStage.verdict, 'pass');
  assert.equal(backupSealStage.episodes[0].verdict, 'pass');
});

test('交接引用无法解析时交接无效并保留证据缺口', () => {
  const r = rig();
  r.open(r.primary);
  r.open(r.backup);
  r.handoff(r.backup, {
    request: 'REQ-X', phase: 'seal', fromEpisode: 'ghost-from', toEpisode: 'ghost-to',
    cause: 'failover', fromProcess: 'primary', toProcess: 'backup',
  });
  r.close(r.primary);
  r.close(r.backup);
  const report = r.report();
  const handoff = report.handoffReview.transfers[0];
  assert.equal(handoff.valid, false);
  assert.ok(handoff.issues.includes('from-segment-not-found:ghost-from'));
  assert.ok(handoff.issues.includes('to-segment-not-found:ghost-to'));
  assert.equal(report.handoffReview.disposition, 'incomplete');
  assert.equal(report.requests[0].verdict, 'incomplete');
  assert.ok(report.requests[0].reasons.includes('handoff-reference-unresolved'));
});

test('compare 把已交接职责的提供方差异定位为路径，把分工变化定位为范围', () => {
  const legacyTakeover = takeoverReport({ backupPath: 'legacy' });
  const candidateTakeover = takeoverReport();
  const normal = normalReport();
  const gap = takeoverReport({ loss: true });

  const pathCompare = compareReports(envelope(legacyTakeover, 'dual-baseline'), envelope(candidateTakeover, 'dual-candidate'));
  assert.equal(pathCompare.handoffScope.scopeChanged, false);
  const backupSealPath = pathCompare.stages.find(stage => stage.stage === 'backup/seal');
  assert.equal(backupSealPath.disposition, 'resolved');
  assert.equal(backupSealPath.changeCause, 'path');
  assert.equal(backupSealPath.scopeChanged, false);
  assert.equal(backupSealPath.newWitnesses[0].role, 'candidate');
  assert.equal(backupSealPath.unobservedWitnesses[0].role, 'legacy');

  const scopeCompare = compareReports(envelope(normal, 'dual-normal'), envelope(candidateTakeover, 'dual-candidate'));
  assert.equal(scopeCompare.handoffScope.scopeChanged, true);
  assert.deepEqual(scopeCompare.handoffScope.edgeAdded, ['seal:primary>backup:failover']);
  const backupSealScope = scopeCompare.stages.find(stage => stage.stage === 'backup/seal');
  assert.equal(backupSealScope.disposition, 'stable');
  assert.equal(backupSealScope.changeCause, 'scope');
  assert.equal(backupSealScope.activeBefore, false);
  assert.equal(backupSealScope.activeAfter, true);

  const gapCompare = compareReports(envelope(candidateTakeover, 'dual-candidate'), envelope(gap, 'dual-gap'));
  const backupSealGap = gapCompare.stages.find(stage => stage.stage === 'backup/seal');
  assert.equal(backupSealGap.disposition, 'not-comparable');
  assert.equal(backupSealGap.changeCause, 'unresolved');
});

test('CLI 帮助列出双进程请求追查命令', () => {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const help = execFileSync(process.execPath, [join(root, 'src/cli.js'), '--help'], { cwd: root, encoding: 'utf8' });
  assert.match(help, /trace-request <演练清单> <归档目录> <演练编号> <业务请求编号>/);
});

test('两个自建工作进程的原生接管演练产生真实地址证据并可按请求复核', async () => {
  await temporary(async root => {
    compileDual(root);
    const archive = join(root, 'archive');
    const plan = [
      ['normal', 'dual-normal'],
      ['takeover', 'dual-candidate'],
      ['takeover-legacy', 'dual-baseline'],
      ['gap', 'dual-gap'],
      ['failback', 'dual-failback'],
    ];
    const artifacts = {};
    for (const [mode, runId] of plan) {
      const input = await prepareDual(root, mode, runId);
      const report = await analyze(input.manifest);
      await saveReport(archive, report);
      artifacts[runId] = { input, envelope: await readReport(archive, runId), report };
    }

    assert.equal(artifacts['dual-normal'].report.verdict, 'pass');
    assert.equal(artifacts['dual-normal'].report.handoffReview.backupDuty, 'never-handed');
    assert.equal(artifacts['dual-candidate'].report.verdict, 'pass');
    assert.equal(artifacts['dual-candidate'].report.handoffReview.backupDuty, 'verified');
    assert.equal(artifacts['dual-baseline'].report.verdict, 'violation');
    assert.equal(artifacts['dual-gap'].report.verdict, 'incomplete');
    assert.equal(artifacts['dual-failback'].report.handoffReview.lateObservations, 1);

    // 相同角色标签与样本量的基准/候选接管，差异仅在真实密码路径。
    assert.equal(
      artifacts['dual-baseline'].report.capture.events,
      artifacts['dual-candidate'].report.capture.events,
    );
    const comparison = compareReports(artifacts['dual-baseline'].envelope, artifacts['dual-candidate'].envelope);
    assert.equal(comparison.stages.find(stage => stage.stage === 'backup/seal').changeCause, 'path');

    // 按原请求复核：交接前主进程证据、交接记录、接管段真实探针齐全且摘要一致。
    const traced = await explainRequest(
      artifacts['dual-candidate'].input.manifest,
      artifacts['dual-candidate'].envelope,
      'REQ-T1',
    );
    assert.equal(traced.reportDigest, artifacts['dual-candidate'].envelope.digest);
    const handoffEvent = traced.events.find(event => event.kind === 'handoff');
    const preHandoff = traced.events.find(event => event.kind === 'probe' && event.phase.episode === 'neg-t1');
    const takeoverProbe = traced.events.find(event => event.kind === 'probe' && event.phase.episode === 'seal-t1-b');
    assert.ok(preHandoff.seq < handoffEvent.seq);
    assert.equal(preHandoff.attribution.role, 'legacy');
    assert.equal(takeoverProbe.attribution.role, 'candidate');
    assert.equal(takeoverProbe.attribution.symbols[0], 'provider_digest');

    // CLI 入口同样可用。
    const viaCli = cli('trace-request', artifacts['dual-gap'].input.manifest, archive, 'dual-gap', 'REQ-T1');
    assert.equal(viaCli.request.verdict, 'incomplete');
    assert.ok(viaCli.events.some(event => event.kind === 'loss' && event.scope === 'maps'));
    const requestList = cli('requests', archive, 'dual-gap');
    assert.equal(requestList.requests.length, 2);
    assert.equal(requestList.handoffReview.backupDuty, 'insufficient-evidence');
    assert.equal(requestList.requests.find(request => request.request === 'REQ-T2').verdict, 'pass');
  });
});
