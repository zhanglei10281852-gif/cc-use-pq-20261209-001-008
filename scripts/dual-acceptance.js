import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { cli, temporary } from './rehearsal.js';
import { compileDual, prepareDual } from './dual-rehearsal.js';

function readelfSymbol(soPath, symbol) {
  const output = execFileSync('readelf', ['-Ws', soPath], { encoding: 'utf8' });
  const match = output.match(new RegExp('^\\s+\\d+:\\s+([a-f0-9]+)\\s+(\\d+)\\s+FUNC\\s+GLOBAL\\s+DEFAULT\\s+\\d+\\s+' + symbol + '$', 'm'));
  assert.ok(match, 'readelf 未找到符号 ' + symbol);
  return { start: BigInt('0x' + match[1]), size: BigInt(match[2]) };
}

function buildId(soPath) {
  const notes = execFileSync('readelf', ['-n', soPath], { encoding: 'utf8' });
  return notes.match(/Build ID:\s+([a-f0-9]+)/)[1];
}

await temporary(async root => {
  compileDual(root);
  const archive = join(root, 'dual-archive');
  const plan = [
    ['normal', 'dual-normal'],
    ['takeover', 'dual-candidate'],
    ['takeover-legacy', 'dual-baseline'],
    ['gap', 'dual-gap'],
    ['failback', 'dual-failback'],
  ];
  const inputs = {};
  const envelopes = {};
  for (const [mode, runId] of plan) {
    inputs[runId] = await prepareDual(root, mode, runId);
    const saved = cli('analyze', inputs[runId].manifest, archive);
    const again = cli('analyze', inputs[runId].manifest, archive);
    assert.equal(saved.created, true, runId + ' 首次归档应创建');
    assert.equal(again.created, false, runId + ' 重复提交应返回已有摘要');
    assert.equal(again.digest, saved.digest);
    envelopes[runId] = cli('show', archive, runId);
  }

  const normal = envelopes['dual-normal'].report;
  const candidate = envelopes['dual-candidate'].report;
  const baseline = envelopes['dual-baseline'].report;
  const gap = envelopes['dual-gap'].report;
  const failback = envelopes['dual-failback'].report;

  // 三种核心发布结论互不相同。
  assert.equal(normal.verdict, 'pass');
  assert.equal(candidate.verdict, 'pass');
  assert.equal(baseline.verdict, 'violation');
  assert.equal(gap.verdict, 'incomplete');
  assert.equal(failback.verdict, 'pass');

  // 正常分工：没有任何交接，备进程职责结论是“从未交给备份”。
  assert.equal(normal.handoffReview.handoffs, 0);
  assert.equal(normal.handoffReview.disposition, 'no-transfer');
  assert.equal(normal.handoffReview.backupDuty, 'never-handed');
  const normalBackupSeal = normal.stages.find(stage => stage.process === 'backup' && stage.phase === 'seal');
  assert.equal(normalBackupSeal.applicability, 'transferred');
  assert.equal(normalBackupSeal.active, false);
  assert.equal(normalBackupSeal.observedEpisodes, 0);
  assert.equal(normalBackupSeal.verdict, 'pass');
  const warmup = normal.stages.find(stage => stage.process === 'backup' && stage.phase === 'warmup');
  assert.deepEqual(warmup.witnesses.map(w => [w.role, w.symbol, w.category]), [['legacy', 'provider_digest', 'required']]);

  // 接管成功：交接有效，备份接入段凭真实候选路径履行承诺。
  assert.equal(candidate.handoffReview.handoffs, 1);
  assert.equal(candidate.handoffReview.disposition, 'pass');
  assert.equal(candidate.handoffReview.backupDuty, 'verified');
  assert.equal(candidate.handoffReview.takeovers, 1);
  const handoff = candidate.handoffReview.transfers[0];
  assert.equal(handoff.valid, true);
  assert.deepEqual(handoff.issues, []);
  assert.equal(handoff.direction, 'primary->backup');
  assert.equal(handoff.fromProcess, 'primary');
  assert.equal(handoff.toProcess, 'backup');
  assert.equal(handoff.from.episode, 'neg-t1');
  assert.equal(handoff.to.episode, 'seal-t1-b');
  const takeoverStage = candidate.stages.find(stage => stage.process === 'backup' && stage.phase === 'seal');
  assert.equal(takeoverStage.active, true);
  assert.equal(takeoverStage.verdict, 'pass');
  const takeoverEpisode = takeoverStage.episodes[0];
  assert.equal(takeoverEpisode.request, 'REQ-T1');
  const takeoverProbe = takeoverEpisode.evidence.required[0];
  assert.equal(takeoverProbe.role, 'candidate');
  assert.deepEqual(takeoverProbe.symbols, ['provider_digest']);

  // 两个真实工作进程都留下了带进程角色的地址观察，且接管段地址落在候选 ELF 符号内。
  const candidateBuildId = buildId(join(root, 'candidate.so'));
  const legacyBuildId = buildId(join(root, 'legacy.so'));
  assert.equal(takeoverProbe.image, candidateBuildId);
  const candidateSymbol = readelfSymbol(join(root, 'candidate.so'), 'provider_digest');
  const probeVirtual = BigInt('0x' + takeoverProbe.virtual);
  assert.ok(probeVirtual >= candidateSymbol.start && probeVirtual < candidateSymbol.start + candidateSymbol.size);
  const reqT1 = candidate.requests.find(request => request.request === 'REQ-T1');
  assert.equal(new Set(reqT1.segments.map(segment => segment.instance)).size, 2);
  assert.deepEqual(reqT1.segments.map(segment => segment.process).sort(), ['backup', 'primary']);
  const rawMarkers = await readFile(inputs['dual-candidate'].markers, 'utf8');
  assert.equal((rawMarkers.match(/^OPEN\t/gm) ?? []).length, 2);
  assert.match(rawMarkers, /^OPEN\t[0-9a-f]+\t\d+\tprimary$/m);
  assert.match(rawMarkers, /^OPEN\t[0-9a-f]+\t\d+\tbackup$/m);
  assert.equal((rawMarkers.match(/^HANDOFF\t/gm) ?? []).length, 1);

  // 接管时证据缺失：交接真实存在，但接入段证据缺口 → 与“从未交接”不同的结论。
  assert.equal(gap.handoffReview.disposition, 'incomplete');
  assert.equal(gap.handoffReview.backupDuty, 'insufficient-evidence');
  const gapReqT1 = gap.requests.find(request => request.request === 'REQ-T1');
  assert.equal(gapReqT1.verdict, 'incomplete');
  assert.ok(gapReqT1.segments.find(segment => segment.episode === 'seal-t1-b').reasons.includes('loss-maps'));
  // 同一时段另一请求由主进程独立完成，结论不受接管缺口借用。
  const gapReqT2 = gap.requests.find(request => request.request === 'REQ-T2');
  assert.equal(gapReqT2.verdict, 'pass');
  assert.equal(gapReqT2.segments.every(segment => segment.process === 'primary'), true);

  // 基准（旧提供方）接管：相同角色标签与记录结构，只有真实密码路径不同 → 违规。
  assert.equal(baseline.handoffReview.backupDuty, 'violation');
  const baselineTakeover = baseline.stages.find(stage => stage.process === 'backup' && stage.phase === 'seal');
  assert.equal(baselineTakeover.verdict, 'violation');
  const baselineProbe = baselineTakeover.episodes[0].evidence.forbidden[0];
  assert.equal(baselineProbe.role, 'legacy');
  assert.equal(baselineProbe.image, legacyBuildId);

  // 两种接管演练角色标签与样本量完全相同，只能凭请求级证据区分真实路径。
  assert.equal(baseline.capture.events, candidate.capture.events);
  assert.deepEqual(baseline.images.map(image => image.role).sort(), candidate.images.map(image => image.role).sort());
  assert.deepEqual(
    baseline.stages.map(stage => stage.process + '/' + stage.phase).sort(),
    candidate.stages.map(stage => stage.process + '/' + stage.phase).sort(),
  );

  // 倒回 + 迟到观察：旧承接者的迟到探针只标记在旧段，不能补足新承接者段。
  assert.equal(failback.handoffReview.disposition, 'pass');
  assert.equal(failback.handoffReview.failbacks, 1);
  assert.equal(failback.handoffReview.lateObservations, 1);
  const fbReqF3 = failback.requests.find(request => request.request === 'REQ-F3');
  const fbPrimary = fbReqF3.segments.find(segment => segment.episode === 'seal-f3-p');
  const fbBackup = fbReqF3.segments.find(segment => segment.episode === 'seal-f3-b');
  assert.equal(fbPrimary.process, 'primary');
  assert.equal(fbPrimary.verdict, 'pass');
  assert.equal(fbPrimary.lateProbes, 0);
  assert.equal(fbPrimary.counts.required, 1);
  assert.equal(fbBackup.process, 'backup');
  assert.equal(fbBackup.lateProbes, 1);
  assert.equal(fbBackup.evidence.required[0].late, true);
  assert.equal(fbReqF3.verdict, 'pass');
  const lateHandoff = failback.handoffReview.transfers.find(h => h.request === 'REQ-F3');
  assert.equal(lateHandoff.lateProbeCount, 1);
  assert.equal(lateHandoff.lateObservations[0].category, 'required');

  // 发布对照：已交接职责换提供方 → 差异定位为实际路径，承接范围不变。
  const pathCompare = cli('compare', archive, 'dual-baseline', 'dual-candidate');
  assert.equal(pathCompare.handoffScope.scopeChanged, false);
  const pathStage = pathCompare.stages.find(stage => stage.stage === 'backup/seal');
  assert.equal(pathStage.disposition, 'resolved');
  assert.equal(pathStage.changeCause, 'path');
  assert.equal(pathStage.scopeChanged !== undefined, true);
  assert.equal(pathStage.activeBefore, true);
  assert.equal(pathStage.activeAfter, true);
  assert.equal(pathStage.newWitnesses[0].role, 'candidate');
  assert.equal(pathStage.unobservedWitnesses[0].role, 'legacy');

  // 正常分工 vs 接管 → 差异定位为承接范围变化，而不是路径变化。
  const scopeCompare = cli('compare', archive, 'dual-normal', 'dual-candidate');
  assert.equal(scopeCompare.handoffScope.scopeChanged, true);
  assert.deepEqual(scopeCompare.handoffScope.edgeAdded, ['seal:primary>backup:failover']);
  const scopeStage = scopeCompare.stages.find(stage => stage.stage === 'backup/seal');
  assert.equal(scopeStage.disposition, 'stable');
  assert.equal(scopeStage.changeCause, 'scope');
  assert.equal(scopeStage.activeBefore, false);
  assert.equal(scopeStage.activeAfter, true);
  assert.equal(scopeStage.transfersBefore, 0);
  assert.equal(scopeStage.transfersAfter, 1);
  const primarySealScope = scopeCompare.stages.find(stage => stage.stage === 'primary/seal');
  assert.equal(primarySealScope.changeCause, 'none');

  // 接管成功 vs 接管证据缺失 → 保留待核，不强行判定路径/范围差异。
  const gapCompare = cli('compare', archive, 'dual-candidate', 'dual-gap');
  assert.equal(gapCompare.stages.find(stage => stage.stage === 'backup/seal').disposition, 'not-comparable');
  assert.equal(gapCompare.stages.find(stage => stage.stage === 'backup/seal').changeCause, 'unresolved');
  assert.equal(gapCompare.handoffScope.scopeChanged, false);

  // 按原请求追查：可读到交接前仍有效的主进程证据、交接记录与接管段证据。
  const traced = cli('trace-request', inputs['dual-candidate'].manifest, archive, 'dual-candidate', 'REQ-T1');
  assert.equal(traced.reportDigest, envelopes['dual-candidate'].digest);
  const traceHandoff = traced.events.find(event => event.kind === 'handoff');
  assert.equal(traceHandoff.fromProcess, 'primary');
  assert.equal(traceHandoff.toProcess, 'backup');
  const preHandoffProbe = traced.events.find(event => event.kind === 'probe' && event.phase.episode === 'neg-t1');
  assert.ok(preHandoffProbe.seq < traceHandoff.seq);
  assert.equal(preHandoffProbe.attribution.role, 'legacy');
  assert.deepEqual(preHandoffProbe.attribution.symbols, ['provider_digest']);
  const takeoverProbeEvent = traced.events.find(event => event.kind === 'probe' && event.phase.episode === 'seal-t1-b');
  assert.equal(takeoverProbeEvent.attribution.role, 'candidate');
  assert.equal(traced.request.segments.length, 2);

  // 证据缺失请求的追查能看到丢失事件与 mapping-loss 归属。
  const gapTrace = cli('trace-request', inputs['dual-gap'].manifest, archive, 'dual-gap', 'REQ-T1');
  assert.ok(gapTrace.events.some(event => event.kind === 'loss' && event.scope === 'maps'));
  const gapProbeEvent = gapTrace.events.find(event => event.kind === 'probe' && event.phase.episode === 'seal-t1-b');
  assert.equal(gapProbeEvent.attribution.status, 'mapping-loss');
  assert.equal(gapTrace.request.verdict, 'incomplete');

  // 倒回请求的追查按序号呈现“交接 → 新承接者探针 → 旧承接者迟到探针”。
  const fbTrace = cli('trace-request', inputs['dual-failback'].manifest, archive, 'dual-failback', 'REQ-F3');
  const order = fbTrace.events
    .filter(event => event.kind === 'handoff' || (event.kind === 'probe' && ['seal-f3-p', 'seal-f3-b'].includes(event.phase?.episode)))
    .map(event => event.kind === 'handoff' ? 'handoff' : event.phase.episode);
  assert.deepEqual(order, ['handoff', 'seal-f3-p', 'seal-f3-b']);

  console.log(JSON.stringify({
    runs: Object.fromEntries(plan.map(([, runId]) => [runId, envelopes[runId].report.verdict])),
    handoffConclusions: {
      normal: normal.handoffReview.backupDuty,
      takeover: candidate.handoffReview.backupDuty,
      baseline: baseline.handoffReview.backupDuty,
      gap: gap.handoffReview.backupDuty,
      failbackLateObservations: failback.handoffReview.lateObservations,
    },
    comparisons: {
      baselineToCandidate: pathStage.changeCause,
      normalToTakeover: scopeStage.changeCause,
      takeoverToGap: gapCompare.stages.find(stage => stage.stage === 'backup/seal').disposition,
    },
    realProbeSymbol: 'provider_digest',
  }, null, 2));
});
