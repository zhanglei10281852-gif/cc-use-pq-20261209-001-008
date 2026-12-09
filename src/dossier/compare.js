import { check, unique } from '../contracts.js';

function stageKey(stage) {
  return stage.process + '/' + stage.phase;
}

function stageIndex(report) {
  return unique(report.stages, stageKey, '归档覆盖阶段');
}

function symbols(stage) {
  return unique(stage.witnesses, item => JSON.stringify([item.role, item.symbol, item.category]), '路径观察');
}

function targetSet(stage) {
  return new Set(stage.witnesses.map(item => item.role + '/' + item.symbol));
}

function difference(before, after) {
  return Array.from(before.keys()).filter(key => !after.has(key)).sort().map(key => before.get(key));
}

function uncertainties(stage) {
  return Array.from(new Set(stage.episodes.flatMap(episode => episode.reasons)
    .filter(reason => reason !== 'forbidden-path-observed' && reason !== 'required-path-shortfall'))).sort();
}

function targetTransferCount(report, key) {
  const [process, phase] = key.split('/');
  return (report.handoffReview?.transfers ?? [])
    .filter(handoff => handoff.toProcess === process && handoff.phase === phase).length;
}

function compareStage(key, before, after, beforeReport, afterReport) {
  const oldSymbols = symbols(before);
  const newSymbols = symbols(after);
  const oldTargets = targetSet(before);
  const newTargets = targetSet(after);
  const activeBefore = before.active !== false;
  const activeAfter = after.active !== false;
  const transfersBefore = targetTransferCount(beforeReport, key);
  const transfersAfter = targetTransferCount(afterReport, key);

  const scopeChanged = activeBefore !== activeAfter || transfersBefore !== transfersAfter;
  const targetLists = [Array.from(oldTargets).sort(), Array.from(newTargets).sort()];
  const targetSetsDiffer = oldTargets.size !== newTargets.size
    || targetLists[0].some((target, index) => target !== targetLists[1][index]);
  const witnessChanged = change => change.newWitnesses.length > 0 || change.unobservedWitnesses.length > 0;

  const change = {
    stage: key,
    before: before.verdict,
    after: after.verdict,
    applicabilityBefore: before.applicability ?? 'mandatory',
    applicabilityAfter: after.applicability ?? 'mandatory',
    activeBefore,
    activeAfter,
    scopeChanged,
    transfersBefore,
    transfersAfter,
    episodesBefore: before.observedEpisodes,
    episodesAfter: after.observedEpisodes,
    uncertaintyBefore: uncertainties(before),
    uncertaintyAfter: uncertainties(after),
    newWitnesses: difference(newSymbols, oldSymbols),
    unobservedWitnesses: difference(oldSymbols, newSymbols),
  };

  // 证据不足的一侧保持待核，不把缺失误判为路径或范围变化。
  if (after.verdict === 'incomplete' || before.verdict === 'incomplete') {
    return { ...change, disposition: 'not-comparable', changeCause: 'unresolved' };
  }

  // 双方都有确定结论时定位差异来源：
  // scope —— 该角色/阶段的适用方式、活跃状态或交接目标发生变化；
  // path  —— 承接范围相同，实际命中的密码提供方/符号不同。
  // 阶段从停用变为活跃时，证人集合的出现是承接范围变化的结果，不归因于路径。
  let changeCause = 'none';
  if (activeBefore !== activeAfter) {
    changeCause = 'scope';
  } else if (scopeChanged) {
    changeCause = targetSetsDiffer ? 'path+scope' : 'scope';
  } else if (targetSetsDiffer || witnessChanged(change)) {
    changeCause = 'path';
  }

  if (after.verdict === 'violation' && before.verdict !== 'violation') {
    return { ...change, disposition: 'regressed', changeCause };
  }
  if (after.verdict === 'pass' && before.verdict !== 'pass') {
    return { ...change, disposition: 'resolved', changeCause };
  }
  return { ...change, disposition: 'stable', changeCause };
}

function handoffSignature(report) {
  const review = report.handoffReview;
  if (!review) {
    return { disposition: 'absent', backupDuty: 'not-configured', edges: [], lateObservations: 0 };
  }
  return {
    disposition: review.disposition,
    backupDuty: review.backupDuty,
    takeovers: review.takeovers,
    failbacks: review.failbacks,
    lateObservations: review.lateObservations,
    edges: review.transfers
      .map(handoff => handoff.phase + ':' + handoff.fromProcess + '>' + handoff.toProcess + ':' + handoff.cause)
      .sort(),
  };
}

function edgeDifference(before, after) {
  const oldEdges = new Set(before.edges);
  const newEdges = new Set(after.edges);
  return {
    added: after.edges.filter(edge => !oldEdges.has(edge)),
    removed: before.edges.filter(edge => !newEdges.has(edge)),
  };
}

export function compareReports(before, after) {
  const left = before.report;
  const right = after.report;
  check(left.policy.sha256 === right.policy.sha256, '报告使用了不同规则，无法直接比较');
  check(left.capture.machine === right.capture.machine && left.capture.clock === right.capture.clock, '报告运行环境不兼容');
  const first = stageIndex(left);
  const second = stageIndex(right);
  check(first.size === second.size && Array.from(first.keys()).every(key => second.has(key)), '报告覆盖范围不一致');

  const handoffBefore = handoffSignature(left);
  const handoffAfter = handoffSignature(right);
  const edgeDelta = edgeDifference(handoffBefore, handoffAfter);

  return {
    policy: left.policy,
    baseline: { run: left.run, digest: before.digest },
    candidate: { run: right.run, digest: after.digest },
    handoffScope: {
      baseline: handoffBefore,
      candidate: handoffAfter,
      scopeChanged: edgeDelta.added.length > 0 || edgeDelta.removed.length > 0,
      edgeAdded: edgeDelta.added,
      edgeRemoved: edgeDelta.removed,
    },
    stages: Array.from(first.keys()).sort().map(key => compareStage(key, first.get(key), second.get(key), left, right)),
  };
}
