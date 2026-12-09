import { address, buildId, check, digest, fields, identifier, integer, list, unique } from '../contracts.js';

const verdicts = new Set(['pass', 'violation', 'incomplete']);
const MAX_EVENTS = 75000;
const mandatoryTraceFields = ['machine', 'clock', 'events', 'sha256'];

function verdict(value) {
  check(verdicts.has(value), '归档结论无效');
}

function imageRecord(row) {
  fields(row, ['identity', 'role', 'sha256']);
  buildId(row.identity);
  identifier(row.role, '执行件角色');
  digest(row.sha256);
  return row;
}

function symbolList(symbols) {
  const names = list(symbols, '归属符号', name => {
    check(typeof name === 'string' && name.length > 0 && name.length <= 4096, '归属符号无效');
    return name;
  }, 128, 1);
  unique(names, name => name, '归属符号');
}

function probe(item, category, first, end) {
  fields(item, ['seq', 'pc', 'status'], ['mapId', 'image', 'fileOffset', 'role', 'virtual', 'symbols', 'late']);
  integer(item.seq, '探针序号', first + 1, end - 1);
  address(item.pc, '探针地址');
  identifier(item.status, '地址归属结果');
  if (item.late !== undefined) {
    check(typeof item.late === 'boolean', '迟到标记需要布尔值');
  }
  if (item.mapId !== undefined) {
    identifier(item.mapId, '地址映射');
  }
  if (item.image !== undefined) {
    buildId(item.image);
    address(item.fileOffset, '执行件偏移');
  }
  if (item.role !== undefined) {
    identifier(item.role, '执行件角色');
  }
  if (item.virtual !== undefined) {
    address(item.virtual, 'ELF 虚拟地址');
  }
  if (item.status === 'attributed') {
    check(item.image && item.role && item.virtual, '命中证据缺少执行件身份');
    symbolList(item.symbols);
  } else {
    check(item.symbols === undefined && item.status === category, '未知证据与归属不一致');
  }
  return item;
}

function episode(value, stage, maxSeq) {
  fields(value, [
    'process', 'instance', 'tid', 'phase', 'episode', 'firstSeq', 'finalSeq', 'verdict', 'reasons', 'counts', 'evidence',
  ], ['request', 'lateProbes', 'authoritative', 'transferRole', 'handoffSeq']);
  check(value.process === stage.process && value.phase === stage.phase, '执行阶段不属于其归档范围');
  identifier(value.instance, '进程实例');
  identifier(value.episode, '阶段实例');
  if (value.request !== null && value.request !== undefined) {
    identifier(value.request, '业务请求');
  }
  if (value.lateProbes !== undefined) {
    integer(value.lateProbes, '迟到探针数', 0, maxSeq);
  }
  if (value.authoritative !== undefined) {
    check(typeof value.authoritative === 'boolean', '权威段标记需要布尔值');
  }
  if (value.transferRole !== undefined) {
    check(['standalone', 'incoming', 'outgoing', 'relay'].includes(value.transferRole), '段交接角色无效');
  }
  if (value.handoffSeq !== null && value.handoffSeq !== undefined) {
    integer(value.handoffSeq, '交接序号', 1, maxSeq);
  }
  integer(value.tid, '线程号', 1, 0x7fffffff);
  const first = integer(value.firstSeq, '阶段起始序号', 1, maxSeq);
  const end = value.finalSeq === null ? maxSeq + 1 : integer(value.finalSeq, '阶段结束序号', first + 1, maxSeq);
  verdict(value.verdict);
  list(value.reasons, '判定原因', reason => identifier(reason, '判定原因'), 32);
  check(value.counts && typeof value.counts === 'object' && !Array.isArray(value.counts), '证据计数需要对象');
  return end;
}

function evidenceFields(value, stage, maxSeq) {
  const end = episode(value, stage, maxSeq);
  const categories = Object.keys(value.counts);
  fields(value.evidence, categories);
  for (const category of categories) {
    identifier(category, '证据类别');
    const occurrences = integer(value.counts[category], '证据计数', 1, end - value.firstSeq - 1);
    const rows = list(
      value.evidence[category], '观察证据',
      row => probe(row, category, value.firstSeq, end),
      Math.min(occurrences, 20), 1,
    );
    unique(rows, item => item.seq, '探针序号');
  }
  return value;
}

function stageRecord(row, maxSeq) {
  fields(row, ['process', 'phase', 'minimumEpisodes', 'observedEpisodes', 'verdict', 'episodes', 'witnesses'], ['applicability', 'active']);
  identifier(row.process, '进程角色');
  identifier(row.phase, '业务阶段');
  integer(row.minimumEpisodes, '约定阶段数', 1, 10000);
  verdict(row.verdict);
  if (row.applicability !== undefined) {
    check(['mandatory', 'transferred'].includes(row.applicability), '阶段适用方式无效');
  }
  if (row.active !== undefined) {
    check(typeof row.active === 'boolean', '阶段活跃标记需要布尔值');
  }
  const episodes = list(row.episodes, '阶段观察', item => evidenceFields(item, row, maxSeq), maxSeq);
  unique(episodes, item => item.instance + '/' + item.episode, '阶段编号');
  const observed = episodes.filter(item => item.finalSeq !== null && !item.reasons.includes('process-ended-with-open-phase')).length;
  check(row.observedEpisodes === observed, '完整观察次数与阶段明细不一致');
  const witnesses = list(row.witnesses, '路径观察', witness => {
    fields(witness, ['role', 'symbol', 'category']);
    identifier(witness.role, '执行件角色');
    identifier(witness.category, '证据类别');
    symbolList([witness.symbol]);
    return witness;
  }, maxSeq * 128);
  unique(witnesses, item => JSON.stringify([item.role, item.symbol, item.category]), '路径观察');
  return row;
}

function endpointRecord(value, maxSeq) {
  fields(value, ['role', 'instance', 'episode', 'firstSeq', 'finalSeq']);
  identifier(value.role, '承接进程角色');
  identifier(value.instance, '进程实例');
  identifier(value.episode, '阶段实例');
  integer(value.firstSeq, '段起始序号', 1, maxSeq);
  if (value.finalSeq !== null) {
    integer(value.finalSeq, '段结束序号', value.firstSeq + 1, maxSeq);
  }
  return value;
}

function lateObservation(value, maxSeq) {
  fields(value, ['seq', 'pc', 'category', 'role', 'symbols']);
  integer(value.seq, '迟到探针序号', 1, maxSeq);
  address(value.pc, '迟到探针地址');
  identifier(value.category, '证据类别');
  identifier(value.role, '执行件角色');
  symbolList(value.symbols);
  return value;
}

function handoffRecord(row, maxSeq) {
  fields(row, [
    'seq', 'ns', 'pid', 'recorder', 'request', 'phase', 'fromEpisode', 'toEpisode', 'cause',
    'fromProcess', 'toProcess', 'valid', 'issues', 'direction', 'from', 'to', 'toVerdict',
    'toReasons', 'lateObservations', 'lateProbeCount',
  ]);
  integer(row.seq, '交接序号', 1, maxSeq);
  address(row.ns, '交接时钟');
  integer(row.pid, '记录进程号', 1, 0x7fffffff);
  check(row.recorder && typeof row.recorder === 'object', '交接记录者无效');
  identifier(row.recorder.instance, '记录进程实例');
  identifier(row.recorder.role, '记录进程角色');
  identifier(row.request, '业务请求');
  identifier(row.phase, '业务阶段');
  identifier(row.fromEpisode, '交出阶段实例');
  identifier(row.toEpisode, '接入阶段实例');
  identifier(row.cause, '交接原因');
  identifier(row.fromProcess, '交出进程角色');
  identifier(row.toProcess, '接入进程角色');
  check(typeof row.valid === 'boolean', '交接有效性需要布尔值');
  list(row.issues, '交接问题', issue => identifier(issue, '交接问题'), 32);
  check(typeof row.direction === 'string' && row.direction.includes('->'), '交接方向无效');
  check(verdicts.has(row.toVerdict), '接入段结论无效');
  list(row.toReasons, '接入段原因', reason => identifier(reason, '判定原因'), 32);
  integer(row.lateProbeCount, '迟到观察数', 0, maxSeq);
  list(row.lateObservations, '迟到观察', item => lateObservation(item, maxSeq), 20);
  if (row.from !== null) {
    endpointRecord(row.from, maxSeq);
  }
  if (row.to !== null) {
    endpointRecord(row.to, maxSeq);
  }
  return row;
}

function requestRecord(row, maxSeq) {
  fields(row, ['request', 'firstSeq', 'lastSeq', 'verdict', 'reasons', 'segments', 'handoffs']);
  identifier(row.request, '业务请求');
  integer(row.firstSeq, '请求起始序号', 1, maxSeq);
  integer(row.lastSeq, '请求末序号', row.firstSeq, maxSeq);
  verdict(row.verdict);
  list(row.reasons, '请求判定原因', reason => identifier(reason, '判定原因'), 32);
  const segments = list(row.segments, '请求阶段段', item => evidenceFields(item, item, maxSeq), maxSeq);
  unique(segments, item => item.instance + '/' + item.episode, '请求阶段段');
  list(row.handoffs, '请求交接', item => handoffRecord(item, maxSeq), maxSeq);
  return row;
}

function handoffReviewRecord(row, maxSeq) {
  fields(row, ['handoffs', 'transfers', 'takeovers', 'failbacks', 'lateObservations', 'disposition', 'backupDuty']);
  integer(row.handoffs, '交接总数', 0, maxSeq);
  integer(row.takeovers, '接管次数', 0, maxSeq);
  integer(row.failbacks, '倒回次数', 0, maxSeq);
  integer(row.lateObservations, '迟到观察总数', 0, maxSeq);
  check(['no-transfer', 'pass', 'incomplete', 'violation'].includes(row.disposition), '交接结论无效');
  check(
    ['never-handed', 'verified', 'insufficient-evidence', 'violation', 'not-configured'].includes(row.backupDuty),
    '备份职责结论无效',
  );
  const transfers = list(row.transfers, '交接记录', item => handoffRecord(item, maxSeq), maxSeq);
  check(transfers.length === row.handoffs, '交接计数与明细不一致');
  return row;
}

export function validateReportShape(report) {
  fields(report, [
    'schema', 'run', 'capture', 'images', 'policy', 'verdict', 'outsidePolicyProbes',
    'lostRecords', 'stages', 'requests', 'handoffReview',
  ]);
  check(report.schema === 1, '归档报告版本无效');
  identifier(report.run, '演练编号');
  fields(report.capture, mandatoryTraceFields);
  check(report.capture.machine === 'x86_64' && report.capture.clock === 'monotonic-ns', '归档采集环境无效');
  const maxSeq = integer(report.capture.events, '采集事件数', 0, MAX_EVENTS);
  digest(report.capture.sha256);
  fields(report.policy, ['id', 'sha256']);
  identifier(report.policy.id, '审计规则编号');
  digest(report.policy.sha256);
  const images = list(report.images, '归档执行件', imageRecord, 64);
  unique(images, item => item.identity, '执行件 build ID');
  verdict(report.verdict);
  integer(report.outsidePolicyProbes, '范围外探针数', 0, maxSeq);
  integer(report.lostRecords, '丢失记录数');
  const stages = list(report.stages, '归档阶段', row => stageRecord(row, maxSeq), 128, 1);
  unique(stages, row => row.process + '/' + row.phase, '覆盖阶段');
  const requests = list(report.requests, '业务请求', row => requestRecord(row, maxSeq), maxSeq);
  unique(requests, item => item.request, '业务请求');
  handoffReviewRecord(report.handoffReview, maxSeq);
  return report;
}
