import { canonical, check, integer } from '../contracts.js';
import { analyze } from './analyze.js';
import { sealReport } from './archive.js';

function mappingView(map) {
  return {
    id: map.id,
    image: map.image,
    start: map.start.toString(16),
    end: map.end.toString(16),
    offset: map.offset.toString(16),
  };
}

function serializeEvent(event, instance, attribution, detail) {
  const record = {
    seq: event.seq,
    ns: event.ns.toString(16),
    instance: instance.key,
    process: instance.role,
    kind: event.kind,
  };
  if (event.kind === 'probe') {
    record.tid = event.tid;
    record.pc = event.pc.toString(16);
    record.attribution = attribution;
    record.phase = detail;
  }
  if (event.kind === 'loss') {
    record.scope = event.scope;
    record.lost = event.lost;
  }
  if (event.kind === 'map') {
    record.mapping = mappingView(event.map);
  }
  if (event.kind === 'map-reset') {
    record.mappings = event.maps.map(mappingView);
  }
  if (event.kind === 'unmap') {
    record.mapId = event.id;
  }
  if (event.kind === 'phase-enter') {
    record.phase = event.phase;
    if (event.request !== undefined) {
      record.request = event.request;
    }
  }
  if (event.kind === 'phase-enter' || event.kind === 'phase-leave') {
    record.episode = event.episode;
    record.tid = event.tid;
    if (event.request !== undefined) {
      record.request = event.request;
    }
  }
  if (event.kind === 'handoff') {
    record.request = event.request;
    record.phase = event.phase;
    record.fromEpisode = event.fromEpisode;
    record.toEpisode = event.toEpisode;
    record.cause = event.cause;
    record.fromProcess = event.fromProcess;
    record.toProcess = event.toProcess;
  }
  return record;
}

async function rederive(manifest, envelope, observer) {
  const rederived = await analyze(manifest, observer);
  check(rederived.run === envelope.report.run, '采集演练编号与归档不一致');
  check(rederived.capture.sha256 === envelope.report.capture.sha256, '采集内容与归档不一致');
  check(rederived.policy.sha256 === envelope.report.policy.sha256, '规则与归档不一致');
  check(canonical(rederived.images) === canonical(envelope.report.images), '执行件目录与归档不一致');
  check(sealReport(rederived).digest === envelope.digest, '重查结论与归档不一致');
  return rederived;
}

export async function explain(manifest, envelope, first, last = first) {
  const lower = integer(first, '首事件序号', 1, envelope.report.capture.events);
  const upper = integer(last, '末事件序号', lower, envelope.report.capture.events);
  check(upper - lower < 128, '一次最多查看 128 条证据');
  const events = [];
  await rederive(manifest, envelope, (event, instance, attribution, detail) => {
    if (event.seq < lower || event.seq > upper) {
      return;
    }
    events.push(serializeEvent(event, instance, attribution, detail));
  });
  return {
    run: envelope.report.run,
    reportDigest: envelope.digest,
    traceDigest: envelope.report.capture.sha256,
    events,
  };
}

/**
 * 按原始业务请求追查：返回该请求跨进程各段、交接记录与全部探针证据，
 * 包括交接之前仍有效的段证据；同时复核整份归档摘要。
 */
export async function explainRequest(manifest, envelope, requestId) {
  const report = envelope.report;
  const requestView = report.requests?.find(item => item.request === requestId);
  check(requestView !== undefined, '归档报告中找不到业务请求：' + requestId);
  const maxSeq = report.capture.events;
  const segmentKeys = new Set(requestView.segments.map(segment => segment.instance + '\u0000' + segment.episode));
  const segmentWindows = requestView.segments.map(segment => ({
    instance: segment.instance,
    start: segment.firstSeq,
    end: segment.finalSeq === null ? maxSeq + 1 : segment.finalSeq,
  }));
  const events = [];
  await rederive(manifest, envelope, (event, instance, attribution, detail) => {
    let include = false;
    if (event.kind === 'handoff' && event.request === requestId) {
      include = true;
    }
    if ((event.kind === 'phase-enter' || event.kind === 'phase-leave') && event.request === requestId) {
      include = true;
    }
    if (event.kind === 'probe' && detail && segmentKeys.has(detail.instance + '\u0000' + detail.episode)) {
      include = true;
    }
    if (event.kind === 'loss') {
      include = segmentWindows.some(window => window.instance === instance.key
        && event.seq >= window.start && event.seq <= window.end);
    }
    if (include) {
      events.push(serializeEvent(event, instance, attribution, detail));
    }
  });
  return {
    run: report.run,
    reportDigest: envelope.digest,
    traceDigest: report.capture.sha256,
    request: requestView,
    events,
  };
}
