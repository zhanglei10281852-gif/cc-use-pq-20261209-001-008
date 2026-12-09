import { mergeVerdicts } from './policy.js';

const LATE_EVIDENCE_LIMIT = 20;

export function segmentKey(instanceKey, episode) {
  return instanceKey + '\u0000' + episode;
}

function emptySegmentSummary(segment, verdict, reasons) {
  return {
    process: segment.role,
    instance: segment.instanceKey,
    tid: segment.tid,
    phase: segment.phase,
    episode: segment.episode,
    request: segment.request,
    firstSeq: segment.firstSeq,
    finalSeq: segment.finalSeq,
    verdict,
    reasons,
    counts: {},
    evidence: {},
    lateProbes: 0,
  };
}

/**
 * 以业务请求为主线的阶段取证追踪。
 *
 * 每个请求由若干“段”组成：一次 phase-enter/leave 对应一个实际承接进程实例上的
 * 阶段实例。交接事件把同一请求在不同进程上的段连接起来，并声明交出/接入角色。
 * 交接之后旧承接者仍到达的探针只记在旧段上并标记 late，绝不并入新承接者的段。
 */
export class RequestTracker {
  #topology;
  #requests = new Map();
  #segments = new Map();
  #handoffs = [];
  #transferTargets = new Set();

  constructor(topology = null) {
    this.#topology = topology;
  }

  hasTransferTarget(process, phase) {
    return this.#transferTargets.has(process + '/' + phase);
  }

  enter({ seq, instance, event, evidence }) {
    const requestId = event.request ?? null;
    if (!requestId) {
      return null;
    }
    let request = this.#requests.get(requestId);
    if (!request) {
      request = { id: requestId, firstSeq: seq, lastSeq: seq, segments: [], handoffs: [] };
      this.#requests.set(requestId, request);
    }
    request.lastSeq = seq;
    const segment = {
      request: requestId,
      phase: event.phase,
      episode: event.episode,
      instanceKey: instance.key,
      role: instance.role,
      tid: event.tid,
      firstSeq: seq,
      finalSeq: null,
      evidence,
      lateProbes: 0,
      authoritative: true,
    };
    request.segments.push(segment);
    this.#segments.set(segmentKey(instance.key, event.episode), segment);
    return segment;
  }

  handoff(event, instance) {
    const record = {
      seq: event.seq,
      ns: event.ns.toString(16),
      pid: event.pid,
      recorder: { instance: instance.key, role: instance.role },
      request: event.request,
      phase: event.phase,
      fromEpisode: event.fromEpisode,
      toEpisode: event.toEpisode,
      cause: event.cause,
      fromProcess: event.fromProcess,
      toProcess: event.toProcess,
      lateObservations: [],
      lateProbeCount: 0,
    };
    this.#handoffs.push(record);
    let request = this.#requests.get(event.request);
    if (!request) {
      request = { id: event.request, firstSeq: event.seq, lastSeq: event.seq, segments: [], handoffs: [] };
      this.#requests.set(event.request, request);
    }
    request.lastSeq = Math.max(request.lastSeq, event.seq);
    request.handoffs.push(record);
    this.#transferTargets.add(event.toProcess + '/' + event.phase);
    return record;
  }

  /**
   * 记录探针与交接边界的关系。返回该探针是否属于“交接后的迟到观察”。
   */
  noteProbe(event, evidence, category, attribution) {
    const segment = this.#segments.get(segmentKey(evidence.identity.instance, evidence.identity.episode));
    if (!segment) {
      return false;
    }
    let late = false;
    for (const handoff of this.#handoffs) {
      if (handoff.request !== segment.request || handoff.phase !== segment.phase) {
        continue;
      }
      if (handoff.fromEpisode !== segment.episode || handoff.seq >= event.seq) {
        continue;
      }
      late = true;
      segment.lateProbes += 1;
      handoff.lateProbeCount += 1;
      if (handoff.lateObservations.length < LATE_EVIDENCE_LIMIT) {
        handoff.lateObservations.push({
          seq: event.seq,
          pc: event.pc.toString(16),
          category,
          role: attribution.role,
          symbols: [...(attribution.symbols ?? [])],
        });
      }
    }
    return late;
  }

  #resolveHandoff(handoff) {
    const issues = [];
    const findSegment = (episode, role, endpoint) => {
      const matches = [...this.#segments.values()].filter(
        segment => segment.request === handoff.request && segment.episode === episode,
      );
      if (matches.length === 0) {
        issues.push(endpoint + '-segment-not-found:' + episode);
        return null;
      }
      if (matches.length > 1) {
        issues.push(endpoint + '-segment-ambiguous:' + episode);
      }
      const segment = matches.find(item => item.role === role) ?? matches[0];
      if (segment.role !== role) {
        issues.push(endpoint + '-role-mismatch:' + episode + ':' + segment.role + '!=' + role);
      }
      return segment;
    };
    const from = findSegment(handoff.fromEpisode, handoff.fromProcess, 'from');
    const to = findSegment(handoff.toEpisode, handoff.toProcess, 'to');
    const view = {
      ...handoff,
      valid: issues.length === 0,
      issues,
      direction: handoff.fromProcess + '->' + handoff.toProcess,
      from: from ? this.#endpointView(from) : null,
      to: to ? this.#endpointView(to) : null,
      toVerdict: to?.evidence ? to.evidence.finish().verdict : 'incomplete',
      toReasons: to?.evidence ? to.evidence.finish().reasons : ['segment-without-policy-evidence'],
    };
    return { view, from, to };
  }

  #endpointView(segment) {
    return {
      role: segment.role,
      instance: segment.instanceKey,
      episode: segment.episode,
      firstSeq: segment.firstSeq,
      finalSeq: segment.finalSeq,
    };
  }

  #segmentView(segment, handoffViews) {
    const summary = segment.evidence
      ? segment.evidence.finish()
      : emptySegmentSummary(segment, 'incomplete', ['segment-without-policy-evidence']);
    let transferRole = 'standalone';
    let handoffSeq = null;
    for (const handoff of handoffViews) {
      const isIncoming = handoff.to?.instance === segment.instanceKey && handoff.to?.episode === segment.episode;
      const isOutgoing = handoff.from?.instance === segment.instanceKey && handoff.from?.episode === segment.episode;
      if (isIncoming) {
        transferRole = transferRole === 'outgoing' ? 'relay' : 'incoming';
        handoffSeq = handoff.seq;
      }
      if (isOutgoing) {
        transferRole = transferRole === 'incoming' ? 'relay' : 'outgoing';
        handoffSeq = handoffSeq ?? handoff.seq;
      }
    }
    return {
      ...summary,
      authoritative: segment.authoritative !== false,
      transferRole,
      handoffSeq,
    };
  }

  finish() {
    const resolved = this.#handoffs.map(handoff => this.#resolveHandoff(handoff));
    const handoffViews = resolved.map(item => item.view);

    // 有效交接后，接入段是所交接阶段职责的权威履行段；交出段若属于同一阶段
    // （旧承接者的此前尝试）则降为非权威。交接引用的更早阶段（如协商）对其
    // 自身阶段仍然有效，不能被交接动作否定。
    for (const { view, from, to } of resolved) {
      if (view.valid) {
        if (to) {
          to.authoritative = true;
        }
        if (from && from.phase === view.phase) {
          from.authoritative = false;
        }
      }
    }
    for (const segment of this.#segments.values()) {
      if (segment.authoritative === undefined) {
        segment.authoritative = true;
      }
    }

    const requests = [...this.#requests.values()]
      .sort((a, b) => a.firstSeq - b.firstSeq || a.id.localeCompare(b.id, 'en'))
      .map(request => {
        const handoffs = handoffViews.filter(handoff => handoff.request === request.id);
        const segments = request.segments
          .slice()
          .sort((a, b) => a.firstSeq - b.firstSeq)
          .map(segment => this.#segmentView(segment, handoffs));
        const authoritative = segments.filter(segment => segment.authoritative);
        const reasons = new Set(authoritative.flatMap(segment => segment.reasons));
        let verdict = mergeVerdicts(authoritative.map(segment => segment.verdict));
        for (const handoff of handoffs) {
          if (!handoff.valid) {
            reasons.add('handoff-reference-unresolved');
            verdict = 'incomplete';
          }
        }
        return {
          request: request.id,
          firstSeq: request.firstSeq,
          lastSeq: request.lastSeq,
          verdict,
          reasons: [...reasons].sort(),
          segments,
          handoffs,
        };
      });

    const review = this.#buildReview(handoffViews);
    return { requests, review };
  }

  #buildReview(handoffViews) {
    const topology = this.#topology;
    const takeovers = topology
      ? handoffViews.filter(handoff => handoff.toProcess === topology.backup).length
      : 0;
    const failbacks = topology
      ? handoffViews.filter(handoff => handoff.toProcess === topology.primary).length
      : 0;
    const lateObservations = handoffViews.reduce((total, handoff) => total + handoff.lateProbeCount, 0);

    let disposition = 'no-transfer';
    if (handoffViews.length > 0) {
      disposition = mergeVerdicts(handoffViews.map(handoff => (handoff.valid ? handoff.toVerdict : 'incomplete')));
    }

    let backupDuty = 'not-configured';
    if (topology) {
      const takeoverHandoffs = handoffViews.filter(handoff => handoff.toProcess === topology.backup);
      if (takeoverHandoffs.length === 0) {
        backupDuty = 'never-handed';
      } else if (!takeoverHandoffs.every(handoff => handoff.valid)) {
        backupDuty = 'insufficient-evidence';
      } else {
        const verdict = mergeVerdicts(takeoverHandoffs.map(handoff => handoff.toVerdict));
        backupDuty = verdict === 'pass' ? 'verified' : verdict === 'violation' ? 'violation' : 'insufficient-evidence';
      }
    }

    return {
      handoffs: handoffViews.length,
      transfers: handoffViews,
      takeovers,
      failbacks,
      lateObservations,
      disposition,
      backupDuty,
    };
  }
}
