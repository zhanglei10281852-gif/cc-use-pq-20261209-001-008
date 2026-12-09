import { canonical, check, fields, identifier, integer, list, sha256, symbolName, unique } from '../contracts.js';

function target(row) {
  fields(row, ['role', 'symbol']);
  identifier(row.role, '执行件角色');
  symbolName(row.symbol);
  return row;
}

function targetKey({ role, symbol }) {
  return role + '/' + symbol;
}

function stage(row) {
  fields(row, ['process', 'phase', 'episodes', 'minimum', 'required', 'forbidden', 'context'], ['transfer']);
  identifier(row.process, '进程角色');
  identifier(row.phase, '业务阶段');
  integer(row.episodes, '最低阶段数', 1, 10000);
  integer(row.minimum, '每次最低命中数', 1, 100000);
  if (row.transfer !== undefined) {
    check(typeof row.transfer === 'boolean', 'transfer 需要布尔值');
  }
  const required = list(row.required, '预期路径', target, 128, 1);
  const forbidden = list(row.forbidden, '受限路径', target, 128);
  const context = list(row.context, '背景路径', target, 128);
  unique([...required, ...forbidden, ...context], targetKey, '阶段路径');
  return row;
}

function topology(value) {
  fields(value, ['primary', 'backup']);
  identifier(value.primary, '主进程角色');
  identifier(value.backup, '备进程角色');
  check(value.primary !== value.backup, '主备进程角色不能相同');
  return { primary: value.primary, backup: value.backup };
}

export class AuditPolicy {
  #stages;
  #digest;
  #id;
  #topology;

  constructor(value) {
    fields(value, ['id', 'stages'], ['topology']);
    this.#id = identifier(value.id, '审计规则编号');
    const stages = list(value.stages, '覆盖约定', stage, 128, 1);
    this.#stages = unique(stages, row => row.process + '/' + row.phase, '覆盖阶段');
    this.#topology = value.topology === undefined ? null : topology(value.topology);
    this.#digest = sha256(canonical(value));
  }

  match(process, phase) {
    return this.#stages.get(process + '/' + phase);
  }

  stages() {
    return Array.from(this.#stages.values());
  }

  topologyRole() {
    return this.#topology;
  }

  identity() {
    return { id: this.#id, sha256: this.#digest };
  }

  classify(stage, attribution) {
    if (attribution.status !== 'attributed') {
      return attribution.status;
    }
    const keyOf = symbol => targetKey({ role: attribution.role, symbol });
    const labels = [
      ['forbidden', stage.forbidden],
      ['required', stage.required],
      ['context', stage.context],
    ];
    const byTarget = new Map();
    for (const [label, rows] of labels) {
      for (const item of rows) {
        byTarget.set(targetKey(item), label);
      }
    }
    const outcomes = new Set(attribution.symbols.map(symbol => byTarget.get(keyOf(symbol)) ?? 'unclassified-symbol'));
    return outcomes.size === 1 ? outcomes.values().next().value : 'ambiguous-symbol';
  }
}

export function mergeVerdicts(verdicts) {
  if (verdicts.includes('violation')) {
    return 'violation';
  }
  if (verdicts.includes('incomplete')) {
    return 'incomplete';
  }
  return 'pass';
}
