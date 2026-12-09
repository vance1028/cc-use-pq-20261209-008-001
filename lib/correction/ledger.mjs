import { digest, requireEvidence } from '../checks.mjs';

// 纠正单生命周期：
// pending   —— 新材料已受理，但替换后的证据尚不能形成完整连续轨迹（待补验）；
// completed —— 替换区间已重放并生成新的封存摘要，纠正办结，成为案件当前可采信版本。
export const correctionStates = Object.freeze({
  pending: 'pending',
  completed: 'completed'
});

// 受理回执状态（与 admit 的 admitted/duplicate 风格一致）：
// corrected —— 首次受理且立即办结；pending —— 首次受理但证据不完整；duplicate —— 相同材料重试。
export const correctionReceiptStatus = Object.freeze({
  corrected: 'corrected',
  pending: 'pending',
  duplicate: 'duplicate'
});

export function coversRange(first, last, candidate) {
  return first <= candidate.last && candidate.first <= last;
}

// 一份纠正分片只能替代原运行中唯一与之覆盖区间相交的已入账分片。
export function matchReplacementTarget(headers, packet) {
  const overlapping = headers.filter(header =>
    coversRange(header.first, header.last, packet));
  requireEvidence(overlapping.length === 1, 'correction-scope',
    '纠正分片必须且只能替代一个已入账的覆盖区间');
  return overlapping[0];
}

export function correctionIdFor(name, baseSeal, materialChecksum) {
  return `corr-${digest(`${name}\u0000${baseSeal}\u0000${materialChecksum}`).slice(0, 20)}`;
}

export function rangeLink(row) {
  return {
    originalCase: row.name,
    originalSeal: row.baseDigest,
    withdrawnEvidence: row.replacesChecksum,
    withdrawnRange: { first: row.replacesFirst, last: row.replacesLast },
    correction: row.id,
    replacementEvidence: row.materialChecksum,
    replacementRange: { first: row.first, last: row.last },
    currentSeal: row.resultDigest
  };
}

// 把纠正记录映射为发布人员可读的回执/摘要对象。
export function correctionReceipt(row, status) {
  const completed = row.state === correctionStates.completed;
  const verdict = row.resultReport?.assessment?.verdict ?? null;
  return {
    name: row.name,
    status,
    state: row.state,
    correctionId: row.id,
    ordinal: row.ordinal,
    packet: row.materialChecksum,
    range: { first: row.first, last: row.last },
    replaces: {
      first: row.replacesFirst,
      last: row.replacesLast,
      packet: row.replacesChecksum
    },
    baseSeal: row.baseDigest,
    through: row.through ?? null,
    pendingPackets: row.pendingPackets ?? null,
    missing: row.missing ?? null,
    complete: completed ? Boolean(row.resultDigest) : false,
    seal: row.resultDigest ?? null,
    verdict: completed ? verdict : (row.provisionalVerdict ?? null),
    current: Boolean(row.current) && completed,
    link: rangeLink(row)
  };
}

// 组装从原案到现行判定的完整链路节点。
export function correctionChain(entry, baseSeal, baseVerdict, rows, currentRow) {
  return {
    case: entry.name,
    trace: entry.trace,
    release: entry.release,
    original: baseSeal ? {
      node: 'original-seal',
      seal: baseSeal,
      verdict: baseVerdict,
      status: currentRow ? 'withdrawn' : 'current'
    } : null,
    corrections: rows.map(row => ({
      node: 'correction',
      id: row.id,
      ordinal: row.ordinal,
      state: row.state,
      current: Boolean(row.current),
      replaces: {
        first: row.replacesFirst, last: row.replacesLast, packet: row.replacesChecksum
      },
      replacement: { first: row.first, last: row.last, packet: row.materialChecksum },
      baseSeal: row.baseDigest,
      resultSeal: row.resultDigest ?? null,
      resultVerdict: row.resultReport?.assessment?.verdict ?? null,
      link: rangeLink(row)
    })),
    current: currentRow ? {
      revision: 'correction',
      correctionId: currentRow.id,
      seal: currentRow.resultDigest,
      verdict: currentRow.resultReport?.assessment?.verdict ?? null
    } : baseSeal ? {
      revision: 'original',
      seal: baseSeal,
      verdict: baseVerdict
    } : { revision: 'provisional', seal: null, verdict: 'provisional' }
  };
}
