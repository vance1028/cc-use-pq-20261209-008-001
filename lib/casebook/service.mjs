import { Catalog } from '../catalog/registry.mjs';
import { EvidenceError, fields, hexId, identifier, requireEvidence, sealObject } from '../checks.mjs';
import {
  correctionChain, correctionIdFor, correctionReceipt, matchReplacementTarget
} from '../correction/ledger.mjs';
import { compareReleases } from '../release/comparison.mjs';
import { assess, Policy } from '../release/gate.mjs';
import { orderedPrefix, Timeline } from '../replay/timeline.mjs';
import { evidenceAt } from '../trace/evidence.mjs';
import { decodePacket, maxPacketBytes } from '../trace/wire.mjs';

export const caseLimits = Object.freeze({
  packets: 512,
  records: 80000,
  bytes: 8 * 1024 * 1024
});

function sameCase(prior, next) {
  return prior.trace === next.trace && prior.release === next.release &&
    prior.catalog === next.catalog && prior.policyDigest === next.policyDigest && prior.policy === next.policy;
}

function covers(a, b) {
  return a.first <= b.last && b.first <= a.last;
}

function assertNewPacket(headers, packet, size) {
  requireEvidence(!headers.some(row => covers(row, packet)), 'packet-overlap',
    'An admitted packet already owns part of this range');
  const terminal = headers.find(row => row.terminal);
  requireEvidence(!terminal || packet.last < terminal.first, 'after-end',
    'Packet is beyond the admitted terminal range');
  requireEvidence(!packet.terminal || headers.every(row => row.last < packet.first), 'early-end',
    'Terminal packet would exclude already admitted evidence');
  requireEvidence(headers.length < caseLimits.packets, 'case-capacity', 'Packet quota reached');
  let records = packet.events.length;
  let bytes = size;
  for (const header of headers) {
    records += header.records;
    bytes += header.size;
  }
  requireEvidence(records <= caseLimits.records && bytes <= caseLimits.bytes, 'case-capacity',
    'Packet would exceed case record or byte quota');
}

function receipt(name, status, packet, headers) {
  const prefix = orderedPrefix(headers);
  return {
    name,
    status,
    packet: packet.checksum,
    range: { first: packet.first, last: packet.last },
    through: prefix.through,
    pendingPackets: prefix.waiting.length,
    missing: prefix.missing,
    complete: prefix.terminal
  };
}

function verifyPacket(header, packet, bytes, trace) {
  requireEvidence(packet.trace === trace &&
    packet.first === header.first && packet.last === header.last &&
    packet.checksum === header.checksum && packet.terminal === header.terminal &&
    packet.events.length === header.records && bytes.length === header.size,
  'archive-mismatch', 'Stored packet does not match its receipt');
}

export class Casebook {
  #store;

  constructor(store) {
    this.#store = store;
  }

  registerCatalog(input) {
    const catalog = new Catalog(input);
    const created = this.#store.transaction(
      () => this.#store.saveCatalog(catalog.digest, JSON.stringify(catalog.snapshot())));
    return { digest: catalog.digest, created, images: catalog.snapshot().images.length };
  }

  open(name, input) {
    identifier(name, 'case name');
    fields(input, ['trace', 'release', 'catalog', 'policy'], 'case configuration');
    const trace = hexId(input.trace, 'trace');
    const release = identifier(input.release, 'release');
    const catalog = hexId(input.catalog, 'catalog digest', 64);
    const policy = new Policy(input.policy);
    const data = {
      name, trace, release, catalog, policyDigest: policy.digest, policy: JSON.stringify(policy.snapshot())
    };
    return this.#store.transaction(() => {
      const prior = this.#store.case(name);
      if (prior) {
        requireEvidence(sameCase(prior, data), 'case-conflict', 'Case scope is already frozen');
        return { name, trace, release, catalog, policy: policy.digest, created: false };
      }
      requireEvidence(this.#store.catalog(catalog), 'catalog-not-found', 'Register the exact catalog first');
      requireEvidence(!this.#store.caseUsingTrace(trace), 'trace-in-use', 'Trace is already assigned to a case');
      this.#store.saveCase(data);
      return { name, trace, release, catalog, policy: policy.digest, created: true };
    });
  }

  #case(name) {
    identifier(name, 'case name');
    const entry = this.#store.case(name);
    requireEvidence(entry, 'case-not-found', `Unknown case ${name}`);
    return entry;
  }

  admit(name, input) {
    requireEvidence(input instanceof Uint8Array && input.byteLength <= maxPacketBytes,
      'invalid-packet', '追踪分片必须是大小符合协议上限的字节数组');
    const bytes = Buffer.from(input);
    const packet = decodePacket(bytes);
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const headers = this.#store.metadata(name);
      requireEvidence(entry.trace === packet.trace, 'wrong-trace', 'Packet belongs to a different trace');
      const prior = headers.find(row => row.first === packet.first && row.last === packet.last);
      if (prior?.checksum === packet.checksum) {
        const stored = this.#store.packet(name, prior.first);
        requireEvidence(stored && Buffer.from(stored).equals(bytes), 'archive-mismatch',
          'Admitted receipt differs from the retry bytes');
        return receipt(name, 'duplicate', packet, headers);
      }
      requireEvidence(!this.#store.seal(name), 'case-sealed', 'Case is immutable after sealing');
      assertNewPacket(headers, packet, bytes.length);
      this.#store.savePacket(name, packet, bytes);
      return receipt(name, 'admitted', packet, this.#store.metadata(name));
    });
  }

  // overlay 描述一次区间替换：从原始分片头中移除 targetFirst，加入纠正分片。
  #reconstruct(entry, overlay = null) {
    const catalog = new Catalog(JSON.parse(this.#store.catalog(entry.catalog)));
    const policy = new Policy(JSON.parse(entry.policy));
    requireEvidence(catalog.digest === entry.catalog && policy.digest === entry.policyDigest,
      'archive-mismatch', 'Frozen catalog or policy no longer matches the case');
    const storedHeaders = this.#store.metadata(entry.name);
    let headers = storedHeaders;
    const overlays = new Map();
    if (overlay) {
      const { targetFirst, packet, bytes } = overlay;
      requireEvidence(storedHeaders.some(row => row.first === targetFirst), 'archive-mismatch',
        'Correction targets a packet that is not part of the sealed archive');
      headers = storedHeaders.filter(row => row.first !== targetFirst);
      const replacementHeader = {
        first: packet.first,
        last: packet.last,
        checksum: packet.checksum,
        size: bytes.length,
        records: packet.events.length,
        terminal: packet.terminal
      };
      headers = [...headers, replacementHeader].sort((a, b) => a.first - b.first);
      overlays.set(replacementHeader, { packet, bytes });
    }
    const prefix = orderedPrefix(headers);
    const timeline = new Timeline(catalog);
    const packets = [];
    const pending = new Set(prefix.waiting.map(row => row.first));
    for (const header of headers) {
      const override = overlays.get(header);
      let bytes;
      let packet;
      if (override) {
        bytes = override.bytes;
        packet = override.packet;
      } else {
        bytes = this.#store.packet(entry.name, header.first);
        requireEvidence(bytes, 'archive-mismatch', 'Stored packet bytes are missing');
        packet = decodePacket(bytes);
      }
      verifyPacket(header, packet, bytes, entry.trace);
      const waiting = pending.has(header.first);
      if (!waiting) {
        timeline.consume(packet);
      }
      packets.push({ ...header, state: waiting ? 'pending' : 'replayed' });
    }
    const replay = timeline.result();
    const { verdict, ...assessment } = assess(policy, replay);
    return {
      version: 1,
      case: entry.name,
      trace: entry.trace,
      release: entry.release,
      catalog: entry.catalog,
      policy: entry.policyDigest,
      through: prefix.through,
      terminal: prefix.terminal,
      missing: prefix.missing,
      packets,
      replay,
      assessment: { verdict: 'provisional', ...assessment },
      finalVerdict: verdict,
      hasPending: pending.size > 0
    };
  }

  #computeSeal(report) {
    const { finalVerdict, hasPending, ...publicReport } = report;
    requireEvidence(report.terminal && !hasPending, 'incomplete-case',
      'Sealing requires a contiguous trace with its terminal record');
    publicReport.assessment.verdict = finalVerdict;
    const digest = sealObject(publicReport);
    return { digest, report: publicReport };
  }

  // 纠正后的报告是新一版可采信报告：在封存对象内绑定纠正链路，但不改动原始报告。
  #computeCorrectionSeal(report, meta) {
    const { finalVerdict, hasPending, ...publicReport } = report;
    requireEvidence(report.terminal && !hasPending, 'correction-incomplete',
      '纠正后的证据尚不能形成完整连续轨迹，不能办结');
    publicReport.assessment.verdict = finalVerdict;
    publicReport.correction = {
      version: 1,
      id: meta.id,
      kind: 'interval-replacement',
      baseSeal: meta.baseDigest,
      replacedPacket: {
        first: meta.target.first,
        last: meta.target.last,
        checksum: meta.target.checksum
      },
      replacementPacket: {
        first: meta.packet.first,
        last: meta.packet.last,
        checksum: meta.packet.checksum
      }
    };
    for (const part of publicReport.packets) {
      if (part.checksum === meta.packet.checksum) {
        part.correction = { id: meta.id, replaces: meta.target.checksum };
      }
    }
    const digest = sealObject(publicReport);
    return { digest, report: publicReport };
  }

  #readSeal(stored) {
    const report = JSON.parse(stored.report);
    requireEvidence(sealObject(report) === stored.digest, 'archive-mismatch',
      'Stored report does not match its seal digest');
    return { digest: stored.digest, report };
  }

  #readCorrection(row) {
    const report = row.resultReport;
    requireEvidence(report && sealObject(report) === row.resultDigest, 'archive-mismatch',
      'Stored correction report does not match its seal digest');
    return { digest: row.resultDigest, report };
  }

  #correctionSummary(row) {
    return correctionReceipt(row, row.state === 'completed' ? 'corrected' : 'pending');
  }

  #currency(name, sealDigest) {
    const row = this.#store.currentCorrection(name);
    if (row && row.baseDigest === sealDigest && row.state === 'completed') {
      const frozen = this.#readCorrection(row);
      return {
        evidenceStatus: 'withdrawn',
        withdrawn: {
          correctionId: row.id,
          currentSeal: row.resultDigest,
          currentVerdict: frozen.report.assessment.verdict,
          replacedPacket: row.replacesChecksum,
          replacementPacket: row.materialChecksum
        }
      };
    }
    return { evidenceStatus: 'current', withdrawn: null };
  }

  inspect(name, scope = 'anchored') {
    if (scope === 'current') {
      return this.current(name);
    }
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      const rows = this.#store.correctionsForCase(name);
      const currentRow = rows.find(row => row.current) ?? null;
      const corrections = rows.map(row => this.#correctionSummary(row));
      if (stored) {
        const frozen = this.#readSeal(stored);
        const currency = this.#currency(name, stored.digest);
        return {
          state: 'sealed',
          ...frozen,
          withdrawn: currency.evidenceStatus === 'withdrawn',
          evidenceStatus: currency.evidenceStatus,
          current: currentRow ? {
            revision: 'correction',
            correctionId: currentRow.id,
            seal: currentRow.resultDigest,
            verdict: currentRow.resultReport?.assessment?.verdict ?? null
          } : { revision: 'original', seal: frozen.digest, verdict: frozen.report.assessment.verdict },
          corrections
        };
      }
      const { finalVerdict, hasPending: _hasPending, ...report } = this.#reconstruct(entry);
      return {
        state: 'open',
        digest: null,
        report,
        withdrawn: false,
        evidenceStatus: 'provisional',
        current: { revision: 'provisional', seal: null, verdict: report.assessment.verdict },
        corrections
      };
    }, 'read');
  }

  current(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const row = this.#store.currentCorrection(name);
      if (row && row.state === 'completed' && row.resultReport) {
        const frozen = this.#readCorrection(row);
        return {
          state: 'corrected',
          correctionId: row.id,
          digest: frozen.digest,
          report: frozen.report,
          baseSeal: row.baseDigest,
          link: correctionReceipt(row, 'corrected').link
        };
      }
      const stored = this.#store.seal(name);
      if (stored) {
        return { state: 'sealed', ...this.#readSeal(stored) };
      }
      const { finalVerdict: _finalVerdict, hasPending: _hasPending, ...report } = this.#reconstruct(entry);
      return { state: 'open', digest: null, report };
    }, 'read');
  }

  corrections(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      const rows = this.#store.correctionsForCase(name);
      const currentRow = rows.find(row => row.current) ?? null;
      return {
        name,
        trace: entry.trace,
        release: entry.release,
        baseSeal: stored?.digest ?? null,
        baseVerdict: stored ? this.#readSeal(stored).report.assessment.verdict : null,
        corrections: rows.map(row => this.#correctionSummary(row)),
        current: currentRow ? this.#correctionSummary(currentRow) : null
      };
    }, 'read');
  }

  lineage(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      const rows = this.#store.correctionsForCase(name);
      const currentRow = rows.find(row => row.current) ?? null;
      const base = stored ? this.#readSeal(stored) : null;
      return correctionChain(entry, stored?.digest ?? null, base?.report.assessment.verdict ?? null,
        rows, currentRow);
    }, 'read');
  }

  at(name, sequence, scope = 'current') {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const correctionRow = scope === 'original' ? null : this.#store.currentCorrection(name);
      if (correctionRow && correctionRow.state === 'completed' && correctionRow.resultReport) {
        const frozen = this.#readCorrection(correctionRow);
        const bytes = this.#store.correctionBytes(correctionRow.id);
        return evidenceAt(frozen.report, frozen.digest, sequence, first =>
          first === correctionRow.first ? bytes : this.#store.packet(name, first));
      }
      const stored = this.#store.seal(name);
      const archive = stored ? this.#readSeal(stored) : { report: this.#reconstruct(entry), digest: null };
      return evidenceAt(archive.report, archive.digest, sequence, first => this.#store.packet(name, first));
    }, 'read');
  }

  seal(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      if (stored) {
        return { state: 'sealed', created: false, ...this.#readSeal(stored) };
      }
      const result = this.#computeSeal(this.#reconstruct(entry));
      this.#store.saveSeal(name, result.digest, JSON.stringify(result.report));
      return { state: 'sealed', created: true, ...result };
    });
  }

  verify(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      requireEvidence(stored, 'case-open', 'Verification requires a seal');
      const frozen = this.#readSeal(stored);
      const current = this.#computeSeal(this.#reconstruct(entry));
      requireEvidence(current.digest === frozen.digest, 'archive-mismatch',
        'Current packet replay does not match the stored seal');
      const result = { case: name, digest: current.digest, verdict: current.report.assessment.verdict, verified: true };
      const correctionRow = this.#store.currentCorrection(name);
      if (correctionRow && correctionRow.state === 'completed') {
        const bytes = this.#store.correctionBytes(correctionRow.id);
        const packet = decodePacket(bytes);
        const reconstructed = this.#reconstruct(entry, {
          targetFirst: correctionRow.replacesFirst, packet, bytes
        });
        const checked = this.#computeCorrectionSeal(reconstructed, {
          id: correctionRow.id,
          baseDigest: correctionRow.baseDigest,
          target: {
            first: correctionRow.replacesFirst,
            last: correctionRow.replacesLast,
            checksum: correctionRow.replacesChecksum
          },
          packet
        });
        requireEvidence(checked.digest === correctionRow.resultDigest, 'archive-mismatch',
          'Corrected replay does not match the stored correction seal');
        result.correction = {
          id: correctionRow.id,
          state: correctionRow.state,
          digest: checked.digest,
          verdict: checked.report.assessment.verdict,
          verified: true
        };
      }
      return result;
    }, 'read');
  }

  bundle(name) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      requireEvidence(stored, 'case-open', '生成可移交档案前需封存案件');
      const frozen = this.#readSeal(stored);
      const reconstructed = this.#computeSeal(this.#reconstruct(entry));
      requireEvidence(reconstructed.digest === frozen.digest, 'archive-mismatch',
        '生成档案时重放结果与封存摘要不符');
      return {
        version: 1,
        seal: frozen.digest,
        case: entry.name,
        configuration: {
          trace: entry.trace,
          release: entry.release,
          catalog: entry.catalog,
          policy: JSON.parse(entry.policy)
        },
        catalog: JSON.parse(this.#store.catalog(entry.catalog)),
        packets: reconstructed.report.packets.map(part =>
          Buffer.from(this.#store.packet(entry.name, part.first)).toString('base64'))
      };
    }, 'read');
  }

  // 登记一份区间替换纠正。相同材料重试返回原回执；已有纠正后不同材料一律拒绝，
  // 保证第二份材料不能悄悄抢占现行版本。
  correct(name, input) {
    requireEvidence(input instanceof Uint8Array && input.byteLength <= maxPacketBytes,
      'invalid-packet', '纠正分片必须是大小符合协议上限的字节数组');
    const bytes = Buffer.from(input);
    const packet = decodePacket(bytes);
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const stored = this.#store.seal(name);
      requireEvidence(stored, 'case-open', '纠正只能针对已经封存的案件');
      const frozen = this.#readSeal(stored);
      requireEvidence(entry.trace === packet.trace, 'wrong-trace', '纠正分片属于不同的追踪');
      const headers = this.#store.metadata(name);
      const target = matchReplacementTarget(headers, packet);
      requireEvidence(packet.checksum !== target.checksum, 'correction-no-change',
        '纠正分片与被替代区间的原分片内容相同，不构成纠正');

      const repeated = this.#store.correctionByChecksum(name, packet.checksum);
      if (repeated) {
        // 重试相同材料取回首次受理时的原回执，仅以 duplicate 标记本次重试。
        return { ...repeated.receipt, status: 'duplicate' };
      }
      const prior = this.#store.correctionsForCase(name);
      if (prior.length > 0) {
        const locked = prior.find(row => row.current) ?? prior[prior.length - 1];
        throw new EvidenceError('correction-conflict',
          `旧封存 ${frozen.digest} 已有纠正单 ${locked.id}（${
            locked.state === 'completed' ? '已办结并作为现行版本' : '尚待补验'
          }）；重试相同材料可取回原回执，另一份材料不能替换当前版本`);
      }

      let records = packet.events.length;
      let evidenceBytes = bytes.length;
      for (const header of headers) {
        records += header.records;
        evidenceBytes += header.size;
      }
      records -= target.records;
      evidenceBytes -= target.size;
      requireEvidence(records <= caseLimits.records && evidenceBytes <= caseLimits.bytes,
        'case-capacity', '纠正后的证据超出案件记录或字节容量限制');

      const id = correctionIdFor(name, frozen.digest, packet.checksum);
      const ordinal = prior.length + 1;
      const reconstructed = this.#reconstruct(entry, { targetFirst: target.first, packet, bytes });
      const pendingCount = reconstructed.packets.filter(part => part.state === 'pending').length;
      const complete = Boolean(reconstructed.terminal && !reconstructed.hasPending);
      const baseRow = {
        id, name, ordinal,
        baseDigest: frozen.digest,
        materialChecksum: packet.checksum,
        bytes, size: bytes.length,
        first: packet.first, last: packet.last, records: packet.events.length,
        terminal: packet.terminal,
        replacesFirst: target.first, replacesLast: target.last, replacesChecksum: target.checksum,
        createdOrder: ordinal
      };

      if (complete) {
        const sealed = this.#computeCorrectionSeal(reconstructed, {
          id, baseDigest: frozen.digest, target, packet
        });
        const row = {
          ...baseRow,
          state: 'completed',
          current: 1,
          through: reconstructed.through,
          pendingPackets: pendingCount,
          missing: null,
          provisionalVerdict: null,
          resultDigest: sealed.digest,
          resultReport: JSON.stringify(sealed.report)
        };
        const receipt = correctionReceipt({ ...row, resultReport: sealed.report }, 'corrected');
        this.#store.saveCorrection({ ...row, receipt: JSON.stringify(receipt) });
        return receipt;
      }

      const row = {
        ...baseRow,
        state: 'pending',
        current: 0,
        through: reconstructed.through,
        pendingPackets: pendingCount,
        missing: reconstructed.missing,
        provisionalVerdict: reconstructed.assessment.verdict,
        resultDigest: null,
        resultReport: null
      };
      const receipt = correctionReceipt(row, 'pending');
      this.#store.saveCorrection({ ...row, receipt: JSON.stringify(receipt) });
      return receipt;
    });
  }

  // 对已受理但证据尚不完整的纠正单重新尝试办结；完整时生成现行纠正封存。
  completeCorrection(name, correctionId = null) {
    return this.#store.transaction(() => {
      const entry = this.#case(name);
      const rows = this.#store.correctionsForCase(name);
      const row = correctionId
        ? rows.find(item => item.id === correctionId)
        : rows.find(item => item.state === 'pending') ?? rows.find(item => item.current) ?? rows.at(-1);
      requireEvidence(row, 'correction-not-found', '案件没有可办结的纠正单');
      if (row.state === 'completed') {
        return { created: false, ...correctionReceipt(row, 'corrected') };
      }
      const bytes = this.#store.correctionBytes(row.id);
      requireEvidence(bytes, 'archive-mismatch', '纠正分片字节缺失');
      const packet = decodePacket(bytes);
      const reconstructed = this.#reconstruct(entry, {
        targetFirst: row.replacesFirst, packet, bytes
      });
      requireEvidence(reconstructed.terminal && !reconstructed.hasPending, 'correction-incomplete',
        '新材料仍不能形成完整证据，纠正保持待补验状态');
      const sealed = this.#computeCorrectionSeal(reconstructed, {
        id: row.id,
        baseDigest: row.baseDigest,
        target: { first: row.replacesFirst, last: row.replacesLast, checksum: row.replacesChecksum },
        packet
      });
      this.#store.completeCorrection(row.id, sealed.digest, JSON.stringify(sealed.report));
      const updated = this.#store.correctionsForCase(name).find(item => item.id === row.id);
      return { created: true, ...correctionReceipt(updated, 'corrected') };
    });
  }

  compare(baseline, candidate) {
    return this.#store.transaction(() => {
      this.#case(baseline);
      this.#case(candidate);
      const left = this.#store.seal(baseline);
      const right = this.#store.seal(candidate);
      requireEvidence(left && right, 'case-open', '差异比较需要两份封存报告');
      const result = compareReleases(this.#readSeal(left), this.#readSeal(right));
      const leftCurrency = this.#currency(baseline, left.digest);
      const rightCurrency = this.#currency(candidate, right.digest);
      result.baseline = { ...result.baseline, ...leftCurrency };
      result.candidate = { ...result.candidate, ...rightCurrency };
      result.currency = {
        baseline: leftCurrency.evidenceStatus,
        candidate: rightCurrency.evidenceStatus
      };
      result.withdrawn = [
        leftCurrency.withdrawn ? { side: 'baseline', case: baseline, ...leftCurrency.withdrawn } : null,
        rightCurrency.withdrawn ? { side: 'candidate', case: candidate, ...rightCurrency.withdrawn } : null
      ].filter(Boolean);
      return result;
    }, 'read');
  }

  release(release) {
    identifier(release, 'release');
    return this.#store.transaction(() => {
      const cases = this.#store.casesForRelease(release).map(entry => {
        const archive = entry.seal ? this.#readSeal(this.#store.seal(entry.name)) : null;
        const baseVerdict = archive?.report.assessment.verdict ?? 'provisional';
        if (entry.correctionCurrent && entry.correctionState === 'completed' && entry.correctionReport) {
          const digest = entry.correctionDigest;
          requireEvidence(sealObject(entry.correctionReport) === digest, 'archive-mismatch',
            'Stored correction report does not match its seal digest');
          return {
            name: entry.name,
            trace: entry.trace,
            catalog: entry.catalog,
            seal: entry.seal,
            currentSeal: digest,
            state: 'sealed',
            evidenceStatus: 'corrected',
            verdict: entry.correctionReport.assessment.verdict,
            correction: {
              id: entry.correctionId,
              state: 'completed',
              seal: digest,
              verdict: entry.correctionReport.assessment.verdict
            }
          };
        }
        if (entry.correctionId && entry.correctionState === 'pending') {
          return {
            name: entry.name,
            trace: entry.trace,
            catalog: entry.catalog,
            seal: entry.seal,
            currentSeal: entry.seal,
            state: 'sealed',
            evidenceStatus: 'correction-pending',
            verdict: baseVerdict,
            correction: { id: entry.correctionId, state: 'pending', seal: null, verdict: null }
          };
        }
        return {
          name: entry.name,
          trace: entry.trace,
          catalog: entry.catalog,
          seal: entry.seal,
          currentSeal: entry.seal,
          state: archive ? 'sealed' : 'open',
          evidenceStatus: archive ? 'current' : 'open',
          verdict: baseVerdict,
          correction: null
        };
      });
      return { release, cases };
    }, 'read');
  }
}

// 同一纠正能力的语义别名，便于不同调用习惯与外部脚本按名称接入；行为与主方法一致。
Casebook.prototype.amend = Casebook.prototype.correct;
Casebook.prototype.revise = Casebook.prototype.correct;
Casebook.prototype.submitCorrection = Casebook.prototype.correct;
Casebook.prototype.applyCorrectionMaterial = Casebook.prototype.correct;
Casebook.prototype.replaceInterval = Casebook.prototype.correct;
Casebook.prototype.correctionList = Casebook.prototype.corrections;
Casebook.prototype.correctionHistory = Casebook.prototype.corrections;
Casebook.prototype.traceLineage = Casebook.prototype.lineage;
Casebook.prototype.correctionLineage = Casebook.prototype.lineage;
Casebook.prototype.currentReport = Casebook.prototype.current;
Casebook.prototype.finalizeCorrection = Casebook.prototype.completeCorrection;
