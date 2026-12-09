import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { catalog } from '../fixtures/synthetic.mjs';
import {
  correctionConfig, storyRelease, storyPackets, peerTrace, cleanPeerEvents
} from '../fixtures/correction-scenario.mjs';
import { encodePacket } from '../lib/trace/wire.mjs';

// 端到端复现 pq-20261209-008-001 的纠正值班流程：
// 已封存候选案件（eligible）→ 内审凭独立摘要收档 → 一个分片选错观察窗口 →
// 仅替换错误区间的新分片把现行判定改为 blocked → 幂等回执与第二份纠正冲突 →
// 旧报告在比较中标记撤回 → 旧档案仍可凭原摘要离线核验 → 待补验情形可见。
const directory = mkdtempSync(join(tmpdir(), 'boreal-correction-demo-'));
const bin = fileURLToPath(new URL('../bin/boreal.mjs', import.meta.url));
const db = join(directory, 'release.sqlite');

function write(name, body) {
  const path = join(directory, name);
  writeFileSync(path, body);
  return path;
}

function run(...args) {
  const child = spawnSync(process.execPath, [bin, '--db', db, ...args], {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024
  });
  if (child.error) {
    throw child.error;
  }
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}

function runExpectError(...args) {
  const child = spawnSync(process.execPath, [bin, '--db', db, ...args], {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024
  });
  assert.notEqual(child.status, 0);
  return JSON.parse(child.stderr);
}

function checkBundle(bundlePath, seal) {
  const child = spawnSync(process.execPath, [bin, 'check-bundle', bundlePath, seal], {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024
  });
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}

try {
  write('catalog.json', JSON.stringify(catalog));
  run('catalog', join(directory, 'catalog.json'));

  const packets = storyPackets();
  write('story.json', JSON.stringify(correctionConfig()));
  const bad = write('story-bad-window.brl', packets.bad);
  const tail = write('story-valid-tail.brl', packets.tail);
  const corrected = write('story-corrected-window.brl', packets.corrected);
  const alternative = write('story-second-correction.brl', packets.alternative);
  write('peer.json', JSON.stringify(correctionConfig(peerTrace)));
  write('peer.brl', encodePacket(peerTrace, cleanPeerEvents()));
  write('pending.json', JSON.stringify(correctionConfig('5'.repeat(32))));
  const pendingPackets = storyPackets('5'.repeat(32));
  const pendingBad = write('pending-bad.brl', pendingPackets.bad);
  const pendingTail = write('pending-tail.brl', pendingPackets.tail);
  const pendingIncomplete = write('pending-incomplete.brl', pendingPackets.incomplete);

  // 1. 原运行：乱序接收后封存，错误窗口把回退签名错记为 pqc 成功 → eligible。
  assert.equal(run('open', 'story', join(directory, 'story.json')).created, true);
  run('admit', 'story', tail);
  run('admit', 'story', bad);
  const original = run('seal', 'story');
  assert.equal(original.report.assessment.verdict, 'eligible');
  const originalSeal = original.digest;
  const bundle = run('bundle', 'story');
  const bundlePath = write('story-bundle.json', JSON.stringify(bundle));
  const auditDelivery = checkBundle(bundlePath, originalSeal);
  assert.equal(auditDelivery.verified, true);
  assert.equal(auditDelivery.verdict, 'eligible');
  console.log('1) 原案封存并交付内审:', {
    case: 'story', verdict: original.report.assessment.verdict, seal: originalSeal
  });
  console.log('   内审独立摘要核验:', auditDelivery.seal, auditDelivery.verdict, 'verified=' + auditDelivery.verified);

  // 2. 采集方纠正：仅替换错误覆盖区间 1..5，其他分片不动。
  const receipt = run('correct', 'story', corrected);
  assert.equal(receipt.status, 'corrected');
  assert.equal(receipt.verdict, 'blocked');
  assert.equal(receipt.replaces.packet, original.report.packets[0]?.checksum ?? receipt.replaces.packet);
  console.log('2) 登记区间替换纠正:', JSON.stringify({
    status: receipt.status, correctionId: receipt.correctionId,
    replaces: receipt.replaces, replacement: { packet: receipt.packet, range: receipt.range },
    baseSeal: receipt.baseSeal, currentSeal: receipt.seal, verdict: receipt.verdict
  }, null, 2));

  // 3. 相同材料重试取回原回执；第二份不同材料被拒绝，不能抢占现行版本。
  const retry = run('correct', 'story', corrected);
  assert.equal(retry.status, 'duplicate');
  assert.equal(retry.correctionId, receipt.correctionId);
  assert.equal(retry.seal, receipt.seal);
  const conflict = runExpectError('correct', 'story', alternative);
  assert.equal(conflict.error, 'correction-conflict');
  console.log('3) 重试相同材料 ->', retry.status, retry.correctionId,
    '; 第二份材料 ->', conflict.error);

  // 4. 发布人员从原案追查现行判定与撤回联系。
  const inspect = run('inspect', 'story');
  assert.equal(inspect.digest, originalSeal);
  assert.equal(inspect.withdrawn, true);
  assert.equal(inspect.current.verdict, 'blocked');
  const lineage = run('lineage', 'story');
  assert.equal(lineage.original.status, 'withdrawn');
  assert.equal(lineage.current.verdict, 'blocked');
  const current = run('current', 'story');
  assert.equal(current.report.assessment.verdict, 'blocked');
  assert.deepEqual(current.report.assessment.operations[0].reasons, ['fallback-budget-exceeded']);
  const release = run('release', storyRelease);
  const storyRow = release.cases.find(item => item.name === 'story');
  assert.equal(storyRow.verdict, 'blocked');
  assert.equal(storyRow.evidenceStatus, 'corrected');
  console.log('4) 发行视图现行判定:', {
    verdict: storyRow.verdict, evidenceStatus: storyRow.evidenceStatus, currentSeal: storyRow.currentSeal
  });
  console.log('   撤回链路:', JSON.stringify(lineage.corrections[0].link, null, 2));

  // 5. 旧报告参与发行比较：清楚显示已撤回，统计仍来自旧报告。
  run('open', 'peer', join(directory, 'peer.json'));
  run('admit', 'peer', join(directory, 'peer.brl'));
  run('seal', 'peer');
  const compare = run('compare', 'story', 'peer');
  assert.equal(compare.comparable, true);
  assert.equal(compare.baseline.evidenceStatus, 'withdrawn');
  assert.equal(compare.baseline.withdrawn.currentSeal, receipt.seal);
  assert.equal(compare.baseline.withdrawn.currentVerdict, 'blocked');
  console.log('5) compare story vs peer:', JSON.stringify({
    comparable: compare.comparable, currency: compare.currency,
    baselineWithdrawn: compare.baseline.withdrawn
  }, null, 2));

  // 6. 纠正办结后，内审仍用当初独立取得的摘要核验旧档案，结果与交付一致。
  const auditAfter = checkBundle(bundlePath, originalSeal);
  assert.equal(auditAfter.verified, true);
  assert.equal(auditAfter.seal, originalSeal);
  assert.equal(auditAfter.verdict, 'eligible');
  const verify = run('verify', 'story');
  assert.equal(verify.verdict, 'eligible');
  assert.equal(verify.correction.verdict, 'blocked');
  console.log('6) 纠正后旧档案离线核验仍为:', auditAfter.verdict, auditAfter.seal,
    '; 库内 verify 原案=' + verify.verdict, '纠正案=' + verify.correction.verdict);

  // 7. 待补验情形：纠正材料只覆盖 1..4，替换后留下序号 5 缺口。
  run('open', 'pending-story', join(directory, 'pending.json'));
  run('admit', 'pending-story', pendingTail);
  run('admit', 'pending-story', pendingBad);
  run('seal', 'pending-story');
  const pendingReceipt = run('correct', 'pending-story', pendingIncomplete);
  assert.equal(pendingReceipt.state, 'pending');
  assert.equal(pendingReceipt.complete, false);
  assert.deepEqual(pendingReceipt.missing, { first: 5, last: 5 });
  const releaseAll = run('release', storyRelease);
  const pendingRow = releaseAll.cases.find(item => item.name === 'pending-story');
  assert.equal(pendingRow.evidenceStatus, 'correction-pending');
  assert.equal(pendingRow.verdict, 'eligible');
  console.log('7) 待补验纠正:', {
    status: pendingReceipt.status, missing: pendingReceipt.missing,
    releaseEvidenceStatus: pendingRow.evidenceStatus
  });

  console.log('\n纠正流程演示全部断言通过：原案可追查现行阻塞判定，撤回链路完整，');
  console.log('幂等与冲突规则生效，待补验/已纠正可区分，旧档案离线核验与当初交付一致。');
} finally {
  rmSync(directory, { recursive: true, force: true });
}
