import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { CaseStore } from '../lib/casebook/store.mjs';
import { Casebook } from '../lib/casebook/service.mjs';
import { Catalog } from '../lib/catalog/registry.mjs';
import { verifyPortable } from '../lib/archive/portable.mjs';
import { decodePacket, encodePacket } from '../lib/trace/wire.mjs';
import { catalog } from '../fixtures/synthetic.mjs';
import {
  correctionConfig, storyRelease, storyPackets, peerTrace
} from '../fixtures/correction-scenario.mjs';

const script = fileURLToPath(new URL('../bin/boreal.mjs', import.meta.url));

function workspace(t) {
  const dir = mkdtempSync(join(tmpdir(), 'boreal-correction-'));
  const stores = [];
  t.after(() => {
    for (const store of stores) {
      store.close();
    }
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, path: join(dir, 'records.sqlite'), stores };
}

function inMemory(t) {
  const store = new CaseStore(':memory:');
  t.after(() => store.close());
  return { store, api: new Casebook(store) };
}

// 搭建任务主场景：错误窗口分片 A + 有效尾部分片 B，封存为 eligible，
// 并导出可移交档案（模拟值班人员发给内审的那份）。
function sealedStory(t, { file = false } = {}) {
  const fixture = file ? workspace(t) : null;
  const store = fixture ? new CaseStore(fixture.path) : new CaseStore(':memory:');
  if (fixture) {
    fixture.stores.push(store);
  } else {
    t.after(() => store.close());
  }
  const api = new Casebook(store);
  const registered = api.registerCatalog(catalog);
  assert.equal(registered.created, true);
  api.open('story', correctionConfig());
  const packets = storyPackets();
  // 乱序抵达：尾部先到，错误窗口后到。
  const pending = api.admit('story', packets.tail);
  assert.equal(pending.through, 0);
  assert.equal(pending.pendingPackets, 1);
  const completed = api.admit('story', packets.bad);
  assert.equal(completed.complete, true);
  const sealed = api.seal('story');
  assert.equal(sealed.report.assessment.verdict, 'eligible');
  const bundle = api.bundle('story');
  return { fixture, store, api, packets, sealed, bundle };
}

test('区间替换纠正把合格原案改为阻塞，并绑定原封存、被撤回分片与新判定的链路', t => {
  const { api, packets, sealed, bundle } = sealedStory(t);
  const oldChecksum = decodePacket(packets.bad).checksum;
  const newChecksum = decodePacket(packets.corrected).checksum;
  assert.notEqual(oldChecksum, newChecksum);

  // 内审在纠正前已用独立渠道摘要核验过原档案。
  const auditBefore = verifyPortable(bundle, sealed.digest);
  assert.equal(auditBefore.verified, true);
  assert.equal(auditBefore.seal, sealed.digest);
  assert.equal(auditBefore.verdict, 'eligible');

  const receipt = api.correct('story', packets.corrected);
  assert.equal(receipt.status, 'corrected');
  assert.equal(receipt.state, 'completed');
  assert.equal(receipt.complete, true);
  assert.equal(receipt.current, true);
  assert.match(receipt.correctionId, /^corr-[0-9a-f]{20}$/);
  assert.equal(receipt.packet, newChecksum);
  assert.deepEqual(receipt.range, { first: 1, last: 5 });
  assert.deepEqual(receipt.replaces, { first: 1, last: 5, packet: oldChecksum });
  assert.equal(receipt.baseSeal, sealed.digest);
  assert.equal(receipt.verdict, 'blocked');
  assert.ok(receipt.seal && receipt.seal !== sealed.digest);

  // 链路把当前可采信判定和被撤回证据连起来。
  assert.deepEqual(receipt.link, {
    originalCase: 'story',
    originalSeal: sealed.digest,
    withdrawnEvidence: oldChecksum,
    withdrawnRange: { first: 1, last: 5 },
    correction: receipt.correctionId,
    replacementEvidence: newChecksum,
    replacementRange: { first: 1, last: 5 },
    currentSeal: receipt.seal
  });

  // 当前报告是纠正后的新封存报告：该区间的回退调用计入 fallback，触发预算。
  const current = api.current('story');
  assert.equal(current.state, 'corrected');
  assert.equal(current.digest, receipt.seal);
  assert.equal(current.report.assessment.verdict, 'blocked');
  const sign = current.report.assessment.operations[0];
  assert.equal(sign.accepted, 1);
  assert.equal(sign.fallback, 1);
  assert.deepEqual(sign.reasons, ['fallback-budget-exceeded']);
  assert.equal(current.report.correction.id, receipt.correctionId);
  assert.equal(current.report.correction.baseSeal, sealed.digest);
  assert.equal(current.report.correction.replacedPacket.checksum, oldChecksum);
  assert.equal(current.report.correction.replacementPacket.checksum, newChecksum);
  const replacedPart = current.report.packets.find(part => part.checksum === newChecksum);
  assert.equal(replacedPart.correction.id, receipt.correctionId);
  assert.equal(replacedPart.correction.replaces, oldChecksum);
  // 未被替换的尾部分片仍是原运行证据，校验和不变。
  const tailChecksum = decodePacket(packets.tail).checksum;
  assert.ok(current.report.packets.some(part => part.checksum === tailChecksum && part.state === 'replayed'));

  // 原案视图仍返回原始封存报告，但清楚标注已撤回并给出当前版本指针。
  const anchored = api.inspect('story');
  assert.equal(anchored.state, 'sealed');
  assert.equal(anchored.digest, sealed.digest);
  assert.equal(anchored.report.assessment.verdict, 'eligible');
  assert.equal(anchored.withdrawn, true);
  assert.equal(anchored.evidenceStatus, 'withdrawn');
  assert.equal(anchored.current.revision, 'correction');
  assert.equal(anchored.current.seal, receipt.seal);
  assert.equal(anchored.current.verdict, 'blocked');

  const ledger = api.corrections('story');
  assert.equal(ledger.baseSeal, sealed.digest);
  assert.equal(ledger.baseVerdict, 'eligible');
  assert.equal(ledger.corrections.length, 1);
  assert.equal(ledger.current.correctionId, receipt.correctionId);
  const chain = api.lineage('story');
  assert.equal(chain.original.status, 'withdrawn');
  assert.equal(chain.original.verdict, 'eligible');
  assert.equal(chain.current.revision, 'correction');
  assert.equal(chain.corrections[0].link.withdrawnEvidence, oldChecksum);
});

test('纠正办结后原始档案仍可用原封存摘要离线核验，原始分片与原封存未被改写', t => {
  const { store, api, packets, sealed, bundle } = sealedStory(t);
  const originalBytes = store.packet('story', 1);
  assert.ok(Buffer.from(originalBytes).equals(packets.bad));

  api.correct('story', packets.corrected);

  // 数据库内原封存核验依旧通过，且追加核验纠正封存。
  const verified = api.verify('story');
  assert.equal(verified.case, 'story');
  assert.equal(verified.digest, sealed.digest);
  assert.equal(verified.verdict, 'eligible');
  assert.equal(verified.verified, true);
  assert.equal(verified.correction.verified, true);
  assert.equal(verified.correction.verdict, 'blocked');

  // 原始分片字节原样保留。
  assert.ok(Buffer.from(store.packet('story', 1)).equals(packets.bad));
  assert.ok(Buffer.from(store.packet('story', 6)).equals(packets.tail));
  assert.equal(store.seal('story').digest, sealed.digest);

  // 内审拿到的那份完整档案（含全部分片、目录、策略）用当初独立取得的摘要
  // 离线重放，结果与交付时一致：仍是 eligible、同一摘要、同一证据。
  const reAudit = verifyPortable(bundle, sealed.digest);
  assert.deepEqual(reAudit, {
    case: 'story',
    release: 'correction-20261209',
    trace: '4'.repeat(32),
    catalog: reAudit.catalog,
    policy: reAudit.policy,
    seal: sealed.digest,
    through: 10,
    verdict: 'eligible',
    packetCount: 2,
    verified: true
  });
  // 重新导出的原档案内容与首次交付一致。
  const bundleAgain = api.bundle('story');
  assert.equal(bundleAgain.seal, sealed.digest);
  assert.deepEqual(bundleAgain.packets, bundle.packets);
});

test('相同纠正材料重试取回原回执；第二份不同材料被拒绝且不能抢占现行版本', t => {
  const { api, packets } = sealedStory(t);
  const first = api.correct('story', packets.corrected);
  const retry = api.correct('story', Buffer.from(packets.corrected));
  assert.equal(retry.status, 'duplicate');
  assert.equal(retry.correctionId, first.correctionId);
  assert.equal(retry.packet, first.packet);
  assert.equal(retry.seal, first.seal);
  assert.equal(retry.verdict, first.verdict);
  assert.deepEqual(retry.link, first.link);

  // 另一份不同的纠正材料不得悄悄接管当前版本。
  assert.throws(() => api.correct('story', packets.alternative), { code: 'correction-conflict' });
  const after = api.corrections('story');
  assert.equal(after.corrections.length, 1);
  assert.equal(after.current.correctionId, first.correctionId);
  const release = api.release(storyRelease);
  const story = release.cases.find(item => item.name === 'story');
  assert.equal(story.verdict, 'blocked');
  assert.equal(story.evidenceStatus, 'corrected');
  assert.equal(story.currentSeal, first.seal);
  const current = api.current('story');
  assert.equal(current.digest, first.seal);
  assert.equal(current.report.assessment.operations[0].fallback, 1);

  // 对未封存案件登记纠正必须先封存。
  const { api: openApi } = inMemory(t);
  openApi.registerCatalog(catalog);
  openApi.open('draft', correctionConfig('7'.repeat(32)));
  assert.throws(() => openApi.correct('draft', packets.corrected), { code: 'case-open' });
});

test('新材料不能形成完整证据时标记待补验，与已纠正状态明确区分', t => {
  const { api, packets } = sealedStory(t);
  // 主案件是完整纠正：已纠正。
  const done = api.correct('story', packets.corrected);
  assert.equal(done.state, 'completed');

  // 另一个案件：替换分片只覆盖 1..4，移除原 [1..5] 后留下序号 5 缺口。
  api.registerCatalog(catalog);
  api.open('pending-story', correctionConfig('5'.repeat(32)));
  const pendingPackets = storyPackets('5'.repeat(32));
  api.admit('pending-story', pendingPackets.tail);
  api.admit('pending-story', pendingPackets.bad);
  const pendingSeal = api.seal('pending-story');
  assert.equal(pendingSeal.report.assessment.verdict, 'eligible');

  const pending = api.correct('pending-story', pendingPackets.incomplete);
  assert.equal(pending.status, 'pending');
  assert.equal(pending.state, 'pending');
  assert.equal(pending.complete, false);
  assert.equal(pending.seal, null);
  assert.equal(pending.verdict, 'provisional');
  assert.deepEqual(pending.missing, { first: 5, last: 5 });
  assert.equal(pending.pendingPackets, 1);
  assert.equal(pending.current, false);

  const ledger = api.corrections('pending-story');
  assert.equal(ledger.current, null);
  assert.equal(ledger.corrections[0].state, 'pending');
  const anchored = api.inspect('pending-story');
  assert.equal(anchored.digest, pendingSeal.digest);
  assert.equal(anchored.withdrawn, false);
  assert.equal(anchored.corrections[0].state, 'pending');

  // 发行列表同时呈现两种情况：story 已纠正为阻塞；pending-story 仍以原封存判定
  // 为现行结论，但明确挂着待补验纠正。
  const release = api.release(storyRelease);
  const byName = Object.fromEntries(release.cases.map(item => [item.name, item]));
  assert.equal(byName.story.evidenceStatus, 'corrected');
  assert.equal(byName.story.verdict, 'blocked');
  assert.equal(byName['pending-story'].evidenceStatus, 'correction-pending');
  assert.equal(byName['pending-story'].verdict, 'eligible');
  assert.equal(byName['pending-story'].correction.state, 'pending');
  assert.equal(byName['pending-story'].currentSeal, pendingSeal.digest);

  // 待补验纠正不产生撤回标记：旧报告仍按现行报告参与比较。
  api.open('peer', correctionConfig(peerTrace));
  api.admit('peer', packets.peer);
  api.seal('peer');
  const pendingCompare = api.compare('pending-story', 'peer');
  assert.equal(pendingCompare.baseline.evidenceStatus, 'current');
  assert.equal(pendingCompare.baseline.withdrawn, null);

  // 显式办结在证据仍不完整时给出稳定错误，而不是生成假封存。
  assert.throws(() => api.completeCorrection('pending-story'), { code: 'correction-incomplete' });
});

test('纠正办结后旧报告参与发行比较时清楚显示已撤回并指向现行判定', t => {
  const { api, packets } = sealedStory(t);
  const receipt = api.correct('story', packets.corrected);
  api.open('peer', correctionConfig(peerTrace));
  api.admit('peer', packets.peer);
  api.seal('peer');

  const delta = api.compare('story', 'peer');
  assert.equal(delta.comparable, true);
  assert.deepEqual(delta.constraints, []);
  assert.equal(delta.currency.baseline, 'withdrawn');
  assert.equal(delta.currency.candidate, 'current');
  assert.equal(delta.baseline.evidenceStatus, 'withdrawn');
  assert.equal(delta.baseline.verdict, 'eligible'); // 旧报告自身的原始判定保持不变
  assert.deepEqual(delta.baseline.withdrawn, {
    correctionId: receipt.correctionId,
    currentSeal: receipt.seal,
    currentVerdict: 'blocked',
    replacedPacket: decodePacket(packets.bad).checksum,
    replacementPacket: receipt.packet
  });
  assert.equal(delta.candidate.evidenceStatus, 'current');
  assert.equal(delta.candidate.withdrawn, null);
  assert.equal(delta.withdrawn.length, 1);
  assert.equal(delta.withdrawn[0].side, 'baseline');
  // 比较仍基于旧报告提供可追溯原始统计（两份运行的 sign 样本均为 2 个 pqc）。
  const sign = delta.operations.find(operation => operation.name === 'sign');
  assert.equal(sign.state, 'comparable');
  assert.deepEqual(sign.change, { accepted: 0, fallback: 0, errors: 0, cancelled: 0, abandoned: 0 });
});

test('at 可从当前判定追到替代分片，original 范围仍可查被撤回的旧证据', t => {
  const { api, packets } = sealedStory(t);
  api.correct('story', packets.corrected);
  const newChecksum = decodePacket(packets.corrected).checksum;
  const oldChecksum = decodePacket(packets.bad).checksum;

  const currentAt = api.at('story', 3);
  assert.equal(currentAt.state, 'replayed');
  assert.equal(currentAt.packet, newChecksum);
  assert.equal(currentAt.seal, api.current('story').digest);
  assert.equal(currentAt.record.type, 'enter');
  assert.equal(currentAt.calls[0].mode, 'legacy'); // 纠正后的真实归属：回退签名
  assert.equal(currentAt.calls[0].entryPacket, newChecksum);

  const originalAt = api.at('story', 3, 'original');
  assert.equal(originalAt.state, 'replayed');
  assert.equal(originalAt.packet, oldChecksum);
  assert.equal(originalAt.calls[0].mode, 'pqc'); // 错误窗口当初的错记
});

test('纠正台账与现行版本跨连接持久化，重开后新旧封存均可核验', t => {
  const fixture = workspace(t);
  const first = new CaseStore(fixture.path);
  let receipt;
  let sealed;
  try {
    const api = new Casebook(first);
    api.registerCatalog(catalog);
    api.open('story', correctionConfig());
    const packets = storyPackets();
    api.admit('story', packets.bad);
    api.admit('story', packets.tail);
    sealed = api.seal('story');
    receipt = api.correct('story', packets.corrected);
  } finally {
    first.close();
  }

  const reopened = new CaseStore(fixture.path);
  fixture.stores.push(reopened);
  const nextApi = new Casebook(reopened);
  const ledger = nextApi.corrections('story');
  assert.equal(ledger.corrections.length, 1);
  assert.equal(ledger.corrections[0].correctionId, receipt.correctionId);
  assert.equal(ledger.corrections[0].state, 'completed');
  assert.equal(nextApi.current('story').digest, receipt.seal);
  const verified = nextApi.verify('story');
  assert.equal(verified.digest, sealed.digest);
  assert.equal(verified.verdict, 'eligible');
  assert.equal(verified.correction.digest, receipt.seal);
  assert.equal(verified.correction.verdict, 'blocked');
  const release = nextApi.release(storyRelease);
  assert.equal(release.cases[0].verdict, 'blocked');
  assert.equal(release.cases[0].evidenceStatus, 'corrected');
});

function cli(t, dir, args) {
  const child = spawnSync(process.execPath, [script, '--db', join(dir, 'cli.sqlite'), ...args], {
    encoding: 'utf8', maxBuffer: 4 * 1024 * 1024
  });
  return child;
}

test('CLI 走完整纠正流程：回执幂等、冲突报错、发行与比较显示撤回、原摘要仍可核验', t => {
  const fixture = workspace(t);
  const { dir } = fixture;
  const configPath = join(dir, 'story.json');
  writeFileSync(configPath, JSON.stringify(correctionConfig()));
  writeFileSync(join(dir, 'catalog.json'), JSON.stringify(catalog));
  const packets = storyPackets();
  const badPath = join(dir, 'bad.brl');
  const tailPath = join(dir, 'tail.brl');
  const correctedPath = join(dir, 'corrected.brl');
  const altPath = join(dir, 'alt.brl');
  writeFileSync(badPath, packets.bad);
  writeFileSync(tailPath, packets.tail);
  writeFileSync(correctedPath, packets.corrected);
  writeFileSync(altPath, packets.alternative);

  const catalogRun = cli(t, dir, ['catalog', join(dir, 'catalog.json')]);
  assert.equal(catalogRun.status, 0, catalogRun.stderr);
  assert.equal(JSON.parse(catalogRun.stdout).digest, new Catalog(catalog).digest);
  const opened = cli(t, dir, ['open', 'story', configPath]);
  assert.equal(opened.status, 0, opened.stderr);
  assert.equal(JSON.parse(opened.stdout).created, true);
  assert.equal(cli(t, dir, ['admit', 'story', tailPath]).status, 0);
  assert.equal(cli(t, dir, ['admit', 'story', badPath]).status, 0);
  const sealedRun = cli(t, dir, ['seal', 'story']);
  assert.equal(sealedRun.status, 0, sealedRun.stderr);
  const sealed = JSON.parse(sealedRun.stdout);
  assert.equal(sealed.report.assessment.verdict, 'eligible');

  const bundleRun = cli(t, dir, ['bundle', 'story']);
  assert.equal(bundleRun.status, 0, bundleRun.stderr);
  const bundle = JSON.parse(bundleRun.stdout);
  const bundlePath = join(dir, 'bundle.json');
  writeFileSync(bundlePath, JSON.stringify(bundle));
  const audit = spawnSync(process.execPath, [script, 'check-bundle', bundlePath, sealed.digest], {
    encoding: 'utf8'
  });
  assert.equal(audit.status, 0, audit.stderr);
  assert.equal(JSON.parse(audit.stdout).verdict, 'eligible');

  const correctRun = cli(t, dir, ['correct', 'story', correctedPath]);
  assert.equal(correctRun.status, 0, correctRun.stderr);
  const receipt = JSON.parse(correctRun.stdout);
  assert.equal(receipt.status, 'corrected');
  assert.equal(receipt.verdict, 'blocked');
  assert.ok(receipt.seal);

  const retryRun = cli(t, dir, ['correct', 'story', correctedPath]);
  assert.equal(retryRun.status, 0);
  assert.equal(JSON.parse(retryRun.stdout).status, 'duplicate');
  assert.equal(JSON.parse(retryRun.stdout).correctionId, receipt.correctionId);

  const conflictRun = cli(t, dir, ['correct', 'story', altPath]);
  assert.notEqual(conflictRun.status, 0);
  const error = JSON.parse(conflictRun.stderr);
  assert.equal(error.error, 'correction-conflict');

  const releaseRun = cli(t, dir, ['release', storyRelease]);
  assert.equal(releaseRun.status, 0, releaseRun.stderr);
  const released = JSON.parse(releaseRun.stdout).cases.find(item => item.name === 'story');
  assert.equal(released.verdict, 'blocked');
  assert.equal(released.evidenceStatus, 'corrected');

  const listRun = cli(t, dir, ['corrections', 'story']);
  assert.equal(listRun.status, 0, listRun.stderr);
  assert.equal(JSON.parse(listRun.stdout).corrections.length, 1);
  const lineageRun = cli(t, dir, ['lineage', 'story']);
  assert.equal(lineageRun.status, 0, lineageRun.stderr);
  assert.equal(JSON.parse(lineageRun.stdout).original.status, 'withdrawn');
  const currentRun = cli(t, dir, ['current', 'story']);
  assert.equal(currentRun.status, 0, currentRun.stderr);
  assert.equal(JSON.parse(currentRun.stdout).report.assessment.verdict, 'blocked');

  // 别名命令可用。
  const aliasRun = cli(t, dir, ['correction-list', 'story']);
  assert.equal(aliasRun.status, 0, aliasRun.stderr);

  // 纠正之后，内审仍用原摘要核验同一份旧档案。
  const auditAgain = spawnSync(process.execPath, [script, 'check-bundle', bundlePath, sealed.digest], {
    encoding: 'utf8'
  });
  assert.equal(auditAgain.status, 0, auditAgain.stderr);
  const auditResult = JSON.parse(auditAgain.stdout);
  assert.equal(auditResult.seal, sealed.digest);
  assert.equal(auditResult.verdict, 'eligible');
  assert.equal(auditResult.verified, true);

  // 数据库内 verify 同时报告原案与纠正案。
  const verifyRun = cli(t, dir, ['verify', 'story']);
  assert.equal(verifyRun.status, 0, verifyRun.stderr);
  const verified = JSON.parse(verifyRun.stdout);
  assert.equal(verified.digest, sealed.digest);
  assert.equal(verified.verdict, 'eligible');
  assert.equal(verified.correction.verdict, 'blocked');
});
