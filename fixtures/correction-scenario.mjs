import { Catalog } from '../lib/catalog/registry.mjs';
import { encodePacket } from '../lib/trace/wire.mjs';
import { catalog, enter, leave, mapping, modern, legacy, stop, unmapping, begin, end } from './synthetic.mjs';

// 本夹具复现任务场景：
// 原运行的第一个分片选错观察窗口，把回退签名（legacy 映像中的 classicSign）
// 错记成迁移成功（在错误窗口中映射到 modern/pqc 的 migrationSign）。
// 采集方提供的纠正分片只替换序号 1..5 的错误覆盖区间；序号 6..10 的尾部分片
// 仍是原运行的有效证据。纠正后该区间的调用归属于 legacy，在 maxFallback=0
// 的策略下案件由 eligible 变为 blocked。

export const storyTrace = '4'.repeat(32);
export const pendingTrace = '5'.repeat(32);
export const peerTrace = '6'.repeat(32);
export const storyRelease = 'correction-20261209';

// 回退预算为 0：任何 legacy 模式样本都会使案件阻塞，便于观察替换区间的影响。
export const correctionPolicy = {
  version: 1,
  name: 'correction-candidate-policy',
  operations: [
    { name: 'sign', acceptedModes: ['hybrid', 'pqc'], minimum: 1, maxFallback: 0, maxErrors: 0 }
  ]
};

export function correctionConfig(trace = storyTrace, release = storyRelease, rules = correctionPolicy) {
  return {
    trace,
    release,
    catalog: new Catalog(catalog).digest,
    policy: rules
  };
}

// 错误窗口（原分片 A，序号 1..5）：回退调用被错误地映射到 modern/pqc 映像。
export function badWindowEvents() {
  return [
    begin(1),
    mapping(2, modern),
    enter(3),
    leave(4),
    unmapping(5)
  ];
}

// 原运行的其余有效证据（分片 B，序号 6..10）：真实的 pqc 迁移签名。
export function validTailEvents() {
  return [
    mapping(6, modern),
    enter(7),
    leave(8),
    stop(9),
    end(10)
  ];
}

// 纠正分片 A'（序号仍为 1..5）：正确窗口显示该签名来自 classic-provider（legacy 回退）。
export function correctedWindowEvents() {
  return [
    begin(1),
    mapping(2, legacy),
    enter(3),
    leave(4),
    unmapping(5)
  ];
}

// 第二份不同的纠正材料 A''：同一区间的另一种导出（返回错误结果），
// 用于验证不同材料不能抢占当前版本。
export function alternativeCorrectionEvents() {
  return [
    begin(1),
    mapping(2, legacy),
    enter(3),
    leave(4, { outcome: 'error' }),
    unmapping(5)
  ];
}

// 不完整的纠正材料 R：只覆盖序号 1..4，替换 [1..5] 后留下序号 5 的缺口，
// 纠正后的证据不能形成完整轨迹（待补验）。
export function incompleteCorrectionEvents() {
  return [
    begin(1),
    mapping(2, legacy),
    enter(3),
    leave(4)
  ];
}

// 同策略下的干净对照运行：两次调用均为 pqc，无回退、无问题、无丢失。
export function cleanPeerEvents() {
  return [
    begin(1),
    mapping(2, modern),
    enter(3),
    leave(4),
    unmapping(5),
    mapping(6, modern),
    enter(7),
    leave(8),
    stop(9),
    end(10)
  ];
}

export function storyPackets(trace = storyTrace) {
  return {
    bad: encodePacket(trace, badWindowEvents()),
    tail: encodePacket(trace, validTailEvents()),
    corrected: encodePacket(trace, correctedWindowEvents()),
    alternative: encodePacket(trace, alternativeCorrectionEvents()),
    incomplete: encodePacket(trace, incompleteCorrectionEvents()),
    peer: encodePacket(peerTrace, cleanPeerEvents())
  };
}
