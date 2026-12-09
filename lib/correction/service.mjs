// 纠正能力的专用入口：编排逻辑与 Casebook 共用同一实现，
// 这里同时导出领域辅助函数，便于按模块路径接入。
export { Casebook, caseLimits } from '../casebook/service.mjs';
export { Casebook as CorrectionBook } from '../casebook/service.mjs';
export * from './ledger.mjs';
