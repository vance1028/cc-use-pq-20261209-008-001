import { openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { bundleFileLimit, verifyPortable } from '../lib/archive/portable.mjs';
import { Casebook } from '../lib/casebook/service.mjs';
import { CaseStore } from '../lib/casebook/store.mjs';
import { EvidenceError, requireEvidence } from '../lib/checks.mjs';
import { maxPacketBytes } from '../lib/trace/wire.mjs';

const jsonLimit = 4 * 1024 * 1024;

function boundedFile(path, limit) {
  const fd = openSync(path, 'r');
  try {
    const stat = fstatSync(fd);
    requireEvidence(stat.isFile() && stat.size <= limit, 'invalid-file',
      `文件必须是大小不超过 ${limit} 字节的普通文件`);
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (count === 0) {
        break;
      }
      offset += count;
    }
    requireEvidence(offset === stat.size, 'invalid-file', '读取期间文件长度发生变化');
    return bytes.subarray(0, offset);
  } finally {
    closeSync(fd);
  }
}

function json(path, limit = jsonLimit) {
  const bytes = boundedFile(path, limit);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new EvidenceError('invalid-json', '配置必须是有效的 UTF-8 JSON');
  }
}

const commands = new Map([
  ['catalog', {
    syntax: 'catalog <目录文件>', min: 1, max: 1,
    run: (api, [file]) => api.registerCatalog(json(file))
  }],
  ['open', {
    syntax: 'open <案件> <配置文件>', min: 2, max: 2,
    run: (api, [name, file]) => api.open(name, json(file))
  }],
  ['admit', {
    syntax: 'admit <案件> <追踪分片>', min: 2, max: 2,
    run: (api, [name, file]) => api.admit(name, boundedFile(file, maxPacketBytes))
  }],
  ['inspect', {
    syntax: 'inspect <案件> [anchored|original|current]', min: 1, max: 2,
    run: (api, [name, scope = 'anchored']) => {
      requireEvidence(['anchored', 'original', 'current'].includes(scope), 'usage',
        'inspect 的范围必须是 anchored、original 或 current');
      return api.inspect(name, scope);
    }
  }],
  ['at', {
    syntax: 'at <案件> <序号> [current|original]', min: 2, max: 3,
    run: (api, [name, seq, scope = 'current']) => {
      requireEvidence(/^[1-9][0-9]{0,9}$/.test(seq), 'usage', '序号必须是正十进制整数');
      requireEvidence(['current', 'original'].includes(scope), 'usage',
        'at 的证据范围必须是 current 或 original');
      return api.at(name, Number(seq), scope);
    }
  }],
  ['seal', {
    syntax: 'seal <案件>', min: 1, max: 1,
    run: (api, [name]) => api.seal(name)
  }],
  ['verify', {
    syntax: 'verify <案件>', min: 1, max: 1,
    run: (api, [name]) => api.verify(name)
  }],
  ['bundle', {
    syntax: 'bundle <案件>', min: 1, max: 1,
    run: (api, [name]) => api.bundle(name)
  }],
  ['compare', {
    syntax: 'compare <基准案件> <候选案件>', min: 2, max: 2,
    run: (api, [left, right]) => api.compare(left, right)
  }],
  ['release', {
    syntax: 'release <版本>', min: 1, max: 1,
    run: (api, [release]) => api.release(release)
  }],
  ['correct', {
    syntax: 'correct <案件> <纠正分片>', min: 2, max: 2,
    run: (api, [name, file]) => api.correct(name, boundedFile(file, maxPacketBytes))
  }],
  ['corrections', {
    syntax: 'corrections <案件>', min: 1, max: 1,
    run: (api, [name]) => api.corrections(name)
  }],
  ['lineage', {
    syntax: 'lineage <案件>', min: 1, max: 1,
    run: (api, [name]) => api.lineage(name)
  }],
  ['current', {
    syntax: 'current <案件>', min: 1, max: 1,
    run: (api, [name]) => api.current(name)
  }],
  ['complete-correction', {
    syntax: 'complete-correction <案件> [纠正单ID]', min: 1, max: 2,
    run: (api, [name, correctionId = null]) => api.completeCorrection(name, correctionId)
  }]
]);

// 便于发布人员和既有脚本使用的命令别名；语义与主命令完全一致。
const aliases = new Map([
  ['correction', 'correct'],
  ['amend', 'correct'],
  ['amend-correction', 'correct'],
  ['revise', 'correct'],
  ['correct-packet', 'correct'],
  ['submit-correction', 'correct'],
  ['correction-list', 'corrections'],
  ['correction-history', 'corrections'],
  ['list-corrections', 'corrections'],
  ['history', 'corrections'],
  ['trace-lineage', 'lineage'],
  ['correction-lineage', 'lineage'],
  ['provenance', 'lineage'],
  ['current-report', 'current'],
  ['current-verdict', 'current'],
  ['finalize-correction', 'complete-correction'],
  ['apply-correction', 'complete-correction']
]);

function usage() {
  return ['用法', '  node bin/boreal.mjs check-bundle <档案文件> <封存摘要>',
    ...[...commands.values()].map(command =>
      `  node bin/boreal.mjs --db <数据库> ${command.syntax}`)].join('\n');
}

function run(args) {
  if (args.length === 1 && args[0] === '--help') {
    console.log(usage());
    return;
  }
  if (args[0] === 'check-bundle') {
    requireEvidence(args.length === 3, 'usage', usage());
    console.log(JSON.stringify(verifyPortable(json(args[1], bundleFileLimit), args[2]), null, 2));
    return;
  }
  const [flag, path, commandName, ...argumentsList] = args;
  let command = commands.get(commandName);
  if (!command && aliases.has(commandName)) {
    command = commands.get(aliases.get(commandName));
  }
  // 名词形式 correction 按参数个数消歧：correction <案件> 查看台账，
  // correction <案件> <纠正分片> 与 correct 一样提交纠正。
  if (commandName === 'correction' && argumentsList.length === 1) {
    command = commands.get('corrections');
  }
  requireEvidence(flag === '--db' && path && command, 'usage', usage());
  requireEvidence(argumentsList.length >= command.min && argumentsList.length <= command.max,
    'usage', usage());
  const store = new CaseStore(path);
  try {
    console.log(JSON.stringify(command.run(new Casebook(store), argumentsList), null, 2));
  } finally {
    store.close();
  }
}

try {
  run(process.argv.slice(2));
} catch (error) {
  let code = 'operation-failed';
  if (error instanceof EvidenceError) {
    code = error.code;
  } else if (error.errcode === 5 || error.errcode === 6) {
    code = 'ledger-busy';
  } else if (error.code === 'ENOENT') {
    code = 'file-not-found';
  }
  console.error(JSON.stringify({ error: code, message: error.message }));
  process.exitCode = code === 'usage' ? 2 : 1;
}
