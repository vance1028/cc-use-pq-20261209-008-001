import { DatabaseSync } from 'node:sqlite';
import { requireEvidence } from '../checks.mjs';

const applicationId = 1112689713;
const schemaVersion = 2;

const correctionSchema = `
CREATE TABLE corrections (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL REFERENCES cases(name),
  ordinal INTEGER NOT NULL CHECK (ordinal >= 1),
  base_digest TEXT NOT NULL,
  material_checksum TEXT NOT NULL,
  bytes BLOB NOT NULL CHECK (length(bytes) = size),
  size INTEGER NOT NULL,
  first INTEGER NOT NULL CHECK (first >= 1),
  last INTEGER NOT NULL CHECK (last >= first),
  records INTEGER NOT NULL CHECK (records >= 1),
  terminal INTEGER NOT NULL CHECK (terminal IN (0, 1)),
  replaces_first INTEGER NOT NULL CHECK (replaces_first >= 1),
  replaces_last INTEGER NOT NULL CHECK (replaces_last >= replaces_first),
  replaces_checksum TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending', 'completed')),
  receipt TEXT NOT NULL,
  through INTEGER,
  missing TEXT,
  provisional_verdict TEXT,
  result_digest TEXT,
  result_report TEXT,
  current INTEGER NOT NULL DEFAULT 0 CHECK (current IN (0, 1)),
  created_order INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX correction_material ON corrections(name, material_checksum);
CREATE UNIQUE INDEX one_current_correction ON corrections(name) WHERE current = 1;
CREATE INDEX corrections_by_case ON corrections(name, created_order);
`;

const schema = `
CREATE TABLE catalogs (
  digest TEXT PRIMARY KEY,
  snapshot TEXT NOT NULL
) STRICT;
CREATE TABLE cases (
  name TEXT PRIMARY KEY,
  trace TEXT NOT NULL UNIQUE,
  release TEXT NOT NULL,
  catalog_digest TEXT NOT NULL REFERENCES catalogs(digest),
  policy_digest TEXT NOT NULL,
  policy TEXT NOT NULL
) STRICT;
CREATE TABLE packets (
  name TEXT NOT NULL REFERENCES cases(name),
  first INTEGER NOT NULL CHECK (first >= 1),
  last INTEGER NOT NULL CHECK (last >= first),
  checksum TEXT NOT NULL,
  size INTEGER NOT NULL,
  records INTEGER NOT NULL CHECK (records >= 1),
  terminal INTEGER NOT NULL CHECK (terminal IN (0, 1)),
  bytes BLOB NOT NULL CHECK (length(bytes) = size),
  PRIMARY KEY (name, first)
) STRICT;
CREATE INDEX packets_by_end ON packets(name, last);
CREATE UNIQUE INDEX one_terminal ON packets(name) WHERE terminal = 1;
CREATE TABLE seals (
  name TEXT PRIMARY KEY REFERENCES cases(name),
  digest TEXT NOT NULL,
  report TEXT NOT NULL
) STRICT;
${correctionSchema}
PRAGMA application_id = ${applicationId};
PRAGMA user_version = ${schemaVersion};
`;

function packetRow(row) {
  return {
    first: row.first,
    last: row.last,
    checksum: row.checksum,
    size: row.size,
    records: row.records,
    terminal: Boolean(row.terminal)
  };
}

function correctionRow(row) {
  return {
    id: row.id,
    name: row.name,
    ordinal: row.ordinal,
    baseDigest: row.base_digest,
    materialChecksum: row.material_checksum,
    size: row.size,
    first: row.first,
    last: row.last,
    records: row.records,
    terminal: Boolean(row.terminal),
    replacesFirst: row.replaces_first,
    replacesLast: row.replaces_last,
    replacesChecksum: row.replaces_checksum,
    state: row.state,
    receipt: JSON.parse(row.receipt),
    pendingPackets: JSON.parse(row.receipt).pendingPackets ?? null,
    through: row.through ?? null,
    missing: row.missing ? JSON.parse(row.missing) : null,
    provisionalVerdict: row.provisional_verdict ?? null,
    resultDigest: row.result_digest ?? null,
    resultReport: row.result_report ? JSON.parse(row.result_report) : null,
    current: Boolean(row.current)
  };
}

export class CaseStore {
  #db;

  constructor(path) {
    this.#db = new DatabaseSync(path, { enableForeignKeyConstraints: true });
    try {
      this.#db.exec('PRAGMA busy_timeout = 5000;');
      this.transaction(() => {
        const id = this.#db.prepare('PRAGMA application_id').get().application_id;
        const version = this.#db.prepare('PRAGMA user_version').get().user_version;
        if (id === applicationId && version === schemaVersion) {
          return;
        }
        if (id === applicationId && version === 1) {
          // 旧版账本只缺少纠正台账；原始分片与封存保持不动，追加新表后升级版本。
          this.#db.exec(correctionSchema);
          this.#db.exec(`PRAGMA user_version = ${schemaVersion};`);
          return;
        }
        const objects = this.#db.prepare("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").all();
        requireEvidence(id === 0 && version === 0 && !objects.length, 'foreign-database',
          'Database is not an empty file or a supported Boreal ledger');
        this.#db.exec(schema);
      });
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  close() {
    this.#db.close();
  }

  transaction(action, mode = 'write') {
    this.#db.exec(mode === 'read' ? 'BEGIN' : 'BEGIN IMMEDIATE');
    try {
      const result = action();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  catalog(hash) {
    return this.#db.prepare('SELECT snapshot FROM catalogs WHERE digest = ?').get(hash)?.snapshot;
  }

  saveCatalog(hash, snapshot) {
    const inserted = this.#db.prepare(
      'INSERT INTO catalogs VALUES (?, ?) ON CONFLICT (digest) DO NOTHING'
    ).run(hash, snapshot).changes;
    requireEvidence(inserted || this.catalog(hash) === snapshot, 'catalog-mismatch',
      'The stored catalog differs from the supplied snapshot for this digest');
    return Boolean(inserted);
  }

  case(name) {
    return this.#db.prepare(`
      SELECT name, trace, release, catalog_digest AS catalog, policy_digest AS policyDigest, policy
      FROM cases WHERE name = ?
    `).get(name);
  }

  caseUsingTrace(trace) {
    return this.#db.prepare('SELECT name FROM cases WHERE trace = ?').get(trace)?.name;
  }

  saveCase(data) {
    this.#db.prepare('INSERT INTO cases VALUES (?, ?, ?, ?, ?, ?)')
      .run(data.name, data.trace, data.release, data.catalog, data.policyDigest, data.policy);
  }

  metadata(name) {
    return this.#db.prepare(`
      SELECT first, last, checksum, size, records, terminal FROM packets WHERE name = ? ORDER BY first
    `).all(name).map(packetRow);
  }

  packet(name, first) {
    return this.#db.prepare('SELECT bytes FROM packets WHERE name = ? AND first = ?').get(name, first)?.bytes;
  }

  savePacket(name, packet, bytes) {
    this.#db.prepare('INSERT INTO packets VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
      .run(name, packet.first, packet.last, packet.checksum, bytes.length,
        packet.events.length, Number(packet.terminal), bytes);
  }

  seal(name) {
    return this.#db.prepare('SELECT digest, report FROM seals WHERE name = ?').get(name);
  }

  saveSeal(name, digest, report) {
    this.#db.prepare('INSERT INTO seals VALUES (?, ?, ?)').run(name, digest, report);
  }

  correctionByChecksum(name, checksum) {
    const row = this.#db.prepare(
      'SELECT * FROM corrections WHERE name = ? AND material_checksum = ?'
    ).get(name, checksum);
    return row ? correctionRow(row) : undefined;
  }

  correctionsForCase(name) {
    return this.#db.prepare(
      'SELECT * FROM corrections WHERE name = ? ORDER BY created_order, ordinal'
    ).all(name).map(correctionRow);
  }

  currentCorrection(name) {
    const row = this.#db.prepare(
      'SELECT * FROM corrections WHERE name = ? AND current = 1'
    ).get(name);
    return row ? correctionRow(row) : null;
  }

  correctionBytes(id) {
    return this.#db.prepare('SELECT bytes FROM corrections WHERE id = ?').get(id)?.bytes;
  }

  saveCorrection(input) {
    this.#db.prepare(`
      INSERT INTO corrections (
        id, name, ordinal, base_digest, material_checksum, bytes, size, first, last,
        records, terminal, replaces_first, replaces_last, replaces_checksum, state,
        receipt, through, missing, provisional_verdict, result_digest, result_report,
        current, created_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      input.id, input.name, input.ordinal, input.baseDigest, input.materialChecksum,
      input.bytes, input.size, input.first, input.last, input.records,
      Number(input.terminal), input.replacesFirst, input.replacesLast, input.replacesChecksum,
      input.state, input.receipt, input.through ?? null,
      input.missing ? JSON.stringify(input.missing) : null,
      input.provisionalVerdict ?? null, input.resultDigest ?? null,
      input.resultReport ?? null, Number(input.current ?? 0), input.createdOrder
    );
  }

  completeCorrection(id, digest, report) {
    this.#db.prepare(`
      UPDATE corrections
      SET state = 'completed', result_digest = ?, result_report = ?, current = 1
      WHERE id = ?
    `).run(digest, report, id);
  }

  casesForRelease(release) {
    return this.#db.prepare(`
      SELECT cases.name, cases.trace, cases.catalog_digest AS catalog, seals.digest AS seal,
             corrections.id AS correction_id, corrections.state AS correction_state,
             corrections.result_digest AS correction_digest,
             corrections.result_report AS correction_report,
             corrections.current AS correction_current
      FROM cases
      LEFT JOIN seals ON cases.name = seals.name
      LEFT JOIN corrections ON corrections.rowid = (
        SELECT latest.rowid FROM corrections latest
        WHERE latest.name = cases.name
        ORDER BY latest.created_order DESC, latest.ordinal DESC LIMIT 1
      )
      WHERE cases.release = ? ORDER BY cases.name
    `).all(release).map(row => ({
      name: row.name,
      trace: row.trace,
      catalog: row.catalog,
      seal: row.seal ?? null,
      correctionId: row.correction_id ?? null,
      correctionState: row.correction_state ?? null,
      correctionDigest: row.correction_digest ?? null,
      correctionReport: row.correction_report ? JSON.parse(row.correction_report) : null,
      correctionCurrent: Boolean(row.correction_current)
    }));
  }
}
