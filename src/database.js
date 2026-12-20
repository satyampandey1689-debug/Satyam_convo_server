const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');

let dbPath = path.resolve(process.env.DB_PATH || './data/satyam_convo.db');
try {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
} catch {
  dbPath = path.join('/tmp', 'satyam_convo.db');
}

let sqlDb = null;

function saveToDisk() {
  if (!sqlDb) return;
  try {
    const data = sqlDb.export();
    fs.writeFileSync(dbPath, Buffer.from(data));
  } catch (err) {
    console.error('[SATYAM CONVO] DB save warning:', err.message);
  }
}

function normalizeParams(args) {
  if (args.length === 0) return [];
  if (args.length === 1 && Array.isArray(args[0])) return args[0];
  return args.map((v) => (v === undefined ? null : v));
}

// Synchronous better-sqlite3-compatible wrapper backed by pure-WASM sql.js
const db = {
  exec(sql) {
    if (!sqlDb) throw new Error('Database not initialized');
    sqlDb.exec(sql);
    saveToDisk();
  },
  pragma() {
    saveToDisk();
    return null;
  },
  prepare(sql) {
    return {
      get(...args) {
        if (!sqlDb) throw new Error('Database not initialized');
        const params = normalizeParams(args);
        const stmt = sqlDb.prepare(sql);
        try {
          if (params.length > 0) stmt.bind(params);
          if (!stmt.step()) return undefined;
          return stmt.getAsObject();
        } finally {
          stmt.free();
        }
      },
      all(...args) {
        if (!sqlDb) throw new Error('Database not initialized');
        const params = normalizeParams(args);
        const stmt = sqlDb.prepare(sql);
        const rows = [];
        try {
          if (params.length > 0) stmt.bind(params);
          while (stmt.step()) {
            rows.push(stmt.getAsObject());
          }
          return rows;
        } finally {
          stmt.free();
        }
      },
      run(...args) {
        if (!sqlDb) throw new Error('Database not initialized');
        const params = normalizeParams(args);
        const stmt = sqlDb.prepare(sql);
        try {
          if (params.length > 0) stmt.bind(params);
          stmt.step();
        } finally {
          stmt.free();
        }
        const changes = sqlDb.getRowsModified();
        let lastInsertRowid = 0;
        const idRes = sqlDb.exec('SELECT last_insert_rowid() AS id');
        if (idRes.length > 0 && idRes[0].values.length > 0) {
          lastInsertRowid = Number(idRes[0].values[0][0]) || 0;
        }
        saveToDisk();
        return { changes, lastInsertRowid };
      }
    };
  }
};

async function initDatabase() {
  if (sqlDb) return db;
  const SQL = await initSqlJs();
  if (fs.existsSync(dbPath)) {
    const fileBuffer = fs.readFileSync(dbPath);
    sqlDb = new SQL.Database(fileBuffer);
  } else {
    sqlDb = new SQL.Database();
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS server_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tokens (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      masked_preview TEXT NOT NULL,
      encrypted_payload TEXT NOT NULL,
      token_type TEXT NOT NULL,
      account_uid TEXT,
      is_valid INTEGER NOT NULL DEFAULT 1,
      validation_message TEXT,
      created_at INTEGER NOT NULL,
      last_validated_at INTEGER
    );

    CREATE TABLE IF NOT EXISTS authorized_groups (
      uid TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      added_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tasks (
      id TEXT PRIMARY KEY,
      group_uid TEXT NOT NULL,
      sender_name TEXT NOT NULL,
      token_id TEXT NOT NULL,
      messages_json TEXT NOT NULL,
      speed_mode TEXT NOT NULL,
      delay_ms INTEGER NOT NULL,
      status TEXT NOT NULL,
      total_count INTEGER NOT NULL,
      success_count INTEGER NOT NULL DEFAULT 0,
      failed_count INTEGER NOT NULL DEFAULT 0,
      current_index INTEGER NOT NULL DEFAULT 0,
      last_error TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS console_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tag TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
  `);

  return db;
}

function getSetting(key) {
  const row = db.prepare('SELECT value FROM server_settings WHERE key = ?').get(key);
  return row ? row.value : null;
}

function setSetting(key, value) {
  db.prepare(`
    INSERT INTO server_settings (key, value, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `).run(key, String(value), Date.now());
}

module.exports = {
  db,
  initDatabase,
  getSetting,
  setSetting
};
