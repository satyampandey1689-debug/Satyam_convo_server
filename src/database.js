const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

let dbPath = path.resolve(process.env.DB_PATH || './data/satyam_convo.db');
try {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
} catch {
  dbPath = path.join('/tmp', 'satyam_convo.db');
}

const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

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
  getSetting,
  setSetting
};
