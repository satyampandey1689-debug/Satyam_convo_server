const { WebSocketServer } = require('ws');
const { db } = require('./database');
const { redactSecrets, verifyAuthToken } = require('./security');

const clients = new Set();

function formatTime(ts) {
  const d = new Date(ts);
  return d.toISOString().split('T')[1].slice(0, 8);
}

function emitLog(tag, rawMessage, extraSecrets = []) {
  const safeTag = String(tag || 'INFO').toUpperCase().replace(/[^A-Z_]/g, '');
  const safeMessage = redactSecrets(rawMessage, extraSecrets);
  const now = Date.now();

  const info = db
    .prepare('INSERT INTO console_logs (tag, message, created_at) VALUES (?, ?, ?)')
    .run(safeTag, safeMessage, now);

  // Keep latest 1000 logs in SQLite to bound disk growth for 1-year uptime
  db.prepare(`
    DELETE FROM console_logs
    WHERE id NOT IN (SELECT id FROM console_logs ORDER BY id DESC LIMIT 1000)
  `).run();

  const entry = {
    id: Number(info.lastInsertRowid),
    tag: safeTag,
    message: safeMessage,
    timestamp: now,
    formattedTime: formatTime(now)
  };

  const payload = JSON.stringify({ type: 'log', data: entry });
  for (const ws of clients) {
    if (ws.readyState === 1) {
      ws.send(payload);
    }
  }
  return entry;
}

function broadcastTaskSnapshot(task) {
  if (!task) return;
  const payload = JSON.stringify({
    type: 'task_update',
    data: {
      id: task.id,
      groupUid: task.group_uid,
      senderName: task.sender_name,
      tokenId: task.token_id,
      speedMode: task.speed_mode,
      delayMs: task.delay_ms,
      status: task.status,
      totalCount: task.total_count,
      successCount: task.success_count,
      failedCount: task.failed_count,
      currentIndex: task.current_index,
      lastError: task.last_error || null,
      updatedAt: task.updated_at
    }
  });
  for (const ws of clients) {
    if (ws.readyState === 1) {
      ws.send(payload);
    }
  }
}

function getRecentLogs(limit = 150) {
  const safeLimit = Math.min(Math.max(Number(limit) || 150, 1), 500);
  const rows = db
    .prepare('SELECT id, tag, message, created_at FROM console_logs ORDER BY id DESC LIMIT ?')
    .all(safeLimit)
    .reverse();

  return rows.map((r) => ({
    id: r.id,
    tag: r.tag,
    message: r.message,
    timestamp: r.created_at,
    formattedTime: formatTime(r.created_at)
  }));
}

function clearLogs() {
  db.prepare('DELETE FROM console_logs').run();
}

function attachConsoleWebSocket(server) {
  const wss = new WebSocketServer({ server, path: '/ws/console' });

  wss.on('connection', (ws, req) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      const queryToken = url.searchParams.get('token');
      const headerAuth = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      const token = queryToken || headerAuth;

      if (!token) {
        ws.close(4401, 'Unauthorized');
        return;
      }
      verifyAuthToken(token);
      clients.add(ws);

      ws.send(JSON.stringify({ type: 'history', data: getRecentLogs(100) }));

      ws.on('close', () => {
        clients.delete(ws);
      });
    } catch {
      ws.close(4401, 'Unauthorized');
    }
  });

  return wss;
}

module.exports = {
  emitLog,
  broadcastTaskSnapshot,
  getRecentLogs,
  clearLogs,
  attachConsoleWebSocket
};
