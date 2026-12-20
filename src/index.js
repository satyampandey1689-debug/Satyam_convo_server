require('dotenv').config();
const http = require('http');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');

const { db, initDatabase, getSetting, setSetting } = require('./database');
const {
  encryptSecret,
  maskToken,
  redactSecrets,
  signAuthToken,
  requireAuth
} = require('./security');
const {
  emitLog,
  getRecentLogs,
  clearLogs,
  attachConsoleWebSocket
} = require('./consoleHub');
const {
  validateCredential,
  clearSession,
  clearAllSessions,
  getActiveSessionCount
} = require('./fcaAdapter');
const {
  startTask,
  pauseTask,
  resumeTask,
  stopTask,
  getLatestTask,
  serializeTask,
  recoverInterruptedTasks,
  clearScheduledTick
} = require('./taskWorker');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const startedAt = Date.now();

if (process.env.TRUST_PROXY === '1') {
  app.set('trust proxy', 1);
}

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"]
    }
  }
}));
app.use(express.json({ limit: '1mb' }));

const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || allowedOrigins.length === 0) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error('Origin not allowed by CORS'));
  }
}));

const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api', apiLimiter);

// --- Server Landing Status Page (Browser View) ---
app.get('/', (req, res) => {
  const uptimeSeconds = Math.floor((Date.now() - startedAt) / 1000);
  const memMb = Math.round(process.memoryUsage().rss / 1024 / 1024);
  const latest = getLatestTask();
  const taskStatus = latest ? String(latest.status).replace(/[^A-Z_]/g, '') : 'IDLE';
  const sessions = getActiveSessionCount();

  res.type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Satyam Pandey</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      background: radial-gradient(circle at top, #13213c 0%, #070b14 60%);
      color: #f8fafc;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      padding: 24px 16px;
    }
    .container {
      width: 100%;
      max-width: 560px;
      margin: auto;
      background: #0f172a;
      border: 1px solid #1e293b;
      border-radius: 18px;
      padding: 24px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 20px;
    }
    .title { font-size: 24px; font-weight: 700; letter-spacing: -0.3px; }
    .subtitle { font-size: 12px; color: #94a3b8; margin-top: 4px; }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 6px 12px;
      border-radius: 999px;
      background: rgba(16, 185, 129, 0.16);
      border: 1px solid rgba(16, 185, 129, 0.5);
      color: #10b981;
      font-size: 12px;
      font-weight: 600;
    }
    .dot {
      width: 8px; height: 8px; border-radius: 50%;
      background: #10b981;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }
    .stat {
      background: #162033;
      border: 1px solid #1e293b;
      border-radius: 12px;
      padding: 12px;
    }
    .stat-label { font-size: 11px; color: #94a3b8; text-transform: uppercase; }
    .stat-value { font-size: 17px; font-weight: 700; color: #22d3ee; margin-top: 4px; font-family: monospace; }
    .info {
      background: #04070e;
      border: 1px solid #1e293b;
      border-radius: 12px;
      padding: 14px;
      font-size: 13px;
      color: #cbd5e1;
      line-height: 1.55;
    }
    .footer {
      text-align: center;
      margin-top: 24px;
      padding-top: 14px;
      border-top: 1px solid #1e293b;
      color: #94a3b8;
      font-size: 13px;
      font-family: monospace;
    }
  </style>
</head>
<body>
  <main class="container">
    <div class="header">
      <div>
        <h1 class="title">Satyam Pandey</h1>
        <p class="subtitle">SATYAM CONVO • FCA Backend Server</p>
      </div>
      <span class="badge"><span class="dot"></span> ONLINE</span>
    </div>
    <div class="grid">
      <div class="stat">
        <div class="stat-label">Uptime</div>
        <div class="stat-value">${uptimeSeconds}s</div>
      </div>
      <div class="stat">
        <div class="stat-label">Memory RSS</div>
        <div class="stat-value">${memMb} MB</div>
      </div>
      <div class="stat">
        <div class="stat-label">FCA Sessions</div>
        <div class="stat-value">${sessions}</div>
      </div>
      <div class="stat">
        <div class="stat-label">Task Worker</div>
        <div class="stat-value">${taskStatus}</div>
      </div>
    </div>
    <div class="info">
      Server is running and ready. Open the <strong>SATYAM CONVO</strong> Android app, go to the <strong>Server</strong> tab, and connect using this HTTPS URL.
    </div>
  </main>
  <footer class="footer">Developer by Satyam Pandey</footer>
</body>
</html>`);
});

// --- Health & Monitoring ---
app.get('/api/health', (req, res) => {
  const mem = process.memoryUsage();
  const latest = getLatestTask();
  res.json({
    status: 'ONLINE',
    service: 'SATYAM CONVO SERVER',
    uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
    memoryMb: Math.round(mem.rss / 1024 / 1024),
    database: 'CONNECTED',
    activeFcaSessions: getActiveSessionCount(),
    currentTaskStatus: latest ? latest.status : 'IDLE',
    timestamp: Date.now()
  });
});

// --- Authentication & First-Run Admin Claim ---
app.get('/api/auth/status', (req, res) => {
  const envPass = (process.env.ADMIN_PASSCODE || '').trim();
  const storedHash = getSetting('admin_password_hash');
  res.json({
    configured: Boolean(envPass || storedHash),
    mode: envPass ? 'ENV_PASSCODE' : storedHash ? 'CLAIMED_ADMIN' : 'NEEDS_SETUP'
  });
});

app.post('/api/auth/setup', async (req, res) => {
  const envPass = (process.env.ADMIN_PASSCODE || '').trim();
  if (envPass) {
    return res.status(409).json({ error: 'Admin passcode is already managed via environment configuration.' });
  }
  const existing = getSetting('admin_password_hash');
  if (existing) {
    return res.status(409).json({ error: 'Admin password has already been claimed.' });
  }
  const password = String(req.body?.password || '').trim();
  if (password.length < 6) {
    return res.status(400).json({ error: 'Passcode must be at least 6 characters.' });
  }
  const hash = await bcrypt.hash(password, 12);
  setSetting('admin_password_hash', hash);
  const jwtToken = signAuthToken({ role: 'admin', owner: 'Satyam Pandey' });
  emitLog('AUTH', 'Authentication Successful (Admin account initialized)', [password, jwtToken]);
  return res.json({ token: jwtToken, message: 'Admin initialized and signed in.' });
});

app.post('/api/auth/login', async (req, res) => {
  const password = String(req.body?.password || '').trim();
  if (!password) {
    return res.status(400).json({ error: 'Passcode is required.' });
  }

  const envPass = (process.env.ADMIN_PASSCODE || '').trim();
  let ok = false;

  if (envPass) {
    const a = Buffer.from(password);
    const b = Buffer.from(envPass);
    ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  } else {
    const storedHash = getSetting('admin_password_hash');
    if (!storedHash) {
      return res.status(412).json({ error: 'Server admin passcode not initialized yet. Run setup first.' });
    }
    ok = await bcrypt.compare(password, storedHash);
  }

  if (!ok) {
    emitLog('ERROR', 'Authentication failed: Invalid passcode attempt');
    return res.status(401).json({ error: 'Invalid server passcode.' });
  }

  const jwtToken = signAuthToken({ role: 'admin', owner: 'Satyam Pandey' });
  emitLog('AUTH', 'Authentication Successful', [password, jwtToken]);
  return res.json({ token: jwtToken });
});

// --- Token Management (Never returns raw tokens) ---
app.get('/api/tokens', requireAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT id, label, masked_preview, token_type, account_uid, is_valid, validation_message, created_at, last_validated_at
    FROM tokens ORDER BY created_at DESC
  `).all();
  res.json({
    tokens: rows.map((r) => ({
      id: r.id,
      label: r.label,
      maskedPreview: r.masked_preview,
      tokenType: r.token_type,
      accountUid: r.account_uid,
      isValid: Boolean(r.is_valid),
      validationMessage: r.validation_message,
      createdAt: r.created_at,
      lastValidatedAt: r.last_validated_at
    }))
  });
});

app.post('/api/tokens', requireAuth, async (req, res) => {
  const rawToken = String(req.body?.token || '').trim();
  const label = String(req.body?.label || 'Authorized Account').trim().slice(0, 48);
  if (!rawToken) {
    return res.status(400).json({ error: 'Token payload is required.' });
  }

  const check = await validateCredential(rawToken);
  if (!check.valid) {
    emitLog('ERROR', `Token validation failed: ${check.reason}`, [rawToken]);
    return res.status(400).json({ error: check.reason });
  }

  const id = crypto.randomUUID();
  const now = Date.now();
  const masked = maskToken(rawToken);
  const encrypted = encryptSecret(rawToken);

  db.prepare(`
    INSERT INTO tokens (id, label, masked_preview, encrypted_payload, token_type, account_uid, is_valid, validation_message, created_at, last_validated_at)
    VALUES (?, ?, ?, ?, ?, ?, 1, 'Verified', ?, ?)
  `).run(id, label, masked, encrypted, check.tokenType, check.accountUid || '', now, now);

  emitLog('AUTH', `Authorized token added (${label} ${masked})`, [rawToken]);
  return res.status(201).json({
    id,
    label,
    maskedPreview: masked,
    tokenType: check.tokenType,
    accountUid: check.accountUid,
    isValid: true,
    validationMessage: 'Verified'
  });
});

app.post('/api/tokens/validate', requireAuth, async (req, res) => {
  const rawToken = String(req.body?.token || '').trim();
  if (!rawToken) {
    return res.status(400).json({ valid: false, error: 'Token cannot be empty.' });
  }
  const result = await validateCredential(rawToken);
  if (!result.valid) {
    emitLog('ERROR', `Token validation error: ${result.reason}`, [rawToken]);
    return res.status(400).json({ valid: false, error: result.reason });
  }
  return res.json({
    valid: true,
    tokenType: result.tokenType,
    accountUid: result.accountUid,
    accountName: result.accountName
  });
});

app.delete('/api/tokens/:id', requireAuth, (req, res) => {
  const { id } = req.params;
  clearSession(id);
  const result = db.prepare('DELETE FROM tokens WHERE id = ?').run(id);
  if (result.changes === 0) {
    return res.status(404).json({ error: 'Token not found.' });
  }
  emitLog('AUTH', 'Token removed and session cleared');
  return res.json({ removed: true });
});

app.post('/api/tokens/logout-all', requireAuth, (req, res) => {
  clearAllSessions();
  db.prepare('DELETE FROM tokens').run();
  emitLog('AUTH', 'All tokens logged out and purged from vault');
  return res.json({ loggedOut: true });
});

// --- Authorized Group UID Allowlist ---
app.get('/api/groups', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT uid, name, added_at FROM authorized_groups ORDER BY added_at DESC').all();
  res.json({ groups: rows });
});

app.post('/api/groups', requireAuth, (req, res) => {
  const uid = String(req.body?.uid || '').trim();
  const name = String(req.body?.name || 'Authorized Group').trim().slice(0, 64);
  if (!/^[a-zA-Z0-9._-]{4,64}$/.test(uid)) {
    return res.status(400).json({ error: 'Invalid Group UID format.' });
  }
  db.prepare(`
    INSERT INTO authorized_groups (uid, name, added_at)
    VALUES (?, ?, ?)
    ON CONFLICT(uid) DO UPDATE SET name = excluded.name
  `).run(uid, name, Date.now());
  emitLog('SERVER', `Authorized group registered: ${uid}`);
  return res.status(201).json({ uid, name });
});

app.delete('/api/groups/:uid', requireAuth, (req, res) => {
  db.prepare('DELETE FROM authorized_groups WHERE uid = ?').run(req.params.uid);
  emitLog('SERVER', `Authorized group removed: ${req.params.uid}`);
  return res.json({ removed: true });
});

// --- Task Lifecycle ---
app.get('/api/tasks/current', requireAuth, (req, res) => {
  res.json({ task: serializeTask(getLatestTask()) });
});

app.post('/api/tasks/start', requireAuth, (req, res) => {
  try {
    const task = startTask(req.body || {});
    return res.status(201).json({ task });
  } catch (err) {
    emitLog('ERROR', `Task start rejected: ${err.message}`);
    return res.status(400).json({ error: redactSecrets(err.message) });
  }
});

app.post('/api/tasks/pause', requireAuth, (req, res) => {
  try {
    const task = pauseTask(req.body?.taskId);
    return res.json({ task });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/tasks/resume', requireAuth, (req, res) => {
  try {
    const task = resumeTask(req.body?.taskId);
    return res.json({ task });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

app.post('/api/tasks/stop', requireAuth, (req, res) => {
  try {
    const task = stopTask(req.body?.taskId);
    return res.json({ task });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

// --- Console Logs & Server Restart ---
app.get('/api/console/logs', requireAuth, (req, res) => {
  res.json({ logs: getRecentLogs(req.query.limit) });
});

app.delete('/api/console/logs', requireAuth, (req, res) => {
  clearLogs();
  emitLog('SERVER', 'Console display cleared');
  res.json({ cleared: true });
});

app.post('/api/server/restart', requireAuth, (req, res) => {
  emitLog('SERVER', 'Server Restart Initiated - Flushing sessions & recovering state');
  clearScheduledTick();
  clearAllSessions();
  db.pragma('wal_checkpoint(TRUNCATE)');
  recoverInterruptedTasks();
  emitLog('SERVER', 'Server Connected (Worker restarted cleanly)');
  res.json({ restarted: true, timestamp: Date.now() });
});

const server = http.createServer(app);
attachConsoleWebSocket(server);

server.on('error', (err) => {
  console.error('[SATYAM CONVO] Server error:', err);
  process.exit(1);
});

initDatabase()
  .then(() => {
    server.listen(PORT, '0.0.0.0', () => {
      console.log(`[SATYAM CONVO] Server listening on http://0.0.0.0:${PORT}`);
      emitLog('SERVER', `Server Connected on port ${PORT}`);
      recoverInterruptedTasks();
    });
  })
  .catch((err) => {
    console.error('[SATYAM CONVO] Failed to initialize database:', err);
    process.exit(1);
  });
