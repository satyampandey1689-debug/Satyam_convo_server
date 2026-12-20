const crypto = require('crypto');
const jwt = require('jsonwebtoken');

// Ephemeral fallback only for dev restarts when env secrets aren't supplied yet
const RUNTIME_JWT_SECRET = process.env.JWT_SECRET && process.env.JWT_SECRET.trim().length >= 16
  ? process.env.JWT_SECRET.trim()
  : crypto.randomBytes(32).toString('hex');

function getEncryptionKey() {
  const raw = (process.env.TOKEN_ENCRYPTION_KEY || '').trim();
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, 'hex');
  }
  // Derive deterministic 32-byte key from JWT secret if TOKEN_ENCRYPTION_KEY is not set
  return crypto.createHash('sha256').update(RUNTIME_JWT_SECRET).digest();
}

const ENC_KEY = getEncryptionKey();

function encryptSecret(plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptSecret(payload) {
  const parts = String(payload).split(':');
  if (parts.length !== 3) {
    throw new Error('Malformed encrypted secret payload');
  }
  const [ivHex, tagHex, dataHex] = parts;
  const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, Buffer.from(ivHex, 'hex'));
  decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataHex, 'hex')),
    decipher.final()
  ]);
  return decrypted.toString('utf8');
}

function maskToken(rawToken) {
  const trimmed = String(rawToken || '').trim();
  if (trimmed.length <= 6) return '••••••';
  return `••••••${trimmed.slice(-4)}`;
}

// Strict redaction filter so tokens, appstate cookies, JWTs, or passwords NEVER appear in logs/console
function redactSecrets(message, extraSecrets = []) {
  let sanitized = String(message ?? '');
  sanitized = sanitized
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]')
    .replace(/(EAA[A-Za-z0-9]{12,})/g, '[REDACTED_TOKEN]')
    .replace(/("?(?:c_user|xs|datr|fr|sb|spin|password|passcode|token|appstate|secret|authorization)"?\s*[:=]\s*"?)([^",}\s]+)/gi, '$1[REDACTED]')
    .replace(/(c_user|xs|datr|fr|sb)=([^;\s]+)/gi, '$1=[REDACTED]');

  for (const secret of extraSecrets) {
    if (secret && typeof secret === 'string' && secret.length >= 6) {
      sanitized = sanitized.split(secret).join('[REDACTED]');
    }
  }
  return sanitized;
}

function signAuthToken(payload) {
  return jwt.sign(payload, RUNTIME_JWT_SECRET, { expiresIn: '30d' });
}

function verifyAuthToken(token) {
  return jwt.verify(token, RUNTIME_JWT_SECRET);
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  const token = authHeader.slice(7).trim();
  try {
    req.user = verifyAuthToken(token);
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session token' });
  }
}

module.exports = {
  encryptSecret,
  decryptSecret,
  maskToken,
  redactSecrets,
  signAuthToken,
  verifyAuthToken,
  requireAuth
};
