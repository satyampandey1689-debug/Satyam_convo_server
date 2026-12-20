const { redactSecrets } = require('./security');

// Load ws3-fca library dynamically with clean error diagnostics
let fcaLoginFn = null;
try {
  const fcaPkg = require('ws3-fca');
  fcaLoginFn = typeof fcaPkg === 'function' ? fcaPkg : fcaPkg.login || fcaPkg.default;
} catch (err) {
  fcaLoginFn = null;
}

// Active authenticated FCA API sessions keyed by tokenId
const activeSessions = new Map();

function parseCredentialPayload(rawPayload) {
  const trimmed = String(rawPayload || '').trim();
  if (!trimmed) {
    return { valid: false, reason: 'Token or AppState cannot be empty.' };
  }

  // Case 1: AppState JSON array (standard FCA cookie array)
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!Array.isArray(parsed) || parsed.length === 0) {
        return { valid: false, reason: 'AppState JSON array is empty.' };
      }
      const hasCookieKeys = parsed.some(
        (c) => c && typeof c === 'object' && (c.key || c.name) && c.value
      );
      if (!hasCookieKeys) {
        return { valid: false, reason: 'AppState JSON missing required cookie key/value fields.' };
      }
      const cUserCookie = parsed.find((c) => (c.key || c.name) === 'c_user');
      const xsCookie = parsed.find((c) => (c.key || c.name) === 'xs');
      if (!cUserCookie || !xsCookie) {
        return { valid: false, reason: 'AppState must contain valid c_user and xs session cookies.' };
      }
      return {
        valid: true,
        tokenType: 'APPSTATE_JSON',
        appState: parsed,
        accountUid: String(cUserCookie.value)
      };
    } catch {
      return { valid: false, reason: 'Malformed AppState JSON syntax.' };
    }
  }

  // Case 2: Cookie header string (c_user=...; xs=...;)
  if (trimmed.includes('c_user=') && trimmed.includes('xs=')) {
    const cookies = trimmed
      .split(';')
      .map((pair) => pair.trim())
      .filter(Boolean)
      .map((pair) => {
        const idx = pair.indexOf('=');
        if (idx <= 0) return null;
        return {
          key: pair.slice(0, idx).trim(),
          value: pair.slice(idx + 1).trim(),
          domain: 'facebook.com',
          path: '/'
        };
      })
      .filter(Boolean);
    const cUser = cookies.find((c) => c.key === 'c_user');
    if (!cUser) {
      return { valid: false, reason: 'Cookie string missing c_user identifier.' };
    }
    return {
      valid: true,
      tokenType: 'COOKIE_STRING',
      appState: cookies,
      accountUid: cUser.value
    };
  }

  // Case 3: Authorized Graph / Page Access Token (EAA... format)
  if (/^EAA[A-Za-z0-9]{20,}$/.test(trimmed)) {
    return {
      valid: true,
      tokenType: 'ACCESS_TOKEN',
      accessToken: trimmed,
      accountUid: null
    };
  }

  return {
    valid: false,
    reason: 'Unsupported token format. Provide valid FCA AppState JSON, session cookie string, or EAA access token.'
  };
}

function loginWithFca(appState) {
  return new Promise((resolve, reject) => {
    if (!fcaLoginFn) {
      return reject(new Error('ws3-fca library is not installed on the server. Run npm install.'));
    }
    fcaLoginFn({ appState }, { listenEvents: false, selfListen: false, logLevel: 'silent' }, (err, api) => {
      if (err) {
        return reject(new Error(redactSecrets(err.error || err.message || 'FCA login rejected')));
      }
      if (!api) {
        return reject(new Error('FCA login returned empty API session'));
      }
      return resolve(api);
    });
  });
}

async function validateCredential(rawPayload) {
  const parsed = parseCredentialPayload(rawPayload);
  if (!parsed.valid) {
    return { valid: false, reason: parsed.reason };
  }

  if (parsed.tokenType === 'ACCESS_TOKEN') {
    try {
      const resp = await fetch(`https://graph.facebook.com/v21.0/me?fields=id,name&access_token=${encodeURIComponent(parsed.accessToken)}`);
      const body = await resp.json();
      if (!resp.ok || body.error) {
        return {
          valid: false,
          reason: redactSecrets(body?.error?.message || `Graph API rejected token (HTTP ${resp.status})`, [rawPayload])
        };
      }
      return {
        valid: true,
        tokenType: parsed.tokenType,
        accountUid: String(body.id || ''),
        accountName: String(body.name || 'Authorized Account')
      };
    } catch (err) {
      return { valid: false, reason: `Network error verifying token: ${err.message}` };
    }
  }

  // Validate FCA AppState via ws3-fca session initialization
  try {
    const api = await loginWithFca(parsed.appState);
    const uid = typeof api.getCurrentUserID === 'function' ? api.getCurrentUserID() : parsed.accountUid;
    return {
      valid: true,
      tokenType: parsed.tokenType,
      accountUid: String(uid || parsed.accountUid || ''),
      accountName: `FCA Session (${String(uid || '').slice(-4)})`,
      api
    };
  } catch (err) {
    return {
      valid: false,
      reason: redactSecrets(err.message || 'FCA session validation failed', [rawPayload])
    };
  }
}

async function getOrCreateFcaSession(tokenId, rawPayload) {
  if (activeSessions.has(tokenId)) {
    return activeSessions.get(tokenId);
  }
  const parsed = parseCredentialPayload(rawPayload);
  if (!parsed.valid) {
    throw new Error(parsed.reason);
  }
  if (parsed.tokenType === 'ACCESS_TOKEN') {
    const session = { mode: 'GRAPH', accessToken: parsed.accessToken };
    activeSessions.set(tokenId, session);
    return session;
  }
  const api = await loginWithFca(parsed.appState);
  const session = { mode: 'FCA', api };
  activeSessions.set(tokenId, session);
  return session;
}

function isRateLimitError(errMessage, code) {
  const msg = String(errMessage || '').toLowerCase();
  return (
    code === 429 ||
    code === 368 ||
    code === 1390008 ||
    code === 613 ||
    msg.includes('rate limit') ||
    msg.includes('too many') ||
    msg.includes('temporarily blocked') ||
    msg.includes('slow down')
  );
}

async function sendConvoMessage({ tokenId, rawPayload, groupUid, senderName, messageText }) {
  const formattedBody = senderName && senderName.trim()
    ? `[${senderName.trim()}] ${messageText}`
    : messageText;

  const session = await getOrCreateFcaSession(tokenId, rawPayload);

  if (session.mode === 'GRAPH') {
    const resp = await fetch(`https://graph.facebook.com/v21.0/${encodeURIComponent(groupUid)}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: formattedBody,
        access_token: session.accessToken
      })
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error) {
      const errCode = resp.status === 429 ? 429 : data?.error?.code;
      const errMsg = redactSecrets(data?.error?.message || `HTTP ${resp.status}`, [rawPayload]);
      if (isRateLimitError(errMsg, errCode)) {
        return { ok: false, rateLimited: true, retryAfterMs: 30000, error: errMsg };
      }
      return { ok: false, rateLimited: false, error: errMsg };
    }
    return { ok: true, messageId: data.id || null };
  }

  // FCA Library (ws3-fca) dispatch
  return new Promise((resolve) => {
    try {
      session.api.sendMessage(formattedBody, String(groupUid), (err, info) => {
        if (err) {
          const errCode = err.error || err.code;
          const errMsg = redactSecrets(err.errorDescription || err.message || String(err), [rawPayload]);
          if (isRateLimitError(errMsg, errCode)) {
            return resolve({ ok: false, rateLimited: true, retryAfterMs: 35000, error: errMsg });
          }
          // Evict stale session if auth expired
          if (String(errMsg).toLowerCase().includes('not logged in') || errCode === 1357001) {
            activeSessions.delete(tokenId);
          }
          return resolve({ ok: false, rateLimited: false, error: errMsg });
        }
        return resolve({ ok: true, messageId: info?.messageID || null });
      });
    } catch (ex) {
      resolve({ ok: false, rateLimited: false, error: redactSecrets(ex.message, [rawPayload]) });
    }
  });
}

function clearSession(tokenId) {
  activeSessions.delete(tokenId);
}

function clearAllSessions() {
  activeSessions.clear();
}

function getActiveSessionCount() {
  return activeSessions.size;
}

module.exports = {
  parseCredentialPayload,
  validateCredential,
  sendConvoMessage,
  clearSession,
  clearAllSessions,
  getActiveSessionCount
};
