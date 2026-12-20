const crypto = require('crypto');
const { db } = require('./database');
const { decryptSecret } = require('./security');
const { emitLog, broadcastTaskSnapshot } = require('./consoleHub');
const { sendConvoMessage } = require('./fcaAdapter');

const SPEED_PRESETS = {
  SLOW: 8000,
  NORMAL: 4000,
  FAST: 2000
};

const MIN_SAFE_DELAY_MS = Math.max(Number(process.env.MIN_DELAY_MS) || 1000, 1000);

let activeTimer = null;
let runningTaskId = null;

function resolveDelayMs(speedMode, customDelayMs) {
  const mode = String(speedMode || 'NORMAL').toUpperCase();
  if (mode === 'CUSTOM') {
    return Math.max(Number(customDelayMs) || 3000, MIN_SAFE_DELAY_MS);
  }
  return Math.max(SPEED_PRESETS[mode] || SPEED_PRESETS.NORMAL, MIN_SAFE_DELAY_MS);
}

function getTaskById(taskId) {
  return db.prepare('SELECT * FROM tasks WHERE id = ?').get(taskId);
}

function getLatestTask() {
  return db.prepare('SELECT * FROM tasks ORDER BY created_at DESC LIMIT 1').get();
}

function serializeTask(row) {
  if (!row) return null;
  return {
    id: row.id,
    groupUid: row.group_uid,
    senderName: row.sender_name,
    tokenId: row.token_id,
    speedMode: row.speed_mode,
    delayMs: row.delay_ms,
    status: row.status,
    totalCount: row.total_count,
    successCount: row.success_count,
    failedCount: row.failed_count,
    currentIndex: row.current_index,
    lastError: row.last_error,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

function clearScheduledTick() {
  if (activeTimer) {
    clearTimeout(activeTimer);
    activeTimer = null;
  }
}

function scheduleNextTick(taskId, delayMs) {
  clearScheduledTick();
  activeTimer = setTimeout(() => {
    processNextMessage(taskId).catch((err) => {
      emitLog('ERROR', `Worker exception: ${err.message}`);
    });
  }, delayMs);
}

async function processNextMessage(taskId) {
  const task = getTaskById(taskId);
  if (!task || task.status !== 'RUNNING') {
    runningTaskId = null;
    clearScheduledTick();
    return;
  }

  let messages = [];
  try {
    messages = JSON.parse(task.messages_json);
  } catch {
    db.prepare('UPDATE tasks SET status = ?, last_error = ?, updated_at = ? WHERE id = ?')
      .run('FAILED', 'Corrupted message queue', Date.now(), taskId);
    const failed = getTaskById(taskId);
    broadcastTaskSnapshot(failed);
    emitLog('ERROR', 'Task failed: corrupted message queue');
    runningTaskId = null;
    return;
  }

  if (task.current_index >= messages.length) {
    db.prepare('UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?')
      .run('COMPLETED', Date.now(), taskId);
    const doneTask = getTaskById(taskId);
    broadcastTaskSnapshot(doneTask);
    emitLog('TASK', `Task Completed (${doneTask.success_count}/${doneTask.total_count} delivered)`);
    runningTaskId = null;
    return;
  }

  const tokenRow = db.prepare('SELECT * FROM tokens WHERE id = ?').get(task.token_id);
  if (!tokenRow || !tokenRow.is_valid) {
    db.prepare('UPDATE tasks SET status = ?, last_error = ?, updated_at = ? WHERE id = ?')
      .run('FAILED', 'Active token missing or invalid', Date.now(), taskId);
    const failedTask = getTaskById(taskId);
    broadcastTaskSnapshot(failedTask);
    emitLog('ERROR', 'API Error: Selected token is missing or invalid');
    runningTaskId = null;
    return;
  }

  const rawPayload = decryptSecret(tokenRow.encrypted_payload);
  const currentMsg = messages[task.current_index];

  emitLog('INFO', `Message Processing (#${task.current_index + 1}/${messages.length}) -> Group ${task.group_uid}`, [rawPayload]);

  const result = await sendConvoMessage({
    tokenId: tokenRow.id,
    rawPayload,
    groupUid: task.group_uid,
    senderName: task.sender_name,
    messageText: currentMsg
  });

  // Re-check status in case user paused or stopped mid-flight
  const freshTask = getTaskById(taskId);
  if (!freshTask || freshTask.status !== 'RUNNING') {
    return;
  }

  if (result.rateLimited) {
    const cooldownMs = Math.max(result.retryAfterMs || 30000, 15000);
    db.prepare('UPDATE tasks SET status = ?, last_error = ?, updated_at = ? WHERE id = ?')
      .run('RATE_LIMITED', `Rate limit cooldown (${Math.round(cooldownMs / 1000)}s)`, Date.now(), taskId);
    const limitedTask = getTaskById(taskId);
    broadcastTaskSnapshot(limitedTask);
    emitLog('WARNING', `Rate Limit Reached - Auto-pausing for ${Math.round(cooldownMs / 1000)}s before safe retry`, [rawPayload]);

    clearScheduledTick();
    activeTimer = setTimeout(() => {
      const check = getTaskById(taskId);
      if (check && check.status === 'RATE_LIMITED') {
        db.prepare('UPDATE tasks SET status = ?, last_error = NULL, updated_at = ? WHERE id = ?')
          .run('RUNNING', Date.now(), taskId);
        const resumed = getTaskById(taskId);
        broadcastTaskSnapshot(resumed);
        emitLog('INFO', 'Cooldown elapsed - safely retrying message delivery');
        scheduleNextTick(taskId, 500);
      }
    }, cooldownMs);
    return;
  }

  const nextIndex = freshTask.current_index + 1;
  if (result.ok) {
    db.prepare('UPDATE tasks SET success_count = success_count + 1, current_index = ?, last_error = NULL, updated_at = ? WHERE id = ?')
      .run(nextIndex, Date.now(), taskId);
    emitLog('SUCCESS', `Message Delivered (#${nextIndex}/${messages.length})`, [rawPayload]);
  } else {
    db.prepare('UPDATE tasks SET failed_count = failed_count + 1, current_index = ?, last_error = ?, updated_at = ? WHERE id = ?')
      .run(nextIndex, result.error || 'Delivery error', Date.now(), taskId);
    emitLog('ERROR', `API Error on #${nextIndex}: ${result.error || 'Unknown error'}`, [rawPayload]);
  }

  const updated = getTaskById(taskId);
  broadcastTaskSnapshot(updated);

  if (nextIndex >= messages.length) {
    db.prepare('UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?')
      .run('COMPLETED', Date.now(), taskId);
    const completed = getTaskById(taskId);
    broadcastTaskSnapshot(completed);
    emitLog('TASK', `Task Completed (${completed.success_count} sent, ${completed.failed_count} failed)`);
    runningTaskId = null;
    return;
  }

  scheduleNextTick(taskId, updated.delay_ms);
}

function startTask({ groupUid, senderName, tokenId, messages, speedMode, customDelayMs }) {
  if (runningTaskId) {
    const active = getTaskById(runningTaskId);
    if (active && (active.status === 'RUNNING' || active.status === 'RATE_LIMITED')) {
      throw new Error('Another task is already active. Stop it before starting a new task.');
    }
  }

  const authGroup = db.prepare('SELECT uid FROM authorized_groups WHERE uid = ?').get(String(groupUid).trim());
  if (!authGroup) {
    throw new Error('Group UID is not in the Authorized Groups allowlist. Authorize it in Server Settings first.');
  }

  const tokenRow = db.prepare('SELECT id, is_valid FROM tokens WHERE id = ?').get(tokenId);
  if (!tokenRow || !tokenRow.is_valid) {
    throw new Error('Selected token is invalid or missing.');
  }

  const cleanMessages = (Array.isArray(messages) ? messages : [])
    .map((m) => String(m || '').trim())
    .filter(Boolean);

  if (cleanMessages.length === 0) {
    throw new Error('No valid messages provided.');
  }

  const id = crypto.randomUUID();
  const delayMs = resolveDelayMs(speedMode, customDelayMs);
  const now = Date.now();

  db.prepare(`
    INSERT INTO tasks (id, group_uid, sender_name, token_id, messages_json, speed_mode, delay_ms, status, total_count, success_count, failed_count, current_index, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'RUNNING', ?, 0, 0, 0, ?, ?)
  `).run(
    id,
    String(groupUid).trim(),
    String(senderName || '').trim(),
    tokenId,
    JSON.stringify(cleanMessages),
    String(speedMode || 'NORMAL').toUpperCase(),
    delayMs,
    cleanMessages.length,
    now,
    now
  );

  runningTaskId = id;
  const created = getTaskById(id);
  broadcastTaskSnapshot(created);
  emitLog('TASK', `Task Started (${cleanMessages.length} messages, ${delayMs}ms interval) -> Group ${groupUid}`);
  scheduleNextTick(id, 300);
  return serializeTask(created);
}

function pauseTask(taskId) {
  const targetId = taskId || runningTaskId || getLatestTask()?.id;
  const task = targetId ? getTaskById(targetId) : null;
  if (!task || (task.status !== 'RUNNING' && task.status !== 'RATE_LIMITED')) {
    throw new Error('No running task to pause.');
  }
  clearScheduledTick();
  db.prepare('UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?').run('PAUSED', Date.now(), task.id);
  runningTaskId = null;
  const updated = getTaskById(task.id);
  broadcastTaskSnapshot(updated);
  emitLog('TASK', `Task Paused at #${updated.current_index}/${updated.total_count}`);
  return serializeTask(updated);
}

function resumeTask(taskId) {
  const targetId = taskId || getLatestTask()?.id;
  const task = targetId ? getTaskById(targetId) : null;
  if (!task || task.status !== 'PAUSED') {
    throw new Error('No paused task available to resume.');
  }
  db.prepare('UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?').run('RUNNING', Date.now(), task.id);
  runningTaskId = task.id;
  const updated = getTaskById(task.id);
  broadcastTaskSnapshot(updated);
  emitLog('TASK', `Task Resumed from #${updated.current_index + 1}/${updated.total_count}`);
  scheduleNextTick(task.id, 400);
  return serializeTask(updated);
}

function stopTask(taskId) {
  const targetId = taskId || runningTaskId || getLatestTask()?.id;
  const task = targetId ? getTaskById(targetId) : null;
  if (!task || (task.status !== 'RUNNING' && task.status !== 'PAUSED' && task.status !== 'RATE_LIMITED')) {
    throw new Error('No active or paused task to stop.');
  }
  clearScheduledTick();
  db.prepare('UPDATE tasks SET status = ?, updated_at = ? WHERE id = ?').run('STOPPED', Date.now(), task.id);
  runningTaskId = null;
  const updated = getTaskById(task.id);
  broadcastTaskSnapshot(updated);
  emitLog('STOP', `Task Stopped (${updated.success_count} sent, ${updated.failed_count} failed)`);
  return serializeTask(updated);
}

function recoverInterruptedTasks() {
  const interrupted = db
    .prepare("SELECT * FROM tasks WHERE status IN ('RUNNING', 'RATE_LIMITED') ORDER BY updated_at DESC LIMIT 1")
    .get();
  if (interrupted) {
    db.prepare("UPDATE tasks SET status = 'RUNNING', updated_at = ? WHERE id = ?").run(Date.now(), interrupted.id);
    runningTaskId = interrupted.id;
    emitLog('SERVER', `Automatic Recovery: Resuming interrupted task at #${interrupted.current_index + 1}/${interrupted.total_count}`);
    scheduleNextTick(interrupted.id, 2000);
  }
}

module.exports = {
  startTask,
  pauseTask,
  resumeTask,
  stopTask,
  getLatestTask,
  serializeTask,
  recoverInterruptedTasks,
  clearScheduledTick
};
