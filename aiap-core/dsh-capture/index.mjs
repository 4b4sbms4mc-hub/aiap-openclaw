import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { bindOwnerIngress } from './owner-ingress.mjs';

export const inject = ['sessionController'];

const sessionLimit = 16;
const enableCommand = '开启 AIAP 自动提案';
const disableCommand = '关闭 AIAP 自动提案';
const validId = id => typeof id === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(id);

function readSessions(file) {
  let raw;
  try {
    raw = readFileSync(file, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return new Set();
    throw error;
  }
  const values = JSON.parse(raw);
  if (!Array.isArray(values) || values.length > sessionLimit || !values.every(validId)) {
    throw new Error('Invalid AIAP session preferences.');
  }
  return new Set(values);
}

function savePrivateJson(file, value) {
  const temporary = file + '.' + randomUUID();
  try {
    writeFileSync(temporary, JSON.stringify(value) + '\n', { flag: 'wx', mode: 0o600 });
    renameSync(temporary, file);
  } finally {
    try {
      unlinkSync(temporary);
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
}

export function apply(ctx, config) {
  const { python, dataDir, credentialFile, preferencesFile } = config;
  if (![python, dataDir, credentialFile, preferencesFile]
    .every(path => typeof path === 'string' && isAbsolute(path))) {
    throw new Error('Configure absolute paths for AIAP capture.');
  }
  const logger = ctx.logger('aiap-capture');
  // One bounded snapshot for the most recently observed event on this host.
  function report(status, sessionId, details = {}) {
    try {
      savePrivateJson(preferencesFile + '.status.json', {
        time: new Date().toISOString(), status, sessionId, ...details,
      });
    } catch {
      logger.warn('AIAP could not save capture diagnostics.');
    }
  }
  let enabledSessions;
  try {
    enabledSessions = readSessions(preferencesFile);
  } catch {
    report('preferences-unavailable');
    logger.warn('AIAP automatic capture is inactive because session preferences could not be read.');
    return;
  }
  const ingress = bindOwnerIngress(ctx.sessionController);
  if (!ingress) {
    report('unsupported-host');
    logger.warn('AIAP automatic capture is inactive on this DSH host version.');
    return;
  }
  report('ready');
  const turns = new Map();
  const running = new Map();

  const firstSources = new Map();
  const firstPrefix = 'AIAP 依据一：';
  const secondPrefix = 'AIAP 依据二：';
  function submit(sessionId, message, first) {
    if (running.size >= 4 || running.has(sessionId)) {
      report('busy', sessionId);
      logger.warn('AIAP skipped an automatic proposal because capture is busy.');
      return;
    }
    let command = 'capture-owner-observation';
    const options = ['--credential-file', credentialFile, '--space', 'space:general'];
    const text = message.content[0].text;
    let input = JSON.stringify({ session_id: sessionId, message_id: message.id, text });
    if (first) {
      const eventId = id => createHash('sha256').update(JSON.stringify([sessionId, id])).digest('hex');
      command = 'capture-session';
      const refs = [eventId(first.id), eventId(message.id)];
      options.push('--event-id', refs[0], '--event-id', refs[1], '--capture-id',
        createHash('sha256').update(JSON.stringify(refs)).digest('hex'));
      input = first.text + '\n' + text.trim().slice(secondPrefix.length).trim();
    }
    const child = spawn(python, ['-m', 'aiap_core', '--data-dir', dataDir, command, ...options],
      { stdio: ['pipe', 'pipe', 'ignore'], timeout: 10000, killSignal: 'SIGKILL', windowsHide: true });
    running.set(sessionId, child);
    let output = '';
    let oversized = false;
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      if (oversized) return;
      oversized = output.length + chunk.length > 32768;
      output = oversized ? '' : output + chunk;
    });
    child.on('close', code => {
      if (running.get(sessionId) === child) running.delete(sessionId);
      if (!enabledSessions.has(sessionId)) return;
      if (code !== 0) return report('core-failed', sessionId);
      try {
        const result = JSON.parse(output);
        const statuses = ['proposed', 'accepted', 'rejected', 'invalidated', 'duplicate',
          'review-revision', 'insufficient-information'];
        if (!statuses.includes(result.status)) throw new Error('Invalid status');
        const details = {};
        if (/^aiap:state-delta:[a-f0-9-]{36}$/.test(result.delta_id)) details.delta_id = result.delta_id;
        if (['unsupported-preference-statement', 'automatic-preference-only', 'same-active-memory',
          'same-pending-source', 'same-pending-candidate', 'shared-terms-compare-before-submitting',
          'missing-source-reference', 'source-reference-reused-with-different-candidate'].includes(result.reason)) {
          details.reason = result.reason;
        }
        if (first && firstSources.get(sessionId) === first && result.delta_id && ['accepted', 'proposed'].includes(result.status)) {
          firstSources.delete(sessionId);
        }
        report(result.status, sessionId, details);
      } catch {
        report('invalid-core-response', sessionId);
      }
    });
    child.on('error', () => child.stdin.destroy());
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  }

  function updatePreference(sessionId, enabled) {
    if (enabledSessions.has(sessionId) === enabled) return report(enabled ? 'enabled' : 'disabled', sessionId);
    if (enabled && enabledSessions.size >= sessionLimit) {
      report('session-limit', sessionId);
      logger.warn('AIAP automatic capture reached its session limit.');
      return;
    }
    const next = new Set(enabledSessions);
    if (enabled) next.add(sessionId);
    else {
      firstSources.delete(sessionId);
      next.delete(sessionId);
      enabledSessions.delete(sessionId);
      running.get(sessionId)?.kill();
    }
    try {
      savePrivateJson(preferencesFile, [...next]);
      enabledSessions = next;
      report(enabled ? 'enabled' : 'disabled', sessionId);
      logger.info(enabled ? 'AIAP automatic capture enabled for a session.' : 'AIAP automatic capture disabled for a session.');
    } catch {
      report('preferences-write-failed', sessionId);
      logger.warn('AIAP could not save the automatic capture preference.');
    }
  }

  ctx.effect(() => () => {
    ingress.dispose();
    for (const child of running.values()) child.kill();
    firstSources.clear();
    turns.clear();
  });
  ctx.on('session/disposed', session => { turns.delete(session); firstSources.delete(session.id); });
  ctx.on('session/event', (session, event) => {
    if (!validId(session.id)) return;
    if (event.type === 'turn/start') {
      turns.set(session, { turn: event.data.turn, directMessages: 0 });
      return;
    }
    const current = turns.get(session);
    if (!current) return;
    if (event.type === 'user/message' && event.surfaceOp === 'append' && event.data?.role === 'user'
        && ['user', 'retry'].includes(event.data.source?.kind)) {
      const message = event.data;
      current.directMessages++;
      const block = message.content?.[0];
      if (!validId(message.id) || message.content.length !== 1 || block?.type !== 'text'
          || !ingress.consume(session.id, message.source, block.text)) return report('unverified-message', session.id);
      const command = block.text.trim();
      if (command === enableCommand || command === disableCommand) {
        // Disable immediately when the observed Owner message arrives.
        if (command === disableCommand) updatePreference(session.id, false);
        else if (current.directMessages === 1) current.enable = true;
      } else if (current.directMessages === 1 && enabledSessions.has(session.id) && command && block.text.length <= 400) {
        current.message = message;
      } else if (!enabledSessions.has(session.id)) {
        report('session-off', session.id);
      }
      return;
    }
    if (event.type === 'turn/end') {
      turns.delete(session);
      if (event.data.turn !== current.turn || event.data.reason?.kind !== 'completed') return report('incomplete-turn', session.id);
      if (current.directMessages !== 1) return report('message-count', session.id);
      if (current.enable) updatePreference(session.id, true);
      if (!current.message || !enabledSessions.has(session.id)) return;
      const value = current.message.content[0].text.trim();
      if (value.startsWith(firstPrefix)) {
        const text = value.slice(firstPrefix.length).trim();
        firstSources.delete(session.id);
        if (!text) return report('empty-source', session.id);
        firstSources.set(session.id, {id: current.message.id, text});
        return report('first-source-selected', session.id);
      }
      if (value.startsWith(secondPrefix)) {
        const first = firstSources.get(session.id);
        if (!value.slice(secondPrefix.length).trim()) return report('empty-source', session.id);
        if (!first || first.id === current.message.id) return report('first-source-required', session.id);
        return submit(session.id, current.message, first);
      }
      submit(session.id, current.message);
    }
  });
}
