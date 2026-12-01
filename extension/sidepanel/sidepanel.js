// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
import { createBroker, chromeCall, normalizePairCode, isUntrustedBroker, isBrokerBusy, isPairCodeFormat, BUSY_MESSAGE } from './broker.mjs';
import { ChatSession } from './chat-session.mjs';
const $ = id => document.getElementById(id);
const chrome = globalThis.chrome;
const call = (target, method, ...args) => chromeCall(chrome, target, method, ...args);
const broker = createBroker({ chrome });
let activeTab = null, useTab = false, ready = false, initialized = false, pairingBusy = false, settingsBusy = false;
let assistant = null, settingsOpen = false, refreshBusy = false, untrusted = false;
// T3: the broker answered "busy" (its connection pool is full): retry with backoff, 2 s up to 15 s.
let busyTimer = null, busyDelay = 2000;
const PAIR_PROGRESS = {
  deriving: ['Securing code…', 'Securing your code on this computer. This takes a second or two.'],
  sending: ['Contacting Hermes…', 'Contacting Hermes on this computer…'],
  verifying: ['Checking Hermes…', 'Checking that Hermes knows your code…']
};
const REPAIR_TEXT = 'Sidecar now uses a safer connection, so this browser must be paired again. In Hermes, run /sidecar-chrome pair and enter the new code.';
function status(text, state = '') { $('chatStatus').textContent = text; $('chatStatus').dataset.state = state; }
function bubble(role, text) {
  const article = document.createElement('article'); article.className = `message ${role}`;
  const label = document.createElement('span'); label.className = 'message-label'; label.textContent = role === 'user' ? 'You' : 'Hermes';
  const body = document.createElement('div'); body.className = 'bubble'; body.textContent = text;
  article.append(label, body); $('messageHistory').append(article); window.HermesCalmView.syncEmpty(); scroll(); return body;
}
function scroll() { $('chatViewport').scrollTop = $('chatViewport').scrollHeight; }
const session = new ChatSession(broker, event => {
  if (event.type === 'state') {
    status({ streaming: 'Working…', stopping: 'Stopping…', stopped: 'Stopped', idle: 'Ready', error: 'Reply failed. Partial text is kept.' }[event.state], event.state === 'error' ? 'error' : '');
  } else if (event.type === 'delta') {
    assistant ||= bubble('assistant', ''); assistant.textContent += event.data.text || ''; scroll();
  } else if (event.type === 'tool') {
    const item = document.createElement('p'); item.className = 'tool-event'; item.textContent = `${event.data.state === 'start' ? 'Running' : 'Finished'} · ${event.data.name}`; $('messageHistory').append(item); scroll();
  } else if (event.type === 'error') {
    if (broker.busy) showBusy();
    else { status(event.message, 'error'); if (broker.trust === 'untrusted') showUntrusted(event.message); }
  }
  syncBusy();
});
function syncBusy() {
  const busy = session.busy;
  $('chatSendBtn').disabled = !initialized || !ready || untrusted || busy;
  $('chatStopBtn').disabled = !busy || session.state === 'stopping';
  $('newChat').disabled = busy || settingsBusy;
  $('unpairButton').disabled = busy || settingsBusy || !broker.pairing;
  $('savePort').disabled = busy || settingsBusy || !broker.pairing;
  $('tabChip').disabled = busy || !activeTab;
}
function showScreen() {
  $('pairPanel').hidden = settingsOpen || !!broker.pairing;
  $('agentPanel').hidden = settingsOpen || !broker.pairing;
  $('settingsPanel').hidden = !settingsOpen;
  $('settingsButton').setAttribute('aria-expanded', String(settingsOpen));
  $('brokerPort').value = broker.pairing?.brokerPort || 8670;
  $('profileLabel').textContent = broker.pairing ? `Hermes · ${broker.pairing.profile}` : 'Local Hermes';
  $('pairingLabelText').textContent = broker.pairing?.label || 'Chrome';
  $('pairNotice').hidden = !!broker.pairing || !broker.needsRepair;
  $('pairNotice').textContent = broker.needsRepair ? REPAIR_TEXT : '';
  syncBusy();
}
// A3/A2: a listener that cannot prove it holds this browser's key is not the paired Hermes.
// Everything stops (no chat, no automatic polling) until the user asks to check again.
function showUntrusted(message) {
  untrusted = true; ready = false;
  if (message) $('brokerTrustText').textContent = message.replace(/^This isn't your Hermes broker\.\s*/, '');
  $('brokerTrust').hidden = false;
  $('statusText').textContent = 'Not your broker'; $('statusDot').dataset.state = 'untrusted';
  $('connectionButton').title = 'This isn’t your Hermes broker · Check again';
  if (!session.busy) status('This isn’t your Hermes broker. Chat is stopped.', 'error');
  syncBusy();
}
function clearUntrusted() { untrusted = false; $('brokerTrust').hidden = true; }
// T3/R2-08: a full broker pool is not an impostor. Chat stays off (nothing is proven) and the panel retries.
function showBusy() {
  ready = false; clearUntrusted();
  $('statusText').textContent = 'Busy'; $('statusDot').dataset.state = 'busy';
  $('connectionButton').title = `${BUSY_MESSAGE} · Refresh connection`;
  if (!session.busy) status(BUSY_MESSAGE, 'busy');
  if (busyTimer === null) {
    busyTimer = setTimeout(() => { busyTimer = null; refresh(); }, busyDelay);
    busyDelay = Math.min(busyDelay * 2, 15000);
  }
  syncBusy();
}
function clearBusyRetry() { if (busyTimer !== null) clearTimeout(busyTimer); busyTimer = null; busyDelay = 2000; }
function showPaired() {
  $('pairError').textContent = ''; $('pairCode').removeAttribute('aria-invalid');
  showScreen(); status('Paired'); $('statusText').textContent = 'Paired'; $('statusDot').dataset.state = 'connecting';
}
function setTheme(theme) {
  document.documentElement.dataset.scheme = theme;
  $('themeToggle').textContent = theme === 'light' ? 'Light' : 'Dark';
  $('themeToggle').setAttribute('aria-label', `Switch to ${theme === 'light' ? 'Dark' : 'Light'} theme`);
}
$('themeToggle').addEventListener('click', async () => {
  const theme = document.documentElement.dataset.scheme === 'dark' ? 'light' : 'dark'; setTheme(theme);
  try { await call(chrome.storage.local, 'set', { sidecarTheme: theme }); }
  catch { status('Theme could not be saved.', 'error'); }
});
$('settingsButton').addEventListener('click', () => {
  settingsOpen = !settingsOpen; showScreen(); (settingsOpen ? $('backButton') : $('settingsButton')).focus();
});
function closeSettings() { settingsOpen = false; showScreen(); $('settingsButton').focus(); }
$('backButton').addEventListener('click', closeSettings);
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && !event.defaultPrevented && $('localSafetyPopover').hidden) {
    if (settingsOpen) closeSettings(); else if (session.busy) session.stop();
  }
});
$('pairForm').addEventListener('submit', async event => {
  event.preventDefault(); if (pairingBusy) return;
  pairingBusy = true; $('pairButton').disabled = true; $('pairButton').textContent = 'Pairing…'; $('pairError').textContent = ''; $('pairCode').removeAttribute('aria-invalid');
  const onProgress = phase => {
    const [button, text] = PAIR_PROGRESS[phase] || [];
    if (!button) return;
    $('pairButton').textContent = button; $('pairProgress').textContent = text; $('pairProgress').hidden = false;
  };
  try {
    $('pairCode').value = normalizePairCode($('pairCode').value);
    await broker.pair($('pairCode').value, $('pairPort').value, { label: $('pairLabel').value, onProgress });
    $('pairCode').value = ''; clearUntrusted(); showPaired(); $('chatInput').focus(); await refresh(true);
  } catch (error) {
    // K is saved: the worker reconnects from storage and status polling reports the result.
    if (broker.pairing) { $('pairCode').value = ''; showPaired(); }
    // Only a malformed code is known to be wrong. Busy (503), too many attempts (429, B2), a refused pairing (401: wrong
    // code, wrong port or a code voided by a Hermes restart) and a listener that is not your broker keep the code unmarked.
    else { $('pairError').textContent = error.message; if (isPairCodeFormat(error)) $('pairCode').setAttribute('aria-invalid', 'true'); }
  } finally { pairingBusy = false; $('pairButton').disabled = false; $('pairButton').textContent = 'Pair with Hermes'; $('pairProgress').hidden = true; $('pairProgress').textContent = ''; }
});
$('pairCode').addEventListener('input', () => { $('pairCode').removeAttribute('aria-invalid'); $('pairError').textContent = ''; });
// XXXX-XXXX-XXXX: tidy pasted or lowercase codes as soon as the field is left (pair() stays strict).
$('pairCode').addEventListener('blur', () => { $('pairCode').value = normalizePairCode($('pairCode').value); });
async function updateTab() {
  try {
    const tabs = await call(chrome.tabs, 'query', { active: true, currentWindow: true });
    const tab = tabs?.[0]; const url = new URL(tab?.url);
    // Do not hand Chrome internals, extension URLs or local filesystem paths to chat.
    activeTab = ['http:', 'https:'].includes(url.protocol) ? { title: tab.title || 'Untitled tab', url: tab.url } : null;
    $('tabChipTitle').textContent = activeTab?.title || 'No supported active tab';
    $('tabChipOrigin').textContent = activeTab ? url.origin : '';
    $('tabChip').title = activeTab ? `${activeTab.title}\n${url.origin}` : 'Open an HTTP or HTTPS tab';
  } catch { activeTab = null; $('tabChipTitle').textContent = 'Active tab unavailable'; $('tabChipOrigin').textContent = ''; }
  if (!activeTab) useTab = false;
  $('tabChip').setAttribute('aria-pressed', String(useTab)); syncBusy();
}
$('tabChip').addEventListener('click', async () => {
  await updateTab(); useTab = !!activeTab && !useTab;
  $('tabChip').setAttribute('aria-pressed', String(useTab)); $('tabChipAction').textContent = useTab ? '✓ Using this tab' : '＋ Use this tab';
});
async function send(event) {
  event?.preventDefault();
  // Reserved commands are intercepted BEFORE readiness checks and broker traffic.
  if (window.HermesLocalApprovals?.interceptComposer(event)) return;
  if (!initialized || !ready || untrusted || session.busy) return;
  const message = $('chatInput').value.trim(); if (!message) return;
  $('chatInput').value = ''; assistant = null; bubble('user', message);
  await session.send(message, useTab ? activeTab : null); syncBusy(); $('chatInput').focus();
}
$('chatForm').addEventListener('submit', send);
$('chatInput').addEventListener('keydown', event => {
  if (event.key === 'Enter' && !event.shiftKey && !event.repeat && !event.isComposing && event.keyCode !== 229) send(event);
});
$('chatStopBtn').addEventListener('click', () => session.stop());
$('newChat').addEventListener('click', () => {
  if (!session.newChat()) return;
  assistant = null; $('messageHistory').replaceChildren(); window.HermesCalmView.syncEmpty(); $('chatInput').focus();
});
for (const button of document.querySelectorAll('[data-prompt]')) button.addEventListener('click', () => {
  $('chatInput').value = button.dataset.prompt; $('chatInput').focus();
  // Synthetic prompt insertion deliberately does not grant local-command trust.
  $('chatInput').dispatchEvent(new Event('input', { bubbles: true }));
});
// force: an explicit user check. Automatic refreshes stop while the broker is untrusted.
async function refresh(force = false) {
  if (refreshBusy || !broker.pairing || (untrusted && force !== true)) return;
  refreshBusy = true;
  try {
    const [health, connection] = await Promise.all([broker.status(), broker.connection()]);
    clearUntrusted(); clearBusyRetry();
    if (connection?.state === 'untrusted') { showUntrusted(connection.lastError ? `${connection.lastError}.` : ''); return; }
    const state = connection?.state?.status || connection?.state || connection?.status || (health.extensionConnected ? 'connected' : 'connecting');
    $('statusText').textContent = state === 'connected' ? 'Connected' : state === 'connecting' ? 'Connecting' : state === 'unpaired' ? 'Not paired' : state === 'blocked' ? 'Blocked' : 'Offline';
    $('statusDot').dataset.state = typeof state === 'string' ? state : 'offline';
    $('connectionButton').title = connection?.lastError ? `${connection.lastError} · Refresh connection` : 'Refresh connection';
    ready = health.chat?.available === true;
    // B8: the worker refuses to connect when it cannot protect extension storage; say why.
    if (state === 'blocked' && !session.busy) status(connection?.lastError || 'Sidecar cannot protect its stored pairing key in this Chrome.', 'error');
    else if (!ready && !session.busy) status(health.chat?.reason || 'Chat is not available. Start the Hermes API server through Hermes.', 'error');
    else if (!session.busy && session.state === 'idle') status('Ready');
  } catch (error) {
    ready = false;
    if (isBrokerBusy(error)) showBusy();
    else if (isUntrustedBroker(error)) showUntrusted(error.message);
    else {
      $('statusText').textContent = 'Offline'; $('statusDot').dataset.state = 'offline';
      if (!session.busy) status(error?.status === 401 ? error.message : 'Cannot reach Sidecar. Start the Hermes gateway, check the broker port, then refresh connection.', 'error');
    }
  } finally { refreshBusy = false; syncBusy(); }
}
$('connectionButton').addEventListener('click', () => refresh(true));
$('brokerTrustRetry').addEventListener('click', () => refresh(true));
$('portForm').addEventListener('submit', async event => {
  event.preventDefault(); if (session.busy || settingsBusy) return;
  settingsBusy = true; syncBusy();
  const wanted = $('brokerPort').value;
  // Revalidation: the new port must prove it holds this browser's key before it is saved.
  $('settingsStatus').textContent = `Checking the broker on port ${wanted}…`;
  try { await broker.setPort(wanted); ready = false; clearUntrusted(); $('settingsStatus').textContent = 'Broker port saved. Reconnecting…'; await refresh(true); }
  catch (error) {
    $('brokerPort').value = broker.pairing?.brokerPort || 8670;
    $('settingsStatus').textContent = isUntrustedBroker(error) ? `Port not saved. ${error.message}` : error?.unreachable ? `Port not saved. Nothing answered on port ${wanted}: start Hermes with the new broker port first.` : `Port not saved. ${error.message}`;
  }
  finally { settingsBusy = false; syncBusy(); }
});
$('unpairButton').addEventListener('click', async () => {
  if (session.busy || settingsBusy || !window.confirm('Remove this browser’s pairing key? Revoke access in Hermes with /sidecar-chrome unpair.')) return;
  settingsBusy = true; syncBusy();
  try { await broker.unpair(); ready = false; clearUntrusted(); clearBusyRetry(); session.newChat(); $('messageHistory').replaceChildren(); useTab = false; settingsOpen = false; showScreen(); $('pairCode').focus(); $('statusText').textContent = 'Not paired'; $('statusDot').dataset.state = 'unpaired'; }
  catch (error) { $('settingsStatus').textContent = error.message; if (!broker.pairing) { settingsOpen = false; showScreen(); } }
  finally { settingsBusy = false; syncBusy(); }
});
async function initialize() {
  try {
    const saved = await call(chrome.storage.local, 'get', ['sidecarTheme']);
    setTheme(saved?.sidecarTheme === 'light' ? 'light' : 'dark');
    await broker.load(); initialized = true;
    // Prefill the Pair screen from a protocol-2 pairing that must be redone (never its token).
    if (broker.needsRepair) { $('pairPort').value = broker.repairHint?.brokerPort || 8670; $('pairLabel').value = broker.repairHint?.label || ''; }
    showScreen(); await Promise.all([refresh(), updateTab()]);
  } catch { $('pairError').textContent = 'Sidecar could not read extension storage. Reload the extension and try again.'; }
}
// Approval cards render inside the scrolling transcript (ported UI, unchanged);
// bring a newly arrived request into view so its buttons are not hidden.
new MutationObserver(records => {
  if (records.some(record => record.addedNodes.length)) $('localControlRequests').lastElementChild?.scrollIntoView({ block: 'nearest' });
}).observe($('localControlRequests'), { childList: true });
initialize();
chrome.tabs.onActivated?.addListener(updateTab);
chrome.tabs.onUpdated?.addListener((_id, change) => { if (change.url || change.title) updateTab(); });
window.addEventListener('focus', () => { updateTab(); refresh(); });
const poll = setInterval(() => { if (document.visibilityState === 'visible') refresh(); }, 15000);
window.addEventListener('pagehide', () => { clearInterval(poll); clearBusyRetry(); if (session.busy) session.stop(); });
