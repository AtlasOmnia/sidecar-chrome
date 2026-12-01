// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Cron-mode panel evidence (W6): pairing name, Hermes link prompt, linked profiles / site grants /
// agent tab placement in Settings, dark + light. Same standalone approach as browser-smoke.mjs:
// system Chrome headless + CDP, stubbed chrome.* and fetch. Not installed-extension or live-broker evidence.
import { createServer } from 'node:http';
import { readFile, mkdir, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { resolve, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const scratch = process.env.TMPDIR;
if (!scratch) throw new Error('Set TMPDIR to the assigned scratch directory');
// Evidence never lands in the repository (see browser-smoke.mjs): SIDECAR_EVIDENCE_DIR / SIDECAR_SMOKE_EVIDENCE.
const evidence = resolve(process.env.SIDECAR_EVIDENCE_DIR || resolve(scratch, 'sidecar-chrome-evidence'), process.env.SIDECAR_SMOKE_EVIDENCE || 'w6');
await mkdir(evidence, { recursive: true });
const profile = await mkdtemp(resolve(scratch, 'sidecar-w6-chrome-'));
const server = createServer(async (req, res) => {
  try {
    const pathname = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname);
    // broker.mjs imports ../src/broker-client.js (shared protocol 3 code): serve extension/src too.
    const file = pathname.startsWith('/src/') ? resolve(root, '..' + pathname) : resolve(root, '.' + pathname);
    if (!file.startsWith(root + '/') && !file.startsWith(resolve(root, '../src') + '/')) throw new Error('path');
    let content = await readFile(file);
    if (pathname === '/sidepanel.html') content = Buffer.from(content.toString().replace('<script defer src="approval-commands.js">', '<script src="test/chrome-stub.js"></script><script defer src="approval-commands.js">'));
    const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css' };
    res.writeHead(200, { 'Content-Type': types[extname(file)] || 'application/octet-stream' }); res.end(content);
  } catch { res.writeHead(404); res.end(); }
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const origin = `http://127.0.0.1:${server.address().port}`;
const chrome = spawn('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', ['--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-background-networking', '--disable-component-update', '--disable-sync', `--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'], { stdio: 'ignore' });
let ws;
const delay = ms => new Promise(r => setTimeout(r, ms));
try {
  let port;
  for (let i = 0; i < 100; i++) { try { port = (await readFile(resolve(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]; break; } catch { await delay(100); } }
  if (!port) throw new Error('Chrome did not start');
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  ws = new WebSocket(targets.find(t => t.type === 'page').webSocketDebuggerUrl);
  await new Promise((r, j) => { ws.addEventListener('open', r, { once: true }); ws.addEventListener('error', j, { once: true }); });
  let id = 0; const pending = new Map(), errors = [];
  ws.addEventListener('message', event => { const m = JSON.parse(event.data); if (m.method === 'Runtime.exceptionThrown') errors.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text); if (m.id) { const p = pending.get(m.id); pending.delete(m.id); if (m.error) p.reject(new Error(JSON.stringify(m.error))); else p.resolve(m.result); } });
  const cdp = (method, params = {}) => new Promise((resolve, reject) => { const n = ++id; pending.set(n, { resolve, reject }); ws.send(JSON.stringify({ id: n, method, params })); });
  const evaluate = async expression => { const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.text); return r.result.value; };
  const center = selector => evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.scrollIntoView({ block: 'center' }); const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
  const click = async selector => { const p = await center(selector); await cdp('Input.dispatchMouseEvent', { type: 'mousePressed', ...p, button: 'left', clickCount: 1 }); await cdp('Input.dispatchMouseEvent', { type: 'mouseReleased', ...p, button: 'left', clickCount: 1 }); await delay(60); };
  const key = async (key, code, keyCode) => { await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: keyCode, ...(key === 'Enter' ? { text: '\r' } : {}) }); await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: keyCode }); await delay(60); };
  const shots = [];
  const screenshot = async name => { const r = await cdp('Page.captureScreenshot', { format: 'png' }); const path = resolve(evidence, name + '.png'); await writeFile(path, Buffer.from(r.data, 'base64')); shots.push(path); console.log(path); };
  const overflow = async () => { assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), 'No horizontal body overflow'); };
  const accessMessages = () => evaluate('sidecarFixture.record.portMessages.filter(m => m.type === "access")');
  const setTheme = async theme => { if (await evaluate('document.documentElement.dataset.scheme') !== theme) await click('#themeToggle'); };
  await cdp('Runtime.enable'); await cdp('Page.enable');
  await cdp('Emulation.setDeviceMetricsOverride', { width: 375, height: 820, deviceScaleFactor: 2, mobile: false });
  await cdp('Page.navigate', { url: origin + '/sidepanel.html' }); await delay(750);

  // Pair screen: browser name field (label sent to /v1/pair and stored).
  assert.equal(await evaluate('document.getElementById("pairLabel").placeholder'), 'Chrome');
  assert.equal(await evaluate('document.querySelector("label[for=pairLabel]").textContent'), 'Name this browser');
  await click('#pairCode'); await cdp('Input.insertText', { text: 'abcd efgh jk23' });
  await click('#pairLabel'); await cdp('Input.insertText', { text: 'Mod account' });
  await overflow(); await screenshot('pair-label-dark-375');
  await setTheme('light'); await screenshot('pair-label-light-375');
  await click('#pairLabel'); await key('Enter', 'Enter', 13);
  // Pairing runs PBKDF2 (600000 iterations) in the panel and in the stub broker: wait for it.
  for (let i = 0; i < 200 && await evaluate('document.getElementById("agentPanel").hidden'); i++) await delay(50);
  assert.equal(await evaluate('JSON.parse(sidecarFixture.record.requests.find(r => r.url.endsWith("/v1/pair")).body).label'), 'Mod account');
  assert.equal(await evaluate('sidecarFixture.record.store.sidecarPairing.label'), 'Mod account');
  assert.equal(await evaluate('document.getElementById("agentPanel").hidden'), false);

  // Tab chip no longer sits flush on the composer: focus ring must not cross it.
  await click('#chatInput');
  const gap = await evaluate('(() => { const chip = document.getElementById("tabChip").getBoundingClientRect(), box = document.getElementById("chatInput").getBoundingClientRect(); return box.top - chip.bottom; })()');
  assert.ok(gap >= 4, `chip/composer gap ${gap}px`);
  await screenshot('chat-chip-focus-light-375'); await setTheme('dark'); await click('#chatInput'); await screenshot('chat-chip-focus-dark-375');
  { // Zoomed composer crop for the chip/focus-ring check.
    const box = await evaluate('(() => { const r = document.querySelector(".composer-box").getBoundingClientRect(); return { x: r.x, y: r.y, width: r.width, height: r.height }; })()');
    const r = await cdp('Page.captureScreenshot', { format: 'png', clip: { ...box, scale: 3 } });
    const path = resolve(evidence, 'chat-chip-focus-dark-375-zoom.png'); await writeFile(path, Buffer.from(r.data, 'base64')); shots.push(path); console.log(path);
  }

  // Link prompt: Allow / Deny only via trusted clicks.
  await evaluate('sidecarFixture.linkRequest("moderation")'); await delay(100);
  assert.equal(await evaluate('document.getElementById("linkRequests").hidden'), false);
  assert.match(await evaluate('document.getElementById("linkRequests").textContent'), /Hermes profile moderation wants to use this Chrome/);
  await overflow(); await screenshot('link-prompt-dark-375');
  await setTheme('light'); await screenshot('link-prompt-light-375');
  await evaluate('document.querySelector("#linkRequests .local-buttons button").click()');
  assert.equal((await accessMessages()).length, 0, 'synthetic Allow is ignored');
  await click('#linkRequests .local-buttons button:last-child');
  assert.deepEqual((await accessMessages()).at(-1), { type: 'access', action: 'link-decision', id: 'link-1', allowed: false });
  assert.equal(await evaluate('document.getElementById("linkRequests").hidden'), true);
  await evaluate('sidecarFixture.linkRequest("nightly-report")'); await delay(100);
  await click('#linkRequests .local-buttons button:first-child');
  assert.deepEqual((await accessMessages()).at(-1), { type: 'access', action: 'link-decision', id: 'link-2', allowed: true });

  // Settings: browser name, agent tabs placement, linked profiles with grants.
  await click('#settingsButton'); await delay(100);
  assert.equal(await evaluate('document.getElementById("pairingLabelText").textContent'), 'Mod account');
  assert.deepEqual(await evaluate('[...document.querySelectorAll(".profile-name")].map(e => e.textContent)'), ['main', 'moderation', 'nightly-report']);
  assert.deepEqual(await evaluate('[...document.querySelectorAll(".grant-origin")].map(e => e.textContent)'), ['https://*.reddit.com', 'https://www.redditstatic.com']);
  // Synthetic changes never reach the worker.
  await evaluate('(() => { const r = document.querySelector("input[name=agentTabs][value=group]"); r.checked = true; r.dispatchEvent(new Event("change", { bubbles: true })); const f = document.querySelector(".grant-form"); f.querySelector("input").value = "https://evil.example"; f.requestSubmit(); })()');
  assert.equal((await accessMessages()).length, 2, 'synthetic settings changes (incl. trusted-looking requestSubmit) ignored');
  assert.equal(await evaluate('document.querySelector("input[name=agentTabs][value=window]").checked'), true);
  await evaluate('document.querySelector(".grant-form input").value = ""');
  // Trusted typing followed by a scripted requestSubmit() (which Chrome marks trusted) is still ignored.
  await click('ul#linkedProfiles > li:nth-child(1) .grant-form input'); await cdp('Input.insertText', { text: 'https://typed.example' });
  await evaluate('document.querySelector("ul#linkedProfiles > li:nth-child(1) .grant-form").requestSubmit()');
  assert.equal((await accessMessages()).length, 2, 'requestSubmit without the Add button is ignored');
  await evaluate('document.querySelector("ul#linkedProfiles > li:nth-child(1) .grant-form input").value = ""');
  // Trusted add (typing + Enter), toggle, placement, remove.
  const redditCard = 'ul#linkedProfiles > li:nth-child(2)';
  await click(`${redditCard} .grant-form input`); await cdp('Input.insertText', { text: 'https://old.reddit.com' }); await key('Enter', 'Enter', 13);
  assert.deepEqual((await accessMessages()).at(-1), { type: 'access', action: 'grant-add', profile: 'moderation', origin: 'https://old.reddit.com' });
  assert.equal(await evaluate(`document.querySelector("${redditCard} .grant-form input").value`), '', 'input cleared after save');
  await click(`${redditCard} .grant-form input`); await cdp('Input.insertText', { text: 'https://example.com/path' }); await key('Enter', 'Enter', 13);
  assert.equal(await evaluate(`document.querySelector("${redditCard} .grant-form input").getAttribute("aria-invalid")`), 'true');
  assert.match(await evaluate('document.getElementById("accessStatus").textContent'), /no path/);
  assert.match(await evaluate(`document.querySelector("${redditCard} .grant-form + .error").textContent`), /no path/, 'error shown next to its field');
  await evaluate(`document.querySelector("${redditCard} .grant-form input").value = ""`);
  await click(`${redditCard} .switch-row input`);
  assert.deepEqual((await accessMessages()).at(-1), { type: 'access', action: 'my-tabs', profile: 'moderation', value: true });
  await click(`${redditCard} .switch-row input`);
  await click('input[name=agentTabs][value=group]');
  assert.deepEqual((await accessMessages()).at(-1), { type: 'access', action: 'tab-placement', value: 'group' });
  await click('input[name=agentTabs][value=window]');
  await click(`${redditCard} .grant-list li:nth-child(2) .link-button`);
  assert.deepEqual((await accessMessages()).at(-1), { type: 'access', action: 'grant-remove', profile: 'moderation', origin: 'https://www.redditstatic.com' });
  assert.equal(await evaluate(`document.querySelector("${redditCard} .link-button").getAttribute("aria-label")`), 'Remove https://*.reddit.com for moderation');
  // Accessibility basics of the new controls.
  assert.equal(await evaluate('[...document.querySelectorAll("#agentAccess input")].every(i => i.labels?.length > 0)'), true, 'every input labelled');
  // Rendered targets only (a hidden control, e.g. the multi-tenant "Grant anyway" button, has no box).
  assert.equal(await evaluate('[...document.querySelectorAll("#agentAccess button")].filter(b => !b.closest(\"[hidden]\")).every(b => b.getBoundingClientRect().height >= 32)'), true, 'targets >= 32px');
  assert.equal(await evaluate('[...document.querySelectorAll("#agentAccess button")].filter(b => b.closest(\"[hidden]\")).every(b => b.getBoundingClientRect().height === 0)'), true, 'hidden controls are not rendered');
  // Evidence: tall viewport so the whole section fits.
  await cdp('Emulation.setDeviceMetricsOverride', { width: 375, height: 1500, deviceScaleFactor: 2, mobile: false }); await delay(100);
  await evaluate('document.getElementById("agentAccess").scrollIntoView({ block: "start" })'); await delay(60);
  await overflow(); await screenshot('settings-access-light-375');
  await setTheme('dark'); await evaluate('document.getElementById("agentAccess").scrollIntoView({ block: "start" })'); await screenshot('settings-access-dark-375');
  await cdp('Emulation.setDeviceMetricsOverride', { width: 320, height: 1700, deviceScaleFactor: 2, mobile: false }); await delay(100);
  assert.equal(await evaluate('(() => { const ctx = document.createElement("canvas").getContext("2d"); return [...document.querySelectorAll(".grant-form input")].every(i => { const cs = getComputedStyle(i); ctx.font = cs.font; return ctx.measureText(i.placeholder).width + parseFloat(cs.paddingLeft) + parseFloat(cs.paddingRight) <= i.clientWidth; }); })()'), true, 'placeholder fits at 320px');
  await evaluate('document.querySelector("#agentAccess .always-ask").scrollIntoView({ block: "end" })'); await delay(60);
  await overflow(); await screenshot('settings-access-dark-320');
  // Remove link uses the native confirm.
  await evaluate('window.confirm = () => true');
  await click('ul#linkedProfiles > li:nth-child(3) .profile-head button');
  assert.deepEqual((await accessMessages()).at(-1), { type: 'access', action: 'link-remove', profile: 'nightly-report' });
  await click('#backButton'); assert.equal(await evaluate('document.activeElement.id'), 'settingsButton');
  assert.deepEqual(errors, []);
  const result = { pass: true, assertions: ['pair label field + label sent to /v1/pair and stored', 'tab chip >= 4px above composer', 'link prompt shown; synthetic Allow ignored; trusted Deny/Allow sent', 'settings: browser name, linked profiles, grants rendered', 'synthetic placement/grant changes ignored', 'trusted grant add/remove, invalid grant error + aria-invalid, my-tabs toggle, placement radios, link remove', 'inputs labelled, targets >= 32px', '320/375 no horizontal overflow', 'no runtime exceptions'], screenshots: shots.length, boundary: 'Standalone stubbed Chrome APIs and fetch only; not installed extension, real side panel or live broker evidence.' };
  await writeFile(resolve(evidence, 'cron-panel-results.json'), JSON.stringify(result, null, 2)); console.log(JSON.stringify(result));
} finally {
  ws?.close(); chrome.kill(); server.close();
  await new Promise(r => chrome.exitCode !== null ? r() : chrome.once('exit', r));
  await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}
