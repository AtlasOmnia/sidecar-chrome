// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// S4 security round 1 panel checks (docs/SECURITY-DECISIONS-R1.md B11, F-19, F-23): scripted radio /
// switch clicks (trusted `change`) do nothing; there is no page-script (evaluate) switch in v1;
// grant and composer submits need a fresh one-shot trusted Enter/press; link-request re-renders never put
// focus on Allow. Same standalone approach as cron-smoke.mjs: system Chrome headless + CDP, stubbed
// chrome.* and fetch. Not installed-extension or live-broker evidence. Writes no evidence files.
import { createServer } from 'node:http';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { resolve, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
const root = process.env.S4_PANEL_ROOT || resolve(dirname(fileURLToPath(import.meta.url)), '..');
const scratch = process.env.TMPDIR;
if (!scratch) throw new Error('Set TMPDIR to the assigned scratch directory');
const profile = await mkdtemp(resolve(scratch, 'sidecar-s4-chrome-'));
const server = createServer(async (req, res) => {
  try {
    const pathname = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname);
    // broker.mjs imports ../src/broker-client.js: serve extension/src too (from the real tree).
    const src = resolve(dirname(fileURLToPath(import.meta.url)), '../../src');
    const file = pathname.startsWith('/src/') ? resolve(src, '.' + pathname.slice(4)) : resolve(root, '.' + pathname);
    if (!file.startsWith(root + '/') && !file.startsWith(src + '/')) throw new Error('path');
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
const results = [];
const check = async (name, fn) => { try { await fn(); results.push({ name, pass: true }); } catch (error) { results.push({ name, pass: false, error: error.message.split('\n')[0] }); } };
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
  const messages = type => evaluate(`sidecarFixture.record.portMessages.filter(m => m.type === ${JSON.stringify(type)})`);
  await cdp('Runtime.enable'); await cdp('Page.enable');
  await cdp('Emulation.setDeviceMetricsOverride', { width: 375, height: 820, deviceScaleFactor: 2, mobile: false });
  await cdp('Page.navigate', { url: origin + '/sidepanel.html' }); await delay(750);
  for (let i = 0; i < 50 && !(await evaluate('!!document.getElementById("pairCode")?.offsetParent')); i++) await delay(100);
  // Pair (same steps as cron-smoke.mjs) to reach the agent panel.
  await click('#pairCode'); await cdp('Input.insertText', { text: 'abcd efgh jk23' });
  await click('#pairLabel'); await cdp('Input.insertText', { text: 'Mod account' });
  await key('Enter', 'Enter', 13);
  // Pairing runs PBKDF2 (600000 iterations) in the panel and in the stub broker: wait for it.
  for (let i = 0; i < 200 && await evaluate('document.getElementById("agentPanel").hidden'); i++) await delay(50);
  assert.equal(await evaluate('document.getElementById("agentPanel").hidden'), false, 'paired')

  await check('F-23: link re-render keeps focus off Allow', async () => {
    await evaluate('sidecarFixture.linkRequest("first")'); await delay(100);
    await evaluate('document.querySelectorAll("#linkRequests .local-buttons button")[1].focus()');
    assert.equal(await evaluate('document.activeElement.textContent'), 'Deny');
    await evaluate('sidecarFixture.linkRequest("second")'); await delay(100);
    assert.equal(await evaluate('document.activeElement.textContent'), 'Deny', 'focus stays on Deny');
    assert.match(await evaluate('document.activeElement.getAttribute("aria-label")'), /first/, 'same card');
    await evaluate('document.querySelector("#linkRequests .local-buttons button").focus()'); // user moves to Allow of the first card
    await evaluate('sidecarFixture.linkRequest("third")'); await delay(100);
    assert.notEqual(await evaluate('document.activeElement.textContent'), 'Allow', 'a new request never lands focus on Allow');
    for (let i = 0; i < 3; i++) { await click('#linkRequests .local-buttons button:last-child'); await delay(60); }
  });

  await check('B11: composer reserved command needs a fresh trusted Enter (requestSubmit after typing is ignored)', async () => {
    const before = await evaluate('document.getElementById("messageHistory").textContent');
    await click('#chatInput'); await cdp('Input.insertText', { text: '/approvals' });
    await evaluate('document.getElementById("chatForm").requestSubmit(document.getElementById("chatSendBtn"))'); await delay(100);
    assert.equal(await evaluate('document.getElementById("messageHistory").textContent'), before, 'scripted submit did nothing');
    assert.equal((await evaluate('sidecarFixture.record.requests.filter(r => r.url.endsWith("/v1/chat")).length')), 0, 'nothing sent to the agent');
    await click('#chatInput'); await key('Enter', 'Enter', 13); await delay(100);
    assert.match(await evaluate('document.getElementById("messageHistory").textContent'), /Agent approvals: /);
  });

  await click('#settingsButton'); await delay(150);

  await check('F-19: scripted radio.click() / switch click do not change mode, placement or my-tabs', async () => {
    await evaluate('document.querySelector("input[name=agentApprovals][value=everything]").click()');
    await evaluate('document.querySelector("input[name=agentTabs][value=group]").click()');
    await evaluate('document.querySelector("ul#linkedProfiles > li:nth-child(1) .switch-row input").click()'); await delay(100);
    assert.deepEqual(await messages('mode'), [], 'no mode message');
    assert.deepEqual((await messages('access')).filter(m => ['tab-placement', 'my-tabs'].includes(m.action)), [], 'no access change');
    assert.equal(await evaluate('document.querySelector("input[name=agentApprovals][value=risky]").checked'), true, 'radio restored');
  });

  await check('v1: no page-script (evaluate) switch and no evaluate message', async () => {
    assert.equal(await evaluate('document.getElementById("allowEvaluate")'), null);
    assert.deepEqual(await messages('evaluate'), []);
  });

  await check('F-19: trusted clicks still change mode and placement', async () => {
    await click('#agentApprovals input[value=everything]');
    assert.deepEqual((await messages('mode')).at(-1), { type: 'mode', mode: 'everything', confirmed: false });
    await click('input[name=agentTabs][value=group]');
    assert.deepEqual((await messages('access')).at(-1), { type: 'access', action: 'tab-placement', value: 'group' });
  });

  await check('SC2: grant submit is one-shot — a later requestSubmit(Add) with the same typed value is ignored', async () => {
    const card = 'ul#linkedProfiles > li:nth-child(2)';
    await click(`${card} .grant-form input`); await cdp('Input.insertText', { text: 'https://example.com/path' }); await key('Enter', 'Enter', 13); await delay(100);
    const count = (await messages('access')).filter(m => m.action === 'grant-add').length;
    assert.equal(count, 1, 'trusted Enter submits once');
    await evaluate(`(() => { const f = document.querySelector("${card} .grant-form"); f.requestSubmit(f.querySelector("button[type=submit]")); })()`); await delay(100);
    assert.equal((await messages('access')).filter(m => m.action === 'grant-add').length, count, 'replayed submit ignored');
    await click(`${card} .grant-form button[type=submit]`); await delay(100);
    assert.equal((await messages('access')).filter(m => m.action === 'grant-add').length, count + 1, 'a fresh press on Add submits');
  });

  await check('X5 (R4): a multi-tenant wildcard grant is refused once with a warning; only a trusted click on "Grant anyway" confirms it', async () => {
    const card = 'ul#linkedProfiles > li:nth-child(2)';
    const adds = async () => (await messages('access')).filter(m => m.action === 'grant-add');
    await click(`${card} .grant-form input`); await evaluate(`document.querySelector("${card} .grant-form input").select()`);
    await cdp('Input.insertText', { text: 'https://*.sharepoint.com' }); await key('Enter', 'Enter', 13); await delay(150);
    assert.deepEqual((await adds()).at(-1), { type: 'access', action: 'grant-add', profile: 'moderation', origin: 'https://*.sharepoint.com' }, 'first request carries no confirmation');
    assert.match(await evaluate(`document.querySelector("${card} .error").textContent`), /many different organizations/);
    assert.equal(await evaluate(`document.querySelector("${card} .grant-confirm").hidden`), false, 'confirmation offered');
    assert.ok(await evaluate(`document.querySelector("${card} .grant-confirm").getBoundingClientRect().height`) >= 32, 'rendered, target >= 32px');
    assert.equal(await evaluate('sidecarFixture.access.profiles.moderation.grants.includes("https://*.sharepoint.com")'), false, 'nothing granted yet');
    const count = (await adds()).length;
    await evaluate(`document.querySelector("${card} .grant-confirm").click()`); await delay(100);
    assert.equal((await adds()).length, count, 'a scripted click confirms nothing');
    await click(`${card} .grant-confirm`); await delay(150);
    assert.deepEqual((await adds()).at(-1), { type: 'access', action: 'grant-add', profile: 'moderation', origin: 'https://*.sharepoint.com', confirmMultiTenant: true });
    assert.equal(await evaluate('sidecarFixture.access.profiles.moderation.grants.includes("https://*.sharepoint.com")'), true);
    assert.equal(await evaluate(`document.querySelector("${card} .grant-confirm").hidden`), true);
  });

  await check('X1 (R4): an approval card names the older agent tab its cap eviction closes', async () => {
    await click('#backButton'); await delay(150);
    await evaluate('sidecarFixture.pendingEviction()'); await delay(150);
    const text = await evaluate('document.querySelector(".local-request .local-closes")?.textContent || ""');
    assert.match(text, /^Also closes an older agent tab: tab 104 · https:\/\/evil\.example\.$/);
    assert.equal(await evaluate('document.querySelector(".local-request .local-closes").hidden'), false);
  });

  await check('no runtime exceptions', async () => { assert.deepEqual(errors, []); });
} finally {
  ws?.close(); chrome.kill(); server.close();
  await new Promise(r => chrome.exitCode !== null ? r() : chrome.once('exit', r));
  await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}
const pass = results.every(r => r.pass);
console.log(JSON.stringify({ pass, results, boundary: 'Standalone stubbed Chrome APIs and fetch only; not installed extension, real side panel or live broker evidence.' }, null, 1));
if (!pass) process.exitCode = 1;
