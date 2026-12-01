// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Standalone Chrome/CDP fallback when Playwright is not installed. The HTTP
// harness adds one external fixture script; production HTML stays untouched.
import { createServer } from 'node:http';
import { readFile, mkdir, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { resolve, dirname, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const scratch = process.env.TMPDIR;
if (!scratch) throw new Error('Set TMPDIR to the assigned scratch directory');
// Evidence never lands in the repository: SIDECAR_EVIDENCE_DIR (default $TMPDIR/sidecar-chrome-evidence),
// SIDECAR_SMOKE_EVIDENCE names the sub-folder so a later lane does not overwrite earlier evidence.
const evidence = resolve(process.env.SIDECAR_EVIDENCE_DIR || resolve(scratch, 'sidecar-chrome-evidence'), process.env.SIDECAR_SMOKE_EVIDENCE || 'w3');
await mkdir(evidence, { recursive: true });
const profile = await mkdtemp(resolve(scratch, 'sidecar-w3-chrome-'));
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
  const click = async selector => { const p = await evaluate(`(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`); await cdp('Input.dispatchMouseEvent', { type: 'mousePressed', ...p, button: 'left', clickCount: 1 }); await cdp('Input.dispatchMouseEvent', { type: 'mouseReleased', ...p, button: 'left', clickCount: 1 }); await delay(50); };
  const screenshot = async name => { const r = await cdp('Page.captureScreenshot', { format: 'png' }); const path = resolve(evidence, name + '.png'); await writeFile(path, Buffer.from(r.data, 'base64')); console.log(path); };
  const overflow = async () => { assert.ok(await evaluate('document.documentElement.scrollWidth <= innerWidth'), 'No horizontal body overflow'); };
  const waitFor = async (expression, label, ms = 10000) => { for (const end = Date.now() + ms; Date.now() < end; await delay(50)) if (await evaluate(expression)) return; throw new Error(`timed out waiting for ${label}`); };
  await cdp('Runtime.enable'); await cdp('Page.enable');
  await cdp('Emulation.setDeviceMetricsOverride', { width: 375, height: 820, deviceScaleFactor: 1, mobile: false });
  await cdp('Page.navigate', { url: origin + '/sidepanel.html' }); await delay(750);
  assert.equal(await evaluate('document.documentElement.dataset.scheme'), 'dark');
  assert.equal(await evaluate('document.getElementById("pairPanel").hidden'), false); await overflow(); await screenshot('pair-dark-375');
  await click('#themeToggle'); await screenshot('pair-light-375');
  // B2 (R3-04): a 429 from /v1/pair reads "Too many attempts — wait a moment", keeps the code and does not mark
  // it invalid; a refused pairing reads "Pairing failed" (I4: names the port, a running Hermes and the restart rule;
  // the code is not marked invalid, it may be right); an impostor's refusal never marks the code invalid; only a
  // malformed code is marked invalid. Nothing is stored by any of them.
  await evaluate('sidecarFixture.rateLimited = true; document.getElementById("pairCode").value = "abcd efgh jk23"; document.getElementById("pairForm").requestSubmit()');
  await waitFor('document.getElementById("pairError").textContent.startsWith("Too many attempts — wait a moment")', 'rate-limit message', 20000);
  assert.equal(await evaluate('document.getElementById("pairCode").getAttribute("aria-invalid")'), null, 'a rate limit is not a wrong code');
  assert.equal(await evaluate('document.getElementById("pairCode").value'), 'ABCD-EFGH-JK23', 'the code is kept');
  assert.equal(await evaluate('document.getElementById("pairError").textContent.includes("Pairing failed")'), false);
  assert.equal(await evaluate('sidecarFixture.record.store.sidecarPairing === undefined'), true, 'nothing paired');
  await overflow(); await screenshot('pair-rate-limited-light-375');
  await evaluate('sidecarFixture.rateLimited = false; document.getElementById("pairCode").value = "ZZZZ-ZZZZ-ZZZZ"; document.getElementById("pairForm").requestSubmit()');
  await waitFor('document.getElementById("pairError").textContent.startsWith("Pairing failed")', 'wrong-code message', 20000);
  assert.equal(await evaluate('document.getElementById("pairCode").getAttribute("aria-invalid")'), null, 'a 401 may be a wrong port: the code is not called wrong');
  assert.ok(await evaluate('/broker port/.test(document.getElementById("pairError").textContent) && /same code may still work/.test(document.getElementById("pairError").textContent)'), 'the 401 message names the port and that the code may still work');
  assert.equal(await evaluate('sidecarFixture.record.store.sidecarPairing === undefined'), true, 'nothing paired');
  await screenshot('pair-wrong-code-light-375');
  await evaluate('sidecarFixture.pairImpostor = true; document.getElementById("pairCode").value = "ABCD-EFGH-JK23"; document.getElementById("pairForm").requestSubmit()');
  await waitFor('document.getElementById("pairError").textContent.startsWith("This isn\'t your Hermes broker")', 'impostor-at-pairing message', 20000);
  assert.equal(await evaluate('document.getElementById("pairCode").getAttribute("aria-invalid")'), null, 'an impostor refusal does not mark the right code invalid');
  assert.equal(await evaluate('document.getElementById("pairCode").value'), 'ABCD-EFGH-JK23', 'the code is kept');
  assert.equal(await evaluate('sidecarFixture.record.store.sidecarPairing === undefined'), true, 'nothing paired');
  await screenshot('pair-impostor-light-375');
  await evaluate('sidecarFixture.pairImpostor = false; document.getElementById("pairCode").value = "ABCD-EFGH"; document.getElementById("pairForm").requestSubmit()');
  await waitFor('document.getElementById("pairError").textContent.startsWith("Enter the code exactly as shown")', 'format message', 20000);
  assert.equal(await evaluate('document.getElementById("pairCode").getAttribute("aria-invalid")'), 'true', 'a malformed code is marked invalid');
  // P2: the panel shows progress while PBKDF2 (600000 iterations) runs; record every progress text it shows.
  await evaluate('window.__progress = []; new MutationObserver(() => { const p = document.getElementById("pairProgress"); if (!p.hidden && p.textContent) __progress.push(p.textContent + " | " + document.getElementById("pairButton").textContent); }).observe(document.getElementById("pairForm"), { attributes: true, childList: true, characterData: true, subtree: true })');
  await evaluate('document.getElementById("pairCode").value="abcd efgh jk23"; document.getElementById("pairForm").requestSubmit()');
  await waitFor('!document.getElementById("agentPanel").hidden', 'paired');
  const progress = await evaluate('__progress');
  assert.ok(progress.some(text => /^Securing your code .* \| Securing code…$/.test(text)), `deriving progress shown: ${JSON.stringify(progress)}`);
  assert.equal(await evaluate('document.getElementById("pairProgress").hidden'), true, 'progress cleared after pairing');
  assert.equal(await evaluate('document.getElementById("agentPanel").hidden'), false);
  assert.equal(await evaluate('sidecarFixture.record.store.sidecarPairing.brokerPort'), 8670);
  // P1/P2/A1, 3.2/3.3: the code never travels, nothing is derived from it in clear (no codeId), the answer carries no token,
  // and only K + pairing id are stored (never T, which each side derives itself).
  assert.equal(await evaluate('JSON.stringify(sidecarFixture.record.requests).includes("EFGHJK23") || JSON.stringify(sidecarFixture.record.requests).includes("EFGH-JK23")'), false);
  assert.deepEqual(await evaluate('Object.keys(JSON.parse(sidecarFixture.record.requests.find(r => r.url.endsWith("/v1/pair")).body)).sort()'), ['extensionId', 'mac', 'nc']);
  assert.deepEqual(await evaluate('Object.keys(sidecarFixture.record.store.sidecarPairing).sort()'), ['brokerPort', 'key', 'label', 'pairedAt', 'pairing', 'profile']);
  assert.equal(await evaluate('sidecarFixture.record.pairAnswers.length'), 1);
  assert.deepEqual(await evaluate('Object.keys(JSON.parse(sidecarFixture.record.pairAnswers[0])).sort()'), ['label', 'ns', 'pairing', 'profile', 'proof'], 'no token in the pairing answer');
  // R4 K2 (3.3): the stored label and profile are exactly the ones the proof covered.
  assert.equal(await evaluate('sidecarFixture.record.store.sidecarPairing.label === JSON.parse(sidecarFixture.record.pairAnswers[0]).label && sidecarFixture.record.store.sidecarPairing.profile === JSON.parse(sidecarFixture.record.pairAnswers[0]).profile'), true);
  assert.equal(await evaluate('sidecarFixture.record.secrets.length'), 1);
  assert.equal(await evaluate('sidecarFixture.record.secrets.some(t => JSON.stringify(sidecarFixture.record.store).includes(t) || JSON.stringify(sidecarFixture.record.requests).includes(t) || sidecarFixture.record.pairAnswers.some(a => a.includes(t)))'), false, 'T is never stored or sent');
  assert.equal(await evaluate('sidecarFixture.record.requests.some(r => /Bearer/.test(r.authorization || ""))'), false);
  await screenshot('chat-empty-light-375');
  await click('#tabChip'); assert.equal(await evaluate('document.getElementById("tabChip").getAttribute("aria-pressed")'), 'true');
  await click('#chatInput'); await cdp('Input.insertText', { text: 'What is Sidecar?' });
  await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
  await waitFor('document.getElementById("messageHistory").textContent.includes("Sidecar keeps")', 'chat reply');
  // T2: the broker decrypted the body (tab context included); the wire carried {v, iv, ct} only, never plaintext.
  assert.equal(await evaluate('sidecarFixture.record.chats[0].tab.title'), 'Sidecar — project notes');
  assert.equal(await evaluate('sidecarFixture.record.chats[0].message'), 'What is Sidecar?');
  assert.deepEqual(await evaluate('Object.keys(JSON.parse(sidecarFixture.record.requests.find(r => r.url.endsWith("/v1/chat")).body))'), ['v', 'iv', 'ct']);
  assert.equal(await evaluate('["What is Sidecar", "project notes", "example.org/sidecar"].some(s => JSON.stringify(sidecarFixture.record.requests).includes(s))'), false, 'no plaintext chat on the wire');
  // RR2-01: a fresh signed status probe immediately precedes every chat post.
  assert.equal(await evaluate('(() => { const r = sidecarFixture.record.requests; const i = r.findIndex(x => x.url.endsWith("/v1/chat")); return new URL(r[i - 1].url).pathname; })()'), '/v1/status');
  await screenshot('chat-light-375'); await click('#themeToggle'); await screenshot('chat-dark-375');
  // F-01/SC2-01: an impostor on the broker port (unsigned answers) -> "not your broker", chat stops, nothing sent.
  const chatsBefore = await evaluate('sidecarFixture.record.requests.filter(r => r.url.endsWith("/v1/chat")).length');
  await evaluate('sidecarFixture.impostor = true'); await click('#connectionButton'); await delay(200);
  assert.equal(await evaluate('document.getElementById("brokerTrust").hidden'), false);
  assert.equal(await evaluate('document.getElementById("statusText").textContent'), 'Not your broker');
  assert.equal(await evaluate('document.getElementById("chatSendBtn").disabled'), true);
  await click('#chatInput'); await cdp('Input.insertText', { text: 'secret plan' });
  await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }); await delay(150);
  assert.equal(await evaluate('sidecarFixture.record.requests.filter(r => r.url.endsWith("/v1/chat")).length'), chatsBefore);
  assert.equal(await evaluate('JSON.stringify(sidecarFixture.record.requests).includes("secret plan")'), false);
  await overflow(); await screenshot('untrusted-dark-375');
  await evaluate('sidecarFixture.impostor = false; document.getElementById("chatInput").value = ""'); await click('#brokerTrustRetry'); await delay(200);
  assert.equal(await evaluate('document.getElementById("brokerTrust").hidden'), true);
  assert.equal(await evaluate('document.getElementById("chatSendBtn").disabled'), false);
  // T3/R2-08: an unsigned 503 busy shows "Sidecar is busy — retrying" (never "not your broker"), blocks chat and recovers by itself.
  const chatsBeforeBusy = await evaluate('sidecarFixture.record.requests.filter(r => r.url.endsWith("/v1/chat")).length');
  await evaluate('sidecarFixture.busy = true'); await click('#connectionButton'); await delay(200);
  assert.equal(await evaluate('document.getElementById("statusText").textContent'), 'Busy');
  assert.equal(await evaluate('document.getElementById("statusDot").dataset.state'), 'busy');
  assert.equal(await evaluate('document.getElementById("chatStatus").textContent'), 'Sidecar is busy — retrying');
  assert.equal(await evaluate('document.getElementById("brokerTrust").hidden'), true, 'busy is not "not your broker"');
  assert.equal(await evaluate('document.body.textContent.includes("Not your broker")'), false);
  assert.equal(await evaluate('document.getElementById("chatSendBtn").disabled'), true);
  await overflow(); await screenshot('busy-dark-375');
  await evaluate('sidecarFixture.busy = false');
  await waitFor('document.getElementById("statusText").textContent === "Connected" && !document.getElementById("chatSendBtn").disabled', 'automatic busy retry', 6000);
  assert.equal(await evaluate('document.getElementById("chatStatus").textContent'), 'Ready');
  assert.equal(await evaluate('sidecarFixture.record.requests.filter(r => r.url.endsWith("/v1/chat")).length'), chatsBeforeBusy, 'no chat post while busy');
  const before = await evaluate('sidecarFixture.record.requests.filter(r=>r.url.endsWith("/v1/chat")).length');
  await click('#chatInput'); await cdp('Input.insertText', { text: '/approvals' });
  await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 }); await delay(100);
  assert.equal(await evaluate('sidecarFixture.record.requests.filter(r=>r.url.endsWith("/v1/chat")).length'), before);
  assert.ok((await evaluate('document.getElementById("messageHistory").textContent')).includes('Agent approvals: Ask for risky actions'));
  // Synthetic reserved command is swallowed without changing policy or sending chat.
  await evaluate('document.getElementById("chatInput").value="/yolo"; document.getElementById("chatInput").dispatchEvent(new Event("input",{bubbles:true})); document.getElementById("chatForm").requestSubmit()');
  assert.equal(await evaluate('sidecarFixture.record.portMessages.some(m=>m.type==="mode")'), false);
  await evaluate('document.getElementById("chatInput").value=""; sidecarFixture.pending()'); await delay(100);
  assert.ok(await evaluate('(() => { const b = document.querySelector(".local-buttons").getBoundingClientRect(), v = document.getElementById("chatViewport").getBoundingClientRect(); return b.top >= v.top && b.bottom <= v.bottom; })()'), 'New approval buttons are scrolled into view');
  await screenshot('approval-dark-375');
  const decisions = await evaluate('sidecarFixture.record.portMessages.filter(m=>m.type==="decision").length');
  await evaluate('document.querySelector(".local-buttons button").click()');
  assert.equal(await evaluate('sidecarFixture.record.portMessages.filter(m=>m.type==="decision").length'), decisions);
  await evaluate('document.querySelector(".local-buttons").scrollIntoView()'); await click('.local-buttons button:last-child');
  assert.equal(await evaluate('sidecarFixture.record.portMessages.at(-1).decision'), 'deny');
  await click('#localSafetyToggle'); assert.equal(await evaluate('document.getElementById("localSafetyPopover").hidden'), false); await screenshot('safety-dark-375');
  await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  assert.equal(await evaluate('document.activeElement.id'), 'localSafetyToggle');
  await click('#settingsButton'); await screenshot('settings-dark-375');
  await click('#themeToggle'); await screenshot('settings-light-375');
  // v1: page JavaScript evaluation is not offered, so Settings has no page-script switch and writes no such preference.
  assert.equal(await evaluate('document.getElementById("allowEvaluate")'), null);
  assert.equal(await evaluate('JSON.stringify(sidecarFixture.record.store).includes("allowEvaluate")'), false);
  await click('#backButton'); assert.equal(await evaluate('document.activeElement.id'), 'settingsButton');
  for (const width of [320, 768, 1440]) { await cdp('Emulation.setDeviceMetricsOverride', { width, height: 820, deviceScaleFactor: 1, mobile: false }); await overflow(); await screenshot(`chat-light-${width}`); }
  assert.deepEqual(errors, []);
  const result = { pass: true, assertions: ['pairing storage and navigation', 'protocol 3.3 pairing: 12-symbol code normalized, no codeId, port-bound MAC over label and Chrome profile, answer without token, proof over the answered profile and label, PBKDF2 progress shown, stores K only (never T)', '429 at pairing: "Too many attempts — wait a moment", code kept, not marked invalid; a refused pairing reads "Pairing failed" with the port/restart guidance and is not marked invalid; an impostor refusal keeps the code unmarked; only a malformed code is marked invalid', 'impostor broker shows not-your-broker and blocks chat', 'unsigned 503 busy shows "Sidecar is busy — retrying", blocks chat, retries and recovers', 'light/dark toggle', 'broker chat + explicit tab context, encrypted on the wire ({v,iv,ct} only), fresh status probe before the post', 'local /approvals interception', 'synthetic /yolo blocked', 'synthetic approval blocked', 'approval card scrolled into view', 'trusted Deny decision', 'shield Escape focus restoration', 'settings focus restoration', 'no page-script switch (evaluate not offered in v1)', '320/375/768/1440 no horizontal overflow', 'no runtime exceptions'], screenshots: 17, boundary: 'Standalone stubbed Chrome APIs and fetch only; not installed extension or live broker evidence.' };
  await writeFile(resolve(evidence, 'browser-results.json'), JSON.stringify(result, null, 2)); console.log(JSON.stringify(result));
} finally {
  ws?.close(); chrome.kill(); server.close();
  await new Promise(r => chrome.exitCode !== null ? r() : chrome.once('exit', r));
  await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
}
