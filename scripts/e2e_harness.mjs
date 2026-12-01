#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Later-run integration smoke test (protocol 3 with 3.3 pairing). Never starts Hermes or calls a model.
// Pairs the real extension with a 12-symbol XXXX-XXXX-XXXX code through its panel (opened as a tab) and
// checks the panel's own POST /v1/pair: the request carries no code and the answer no token (no secret on
// the wire); with the code it was given, the harness recomputes the protocol 3.3 request MAC (port, label
// and Chrome profile bound in) and the answer's proof (port, pairing id, profile and label bound in); and
// the same request sent again is refused with nothing changed (a code is used once, a nonce never twice;
// docs/architecture.md). Only field names and checks enter the evidence, never values. It then reads
// status through the panel's own signed requests, and sends
// commands as a non-gateway Hermes
// process would: the calling profile's command-<profile>.key, a same-connection challenge whose proof
// is checked before the command is sent, a request MAC, and a response proof (docs/architecture.md A5).
// It sends no chat, so it needs no chat-body encryption. Tab lists are read without includeDetails
// (origin only), so the harness records no read before its same-origin navigation.
import { parseArgs } from 'node:util';
import { connect as netConnect } from 'node:net';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { readFile, writeFile, mkdir, mkdtemp, rm, stat } from 'node:fs/promises';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, createHmac, pbkdf2, randomBytes, timingSafeEqual } from 'node:crypto';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const { values: options } = parseArgs({ options: {
  help: { type: 'boolean' }, broker: { type: 'string' },
  'pair-code': { type: 'string' }, 'command-key-file': { type: 'string' },
  'playwright-module': { type: 'string' }, chrome: { type: 'string' },
  extension: { type: 'string', default: join(root, 'extension') },
  evidence: { type: 'string' },
  scratch: { type: 'string' }, headless: { type: 'boolean', default: false },
  'extension-id': { type: 'string' }, timeout: { type: 'string', default: '90000' },
} });
if (options.help) {
  console.log(`Usage: node scripts/e2e_harness.mjs --broker http://127.0.0.1:8670
  --pair-code XXXX-XXXX-XXXX --command-key-file <profile home>/sidecar-chrome/command-<profile>.key
  --playwright-module /existing/node_modules/playwright --chrome /path/to/Chrome-for-Testing
  [--extension /path/to/extension] [--evidence /path/to/e2e.json (default: $TMPDIR/sidecar-chrome-evidence/e2e.json)]
  [--scratch /path/to/scratch] [--headless] [--timeout 90000] [--extension-id <id>]
On Windows the key file is in %LOCALAPPDATA%\\Atlas Omnia\\Sidecar for Chrome\\<root id>\\profiles\\<profile slug>\\
(/sidecar-chrome doctor prints it). The command key file decides the Hermes profile (the broker never
reads a profile from the request).
Use the key of the profile that created the code: a later-linked profile starts "Unattended only".
Environment alternatives: PLAYWRIGHT_MODULE, CHROME_EXECUTABLE, TMPDIR.
Uses a disposable profile; pairs with an ALREADY RUNNING broker. Re-pairing replaces
its current extension. Never starts Hermes, calls chat, approves actions, or enables YOLO.
The panel is opened as a tab; genuine side-panel approvals are outside this smoke test.
Pair code is ephemeral but visible in argv/process listings. See docs/testing.md.`);
  process.exit(0);
}

const report = { schema: 1, protocol: '3.3', startedAt: new Date().toISOString(), ok: false,
  scope: 'pairing + broker/browser tools on a local fixture; no chat or real panel approval evidence',
  checks: [] };
let context, server, profile;
let stage = 'preflight';
const evidencePath = resolve(options.evidence || join(options.scratch || process.env.TMPDIR || '.', 'sidecar-chrome-evidence', 'e2e.json'));
const timeout = Number(options.timeout);

// Evidence is deliberately allowlisted. Do not record argv, pairing/storage,
// command key, raw HTTP bodies, browser URLs from unrelated tabs or exception text.
async function saveReport() {
  await mkdir(dirname(evidencePath), { recursive: true });
  await writeFile(evidencePath, JSON.stringify(report, null, 2) + '\n', { mode: 0o600 });
}
function assert(condition, message) { if (!condition) throw new Error(message); }
const sleep = ms => new Promise(resolveSleep => setTimeout(resolveSleep, ms));
const NONCE = /^[A-Za-z0-9_-]{43}$/;
const HEX64 = /^[0-9a-f]{64}$/;
// Protocol 3.3 pairing messages (docs/architecture.md, docs/protocol3-vectors.json pair33).
// A 3.2 request (MAC without the label and Chrome profile hashes) is refused by the broker with 426.
const PAIR_REQUEST_FIELDS = new Set(['extensionId', 'nc', 'mac', 'label', 'chromeProfile']);
const PAIR_RESPONSE_FIELDS = new Set(['pairing', 'profile', 'label', 'ns', 'proof']);
const nonce = () => randomBytes(32).toString('base64url');
const hmacHex = (key, message) => createHmac('sha256', key).update(message, 'utf8').digest('hex');
const sha256Hex = bytes => createHash('sha256').update(bytes).digest('hex');
// PK = PBKDF2-HMAC-SHA256(code, "sidecar-chrome/pair|" + extensionId + "|" + nc, 600 000, 32 bytes), raw.
const pairKey = (code, extensionId, nc) => new Promise((resolveKey, rejectKey) =>
  pbkdf2(code, `sidecar-chrome/pair|${extensionId}|${nc}`, 600000, 32, 'sha256',
    (error, derived) => error ? rejectKey(error) : resolveKey(derived)));
// An absent label or Chrome profile is hashed as the empty string.
const textHash = value => sha256Hex(Buffer.from(typeof value === 'string' ? value : '', 'utf8'));
const sameHex = (a, b) => typeof a === 'string' && typeof b === 'string' && a.length === 64 && b.length === 64 &&
  timingSafeEqual(Buffer.from(a), Buffer.from(b));

// Minimal HTTP/1.1 over ONE socket: the command must follow its challenge on the same connection.
function oneConnection(port, deadlineMs) {
  const socket = netConnect({ host: '127.0.0.1', port });
  socket.setTimeout(deadlineMs, () => socket.destroy(new Error('timeout')));
  let buffer = Buffer.alloc(0), waiter = null, failed = null;
  const wake = () => { const w = waiter; waiter = null; w?.(); };
  socket.on('data', chunk => { buffer = Buffer.concat([buffer, chunk]); wake(); });
  socket.on('error', error => { failed = error; wake(); });
  socket.on('close', () => { failed ||= new Error('closed'); wake(); });
  const more = () => new Promise(resolveMore => { waiter = resolveMore; });
  async function response() {
    let end;
    while ((end = buffer.indexOf('\r\n\r\n')) < 0) { if (failed) throw failed; await more(); }
    const head = buffer.subarray(0, end).toString('latin1').split('\r\n');
    const status = Number(head[0].split(' ')[1]);
    const headers = Object.fromEntries(head.slice(1).map(line => [line.slice(0, line.indexOf(':')).trim().toLowerCase(), line.slice(line.indexOf(':') + 1).trim()]));
    const length = Number(headers['content-length']);
    assert(Number.isInteger(length) && length >= 0 && length <= 20 * 1024 * 1024, 'Unexpected broker response framing');
    while (buffer.length < end + 4 + length) { if (failed) throw failed; await more(); }
    const body = buffer.subarray(end + 4, end + 4 + length);
    buffer = buffer.subarray(end + 4 + length);
    return { status, headers, body };
  }
  const request = (method, path, headers, body = Buffer.alloc(0)) => {
    const lines = [`${method} ${path} HTTP/1.1`, `Host: 127.0.0.1:${port}`, ...Object.entries({ ...headers, 'Content-Length': String(body.length) }).map(([k, v]) => `${k}: ${v}`)];
    socket.write(Buffer.concat([Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'latin1'), body]));
    return response();
  };
  return { request, close: () => socket.destroy() };
}

try {
  assert(Number.isInteger(timeout) && timeout >= 1000 && timeout <= 120000, 'Invalid timeout');
  const profilePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
  const broker = new URL(options.broker || 'http://127.0.0.1:8670');
  assert(broker.protocol === 'http:' && broker.hostname === '127.0.0.1' &&
    !broker.username && !broker.password && broker.pathname === '/' &&
    !broker.search && !broker.hash, 'Broker must be a plain 127.0.0.1 HTTP origin');
  assert(/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}(?:-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}){2}$/.test(options['pair-code'] || ''), 'Invalid pairing-code format (XXXX-XXXX-XXXX)');
  assert(options['command-key-file'], 'A command-key-file is required');
  // <profile home>/sidecar-chrome/command-<profile>.key = {"key", "port", "profile"} (A5). The key never leaves this process.
  const keyFile = JSON.parse(await readFile(resolve(options['command-key-file']), 'utf8'));
  assert(typeof keyFile?.key === 'string' && keyFile.key.length >= 32 && profilePattern.test(keyFile.profile || '') &&
    Number.isInteger(keyFile.port), 'Invalid command key file');
  const key = Buffer.from(keyFile.key, 'utf8');
  const hermesProfile = keyFile.profile;
  const modulePath = options['playwright-module'] || process.env.PLAYWRIGHT_MODULE;
  const executablePath = options.chrome || process.env.CHROME_EXECUTABLE;
  const scratch = options.scratch || process.env.TMPDIR;
  assert(modulePath && executablePath && scratch, 'Existing Playwright, Chrome for Testing and scratch paths are required');
  await stat(resolve(executablePath));
  await mkdir(resolve(scratch), { recursive: true });
  const require = createRequire(import.meta.url);
  const playwright = require(resolve(modulePath));
  assert(playwright.chromium?.launchPersistentContext, 'Module must export Playwright chromium');
  const extension = resolve(options.extension);
  const manifestBytes = await readFile(join(extension, 'manifest.json'));
  const manifest = JSON.parse(manifestBytes);
  assert(manifest.manifest_version === 3, 'Expected an MV3 extension');
  report.extension = { version: manifest.version,
    manifestSha256: createHash('sha256').update(manifestBytes).digest('hex') };
  report.brokerPort = Number(broker.port || 80);
  assert(keyFile.port === report.brokerPort, 'The command key belongs to another broker port');
  report.hermesProfile = hermesProfile;
  report.checks.push({ name: stage, ok: true });

  stage = 'fixture-server';
  const marker = 'SIDECAR_E2E_FIXTURE_READY';
  server = createServer((request, response) => {
    if (!['/start', '/done'].includes(request.url)) {
      response.writeHead(404).end(); return;
    }
    const done = request.url === '/done';
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'" });
    response.end(`<!doctype html><html><head><title>Sidecar E2E fixture</title></head><body>
      <h1>${done ? marker : 'Sidecar E2E start'}</h1>
      <p id="evidence">${done ? 'Navigation readback succeeded' : 'Harmless local fixture'}</p>
      <label>Search <input name="q" value="ordinary fixture text"></label>
      <a href="/done">Continue</a></body></html>`);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const fixtureOrigin = `http://127.0.0.1:${server.address().port}`;
  report.checks.push({ name: stage, ok: true });

  stage = 'launch-extension';
  profile = await mkdtemp(join(resolve(scratch), 'sidecar-chrome-e2e-'));
  context = await playwright.chromium.launchPersistentContext(profile, {
    executablePath: resolve(executablePath), headless: options.headless,
    // Playwright's default switches include --disable-extensions (checked in 1.62.1).
    ignoreDefaultArgs: ['--disable-extensions'],
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`,
      '--no-first-run', '--no-default-browser-check'],
    timeout, viewport: { width: 1100, height: 850 },
  });
  context.setDefaultTimeout(timeout);
  const worker = context.serviceWorkers()[0] || await context.waitForEvent('serviceworker', { timeout });
  const extensionId = new URL(worker.url()).hostname;
  assert(/^[a-p]{32}$/.test(extensionId), 'Invalid loaded extension ID');
  if (options['extension-id']) assert(options['extension-id'] === extensionId, 'Loaded extension ID differs');
  report.extension.id = extensionId;
  report.checks.push({ name: stage, ok: true });

  // Pre-open the fixture using Playwright only for setup. The actual navigation
  // under test is then same-origin, so default risky mode requires no approval.
  const fixturePage = await context.newPage();
  await fixturePage.goto(`${fixtureOrigin}/start`);
  const panel = await context.newPage();
  await panel.goto(`chrome-extension://${extensionId}/sidepanel/sidepanel.html`);
  stage = 'pair-via-panel';
  await panel.locator('#pairCode').fill(options['pair-code']);
  await panel.locator('#pairForm details').evaluate(el => { el.open = true; });
  await panel.locator('#pairPort').fill(String(broker.port || 80));
  // Observe the panel's own pairing exchange (CORS preflights are OPTIONS and ignored).
  const pairResponse = panel.waitForResponse(response => response.request().method() === 'POST' &&
    new URL(response.url()).pathname === '/v1/pair', { timeout });
  pairResponse.catch(() => {});
  await panel.locator('#pairButton').click();
  // Opened as a tab, the panel's sidecar:paired notice is rejected by the worker's
  // genuine-panel sender check; the panel treats a saved pairing as paired (no #pairError)
  // and the worker reconnects via storage.onChanged. Fail fast only without pairing.
  await Promise.race([
    panel.locator('#agentPanel').waitFor({ state: 'visible', timeout }),
    panel.locator('#pairError').filter({ hasText: /\S/ }).waitFor({ timeout }).then(async () => {
      await sleep(250);
      assert(await panel.locator('#agentPanel').isVisible(), 'Pairing was rejected');
    }),
  ]);
  // Status through the panel's OWN signed request code (broker.mjs: request MAC + response proof).
  // Only shape booleans leave the page: never the key, the pairing id or the response body.
  const panelStatus = (expected = {}) => panel.evaluate(async ({ pairingId, port }) => {
    const { createBroker } = await import(chrome.runtime.getURL('sidepanel/broker.mjs'));
    const { sidecarPairing: p } = await chrome.storage.local.get('sidecarPairing');
    const shape = { protocol3: !!p && typeof p.pairing === 'string' && /^[0-9a-f]{64}$/.test(p.key || '') && !Object.hasOwn(p, 'token'),
      pairingMatches: !!p && pairingId !== undefined && p.pairing === pairingId,
      portMatches: !!p && port !== undefined && p.brokerPort === port };
    try {
      const b = createBroker({ chrome }); await b.load();
      const health = await b.status();
      return { ...shape, verified: b.trust === 'verified', profile: typeof health.profile === 'string' ? health.profile : null, extensionConnected: health.extensionConnected === true };
    } catch { return { ...shape, verified: false }; }
  }, expected);
  // Protocol 3.3: the request carries no code and its MAC binds the port, the label and the Chrome profile;
  // the answer carries no secret and its proof binds the port, the pairing id, the profile and the label.
  const exchange = await pairResponse;
  const requestBody = JSON.parse(exchange.request().postData() || 'null');
  const responseBody = await exchange.json();
  assert(requestBody && typeof requestBody === 'object' && responseBody && typeof responseBody === 'object',
    'Unexpected pairing message shape');
  const requestFields = Object.keys(requestBody).sort(), responseFields = Object.keys(responseBody).sort();
  const codeText = options['pair-code'].replaceAll('-', '');
  assert(exchange.status() === 200, 'Pairing request was not accepted');
  assert(requestFields.every(name => PAIR_REQUEST_FIELDS.has(name)) && HEX64.test(requestBody.mac || '') &&
    NONCE.test(requestBody.nc || '') && requestBody.extensionId === extensionId,
    'Pairing request is not protocol 3.3 (extensionId, nc, mac[, label, chromeProfile])');
  assert(!JSON.stringify(requestBody).toUpperCase().replaceAll('-', '').includes(codeText),
    'Pairing request contains the code');
  assert(!Object.hasOwn(responseBody, 'token') && responseFields.every(name => PAIR_RESPONSE_FIELDS.has(name)) &&
    NONCE.test(responseBody.ns || '') && HEX64.test(responseBody.proof || '') && typeof responseBody.pairing === 'string',
    'Pairing answer is not protocol 3.3 (pairing, profile, label, ns, proof; no token)');
  const pk = await pairKey(options['pair-code'], extensionId, requestBody.nc);
  const portText = String(report.brokerPort);
  assert(sameHex(requestBody.mac, hmacHex(pk, `pair|${extensionId}|${requestBody.nc}|${portText}|` +
    `${textHash(requestBody.label)}|${textHash(requestBody.chromeProfile)}`)),
    'Pairing request MAC is not the protocol 3.3 MAC (port, label and Chrome profile bound in)');
  assert(typeof responseBody.profile === 'string' && sameHex(responseBody.proof, hmacHex(pk,
    `pair-ok|${requestBody.nc}|${responseBody.ns}|${portText}|${responseBody.pairing}|` +
    `${textHash(responseBody.profile)}|${textHash(responseBody.label)}`)),
    'Pairing answer proof is not the protocol 3.3 proof (port, pairing id, profile and label bound in)');
  const pairing = await panelStatus({ pairingId: responseBody.pairing, port: report.brokerPort });
  assert(pairing.protocol3, 'Panel did not persist a protocol 3 pairing (pairing id + K, no token)');
  assert(pairing.pairingMatches, 'Panel stored another pairing id than the broker answered');
  assert(pairing.portMatches, 'Panel stored another broker port than it paired with');
  assert(pairing.verified, 'Signed status did not verify');
  report.checks.push({ name: stage, ok: true, requestFields, responseFields, codeOnWire: false,
    tokenOnWire: false, requestMacBindsLabelAndChromeProfile: true, proofBindsProfileAndLabel: true,
    storesKOnly: true, storedPortMatches: true, signedStatusVerified: true });

  stage = 'pair-replay-refused';
  // The same request again, from the panel's own origin: its code was used and its nonce was seen, so the
  // broker must refuse it (401) and change nothing. Wait past the pairing rate limit (1 per 2 s) first.
  await sleep(2100);
  const replayStatus = await panel.evaluate(async ({ port, body }) => {
    try {
      const response = await fetch(`http://127.0.0.1:${port}/v1/pair`, { method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body });
      return response.status;
    } catch { return 0; }
  }, { port: report.brokerPort, body: exchange.request().postData() });
  assert(replayStatus === 401, 'A replayed pairing request was not refused with 401');
  const afterReplay = await panelStatus({ pairingId: responseBody.pairing, port: report.brokerPort });
  assert(afterReplay.pairingMatches && afterReplay.verified, 'The pairing changed or stopped verifying after a replay');
  report.checks.push({ name: stage, ok: true, replayStatus, pairingUnchanged: true, signedStatusVerified: true });

  const session = `e2e-${randomBytes(8).toString('hex')}`;
  async function command(canonicalTool, args) {
    const port = report.brokerPort, connection = oneConnection(port, timeout + 10000);
    let body;
    try {
      const nc = nonce();
      const challenge = await connection.request('GET', `/v1/command/challenge?kid=${hermesProfile}&nc=${nc}`, { Accept: 'application/json' });
      assert(challenge.status === 200, 'Broker command challenge refused');
      const { ns, proof } = JSON.parse(challenge.body.toString('utf8'));
      // The listener must prove it holds this profile's key for THIS nonce and port before anything is sent.
      assert(NONCE.test(ns || '') && sameHex(proof, hmacHex(key, `cmd-srv|${nc}|${ns}|${port}`)), 'Broker could not prove the command key');
      const raw = Buffer.from(JSON.stringify({ tool: canonicalTool, args, timeoutMs: Math.min(timeout, 90000), caller: 'cli', session }), 'utf8');
      const mac = hmacHex(key, `cmd|${ns}|${nc}|${port}|${sha256Hex(raw)}`);
      const response = await connection.request('POST', '/v1/command', { 'Content-Type': 'application/json',
        Authorization: `Sidecar-Command kid=${hermesProfile}, nc=${nc}, ns=${ns}, mac=${mac}` }, raw);
      assert(sameHex(response.headers['x-sidecar-proof'], hmacHex(key, `cmd-resp|${nc}|${response.status}|${sha256Hex(response.body)}`)), 'Broker response proof did not verify');
      assert(response.status === 200, 'Broker command HTTP failure');
      body = JSON.parse(response.body.toString('utf8'));
    } finally { connection.close(); }
    if (body.ok !== true) {
      const code = body.error?.code;
      // Only allow known protocol codes into evidence, not arbitrary error text.
      report.commandError = ['denied', 'paused', 'not_enabled', 'invalid_args', 'no_tab',
        'tab_restricted', 'failed', 'needs_approval', 'not_linked', 'outside_workspace',
        'no_target', 'unknown_target'].includes(code) ? code : 'other';
      throw new Error('Broker command failed');
    }
    return body.data;
  }
  stage = 'extension-socket-ready';
  // Signed status until the worker's authenticated (hello/challenge/auth) socket is up.
  for (const end = Date.now() + timeout; ; await sleep(250)) {
    const health = await panelStatus();
    if (health.verified && health.extensionConnected) break;
    assert(Date.now() < end, 'Extension socket did not connect');
  }
  report.checks.push({ name: stage, ok: true });

  stage = 'chrome_tabs_list';
  const listed = await command('chrome.tabs.list', {});
  const tabs = Array.isArray(listed) ? listed : listed?.tabs;
  assert(Array.isArray(tabs), 'Unexpected tabs result shape');
  // Round 2: lists carry the origin only unless includeDetails is passed (that would count as a read
  // of every listed origin). Match the fixture by origin; it is the only tab on its ephemeral port.
  const originOf = tab => { try { return new URL(tab.origin || tab.url).origin; } catch { return null; } };
  const fixtureTabs = tabs.filter(tab => originOf(tab) === fixtureOrigin);
  assert(fixtureTabs.length === 1, 'Expected exactly one fixture tab in the broker tab listing');
  const [fixtureTab] = fixtureTabs;
  assert(fixtureTab && Number.isInteger(fixtureTab.id), 'Fixture absent from broker tab listing');
  report.checks.push({ name: stage, canonical: 'chrome.tabs.list', ok: true,
    fixtureFound: true, tabCount: tabs.length });

  stage = 'chrome_navigate';
  await command('chrome.navigate', { tabId: fixtureTab.id, url: `${fixtureOrigin}/done` });
  await fixturePage.waitForURL(`${fixtureOrigin}/done`, { timeout });
  await fixturePage.locator('h1').filter({ hasText: marker }).waitFor();
  report.checks.push({ name: stage, canonical: 'chrome.navigate', ok: true, sameOrigin: true,
    browserReadback: true });

  stage = 'chrome_dom_snapshot';
  // Content-script injection may lag navigation; bounded read-only retries only.
  let serialized = '';
  const deadline = Date.now() + timeout;
  do {
    const snapshot = await command('chrome.dom.snapshot', { tabId: fixtureTab.id });
    serialized = JSON.stringify(snapshot);
    if (serialized.includes(marker)) break;
    await sleep(200);
  } while (Date.now() < deadline);
  assert(serialized.includes(marker), 'Broker snapshot lacks fixture marker');
  report.checks.push({ name: stage, canonical: 'chrome.dom.snapshot', ok: true,
    markerFound: true, bytes: Buffer.byteLength(serialized),
    sha256: createHash('sha256').update(serialized).digest('hex') });
  report.ok = true;
} catch {
  report.failure = { stage, message: 'Check failed; inspect the local setup without sharing credentials.' };
  process.exitCode = 1;
} finally {
  // Resource cleanup failures are recorded, never allowed to hide a failed run.
  for (const [name, close] of [
    ['browser', async () => { if (context) await context.close(); }],
    ['fixture-server', async () => { if (server?.listening) await new Promise((res, rej) => server.close(e => e ? rej(e) : res())); }],
    ['disposable-profile', async () => { if (profile) await rm(profile, { recursive: true, force: true }); }],
  ]) {
    try { await close(); } catch {
      report.ok = false; (report.cleanupErrors ||= []).push(name); process.exitCode = 1;
    }
  }
  report.finishedAt = new Date().toISOString();
  await saveReport();
  console.log(JSON.stringify({ ok: report.ok, stage: report.failure?.stage || 'complete', evidence: evidencePath }));
}
