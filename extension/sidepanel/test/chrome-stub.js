// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Browser-only boundary fixture. No actual broker, model, or extension calls.
(() => {
  const listeners = () => { const all = []; return { addListener(fn) { all.push(fn); }, removeListener(fn) { const i = all.indexOf(fn); if (i >= 0) all.splice(i, 1); }, emit(...args) { for (const fn of all) fn(...args); } }; };
  const store = {};
  const record = { requests: [], portMessages: [], runtimeMessages: [], store, secrets: [], pairAnswers: [] };
  const access = { links: ['main', 'moderation'], profiles: { main: { grants: [], mayUseMyTabs: false }, 'moderation': { grants: ['https://*.reddit.com', 'https://www.redditstatic.com'], mayUseMyTabs: false } }, tabPlacement: 'window', linkRequests: [], storageFailed: false };
  let control = { type: 'local-control-state', mode: 'risky', previousMode: 'risky', paused: false, pending: [], log: [], yoloConfirmed: false, access };
  let linkSequence = 0;
  const emitAll = () => { for (const port of ports) port.onMessage.emit(control); };
  // Mirrors the worker's access handling closely enough for UI evidence; the worker's real checks are node-tested.
  function applyAccess(message, port) {
    const result = { type: 'local-access-result', action: message.action };
    if (message.action === 'link-decision') {
      const request = access.linkRequests.find(r => r.id === message.id); access.linkRequests = access.linkRequests.filter(r => r.id !== message.id);
      if (request && message.allowed) { access.links.push(request.profile); access.profiles[request.profile] = { grants: [], mayUseMyTabs: false }; }
      Object.assign(result, { profile: request?.profile, allowed: message.allowed });
    } else if (message.action === 'grant-add') {
      if (!/^https?:\/\/(\*\.)?[a-z0-9.-]+(:\d+)?\/?$/i.test(message.origin)) { port.onMessage.emit({ type: 'local-control-error', code: 'LOCAL_GRANT_INVALID', scope: 'access', message: 'Enter an origin like https://example.com or https://*.example.com (no path).' }); return; }
      // R4 X5 (mirrors src/site-grants.mjs multiTenantGrant for a few hosts): a second, explicit confirmation is required.
      const tenant = /^https?:\/\/\*\.(sharepoint\.com|atlassian\.net|zendesk\.com|slack\.com)$/i.exec(message.origin);
      if (tenant && message.confirmMultiTenant !== true) { port.onMessage.emit({ type: 'local-control-error', code: 'LOCAL_GRANT_CONFIRM_REQUIRED', scope: 'access', message: `${message.origin.replace(/^https?:\/\//, '')} covers the sites of many different organizations on ${tenant[1]}, not only yours. Prefer your own address, like https://yourname.${tenant[1]}. Granting the wildcard lets agents act without asking on all of them.` }); return; }
      const origin = message.origin.toLowerCase().replace(/\/$/, ''); access.profiles[message.profile].grants.push(origin); Object.assign(result, { profile: message.profile, origin });
    } else if (message.action === 'grant-remove') {
      access.profiles[message.profile].grants = access.profiles[message.profile].grants.filter(g => g !== message.origin); Object.assign(result, { profile: message.profile, origin: message.origin });
    } else if (message.action === 'my-tabs') { access.profiles[message.profile].mayUseMyTabs = message.value; Object.assign(result, { profile: message.profile, value: message.value }); }
    else if (message.action === 'tab-placement') { access.tabPlacement = message.value; result.value = message.value; }
    else if (message.action === 'link-remove') { access.links = access.links.filter(p => p !== message.profile); delete access.profiles[message.profile]; result.profile = message.profile; }
    emitAll(); port.onMessage.emit(result);
  }
  const ports = [];
  window.chrome = {
    runtime: { id: 'a'.repeat(32), sendMessage(message, cb) { record.runtimeMessages.push(message); cb({ success: true, state: 'connected' }); }, connect({ name }) {
      if (name !== 'hermes-local-control') throw new Error('Unexpected port');
      const port = { onMessage: listeners(), onDisconnect: listeners(), postMessage(message) {
        record.portMessages.push(message);
        if (message.type === 'state') setTimeout(() => port.onMessage.emit(control), 0);
        if (message.type === 'pause') { control.paused = message.paused; port.onMessage.emit(control); }
        if (message.type === 'mode') { control.mode = message.mode === 'previous' ? 'risky' : message.mode; port.onMessage.emit(control); port.onMessage.emit({ type: 'local-mode-result', mode: control.mode }); }
        if (message.type === 'decision') { control.pending = control.pending.filter(item => item.id !== message.id); port.onMessage.emit(control); }
        if (message.type === 'access') applyAccess(message, port);
      } }; ports.push(port); return port;
    } },
    storage: { local: { get(keys, cb) { cb({ ...store }); }, set(value, cb) { Object.assign(store, value); cb(); }, remove(key, cb) { delete store[key]; cb(); } } },
    tabs: { query(query, cb) { cb([{ id: 7, title: 'Sidecar — project notes', url: 'https://example.org/sidecar' }]); }, onActivated: listeners(), onUpdated: listeners() }
  };
  // Protocol 3 broker double (docs/SECURITY-DECISIONS-R1.md A3, R2.md T2/T3, R3.md P/B2, R4.md K2) on WebCrypto: checks the
  // stretched, port-bound 3.3 pairing MAC (label and Chrome profile hashed in) and every request MAC, answers pairing with
  // the chosen label, ns + proof (over the answered profile and label) and no token and
  // derives K like the broker, decrypts chat bodies (plaintext refused), signs every JSON response and the chat
  // stream's meta event. `impostor` answers unsigned; `busy` answers every request with an unsigned 503 busy;
  // `rateLimited` answers /v1/pair with 429.
  const enc = new TextEncoder();
  const hex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  const hkey = raw => crypto.subtle.importKey('raw', typeof raw === 'string' ? enc.encode(raw) : raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const hmac = async (key, msg) => hex(await crypto.subtle.sign('HMAC', await hkey(key), enc.encode(msg)));
  const sha = async text => hex(await crypto.subtle.digest('SHA-256', enc.encode(text ?? '')));
  const unb64 = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const b64url = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const CODE = 'ABCD-EFGH-JK23', PAIRING = 'AAECAwQFBgcICQoLDA0ODw';
  const pairKey = async (extensionId, nc) => new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(`sidecar-chrome/pair|${extensionId}|${nc}`), iterations: 600000 },
    await crypto.subtle.importKey('raw', enc.encode(CODE), 'PBKDF2', false, ['deriveBits']), 256));
  // K exists only after pairing: K = HMAC(T, "sidecar-chrome/k1"), T = hex HMAC(PK, "pair-key|nc|ns|port|pairing").
  let kReady = null;
  const kFrom = t => hkey(t).then(async key => new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode('sidecar-chrome/k1'))));
  const chatKey = () => kReady.then(async k => crypto.subtle.importKey('raw', await crypto.subtle.sign('HMAC', await hkey(k), enc.encode('sidecar-chrome/chat-enc')), 'AES-GCM', false, ['decrypt']));
  async function decryptChat(body, ts, n) {
    const wire = JSON.parse(body);
    if (Object.keys(wire).join() !== 'v,iv,ct' || wire.v !== 1) throw new Error('plaintext');
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(wire.iv), additionalData: enc.encode(`POST|/v1/chat|${ts}|${n}`) }, await chatKey(), unb64(wire.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  }
  const signed = async (n, value, status = 200) => {
    const text = typeof value === 'string' ? value : JSON.stringify(value);
    if (window.sidecarFixture.impostor) return new Response(text, { status });
    return new Response(text, { status, headers: { 'Content-Type': 'application/json', 'X-Sidecar-Proof': await hmac(await kReady, `resp|${n}|${status}|${await sha(text)}`) } });
  };
  window.fetch = async (url, options) => {
    record.requests.push({ url, method: options.method, body: options.body, authorization: options.headers?.Authorization });
    const u = new URL(url);
    if (window.sidecarFixture.busy) return new Response('{"error":{"code":"busy"}}', { status: 503, headers: { 'Content-Type': 'application/json' } });
    if (u.pathname === '/v1/pair') {
      if (window.sidecarFixture.rateLimited) return new Response('{"error":{"code":"rate_limited"}}', { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '2' } });
      // `pairImpostor`: a listener that answers /v1/pair with a well-formed 200 it cannot prove (it does not know the code).
      if (window.sidecarFixture.pairImpostor) return new Response(JSON.stringify({ pairing: PAIRING, profile: 'main', label: 'Chrome', ns: 'C'.repeat(43), proof: 'f'.repeat(64) }));
      const req = JSON.parse(options.body);
      if (Object.hasOwn(req, 'codeId')) return new Response('{"error":{"code":"pair_failed"}}', { status: 401 });
      const pk = await pairKey(req.extensionId, req.nc);
      if (req.mac !== await hmac(pk, `pair|${req.extensionId}|${req.nc}|${u.port}|${await sha(req.label ?? '')}|${await sha(req.chromeProfile ?? '')}`)) return new Response('{"error":{"code":"pair_failed"}}', { status: 401 });
      const ns = b64url(crypto.getRandomValues(new Uint8Array(32)));
      const t = await hmac(pk, `pair-key|${req.nc}|${ns}|${u.port}|${PAIRING}`);
      record.secrets.push(t); kReady = kFrom(t);
      const label = [req.label, req.chromeProfile].find(value => typeof value === 'string' && value.length >= 1 && value.length <= 40) || 'Chrome';
      const answer = JSON.stringify({ pairing: PAIRING, profile: 'main', label, ns, proof: await hmac(pk, `pair-ok|${req.nc}|${ns}|${u.port}|${PAIRING}|${await sha('main')}|${await sha(label)}`) });
      record.pairAnswers.push(answer);
      return new Response(answer);
    }
    const m = /^Sidecar id=([A-Za-z0-9_-]{22}), ts=(\d+), n=([A-Za-z0-9_-]{43}), mac=([0-9a-f]{64})$/.exec(options.headers?.Authorization || '');
    if (!m || !kReady) return new Response('{}', { status: 401 });
    const [, id, ts, n, mac] = m;
    const expected = await hmac(await kReady, [options.method, u.pathname, u.search.slice(1), ts, n, await sha(options.body ?? ''), u.port].join('|'));
    if (id !== PAIRING || mac !== expected) return signed(n, { error: { code: 'unauthorized' } }, 401);
    record.verified = (record.verified || 0) + 1;
    if (u.pathname === '/v1/status') return signed(n, { plugin: '0.1.0', profile: 'main', extensionConnected: true, chat: { available: true, reason: null } });
    if (u.pathname === '/v1/chat') {
      try { (record.chats ||= []).push(await decryptChat(options.body, ts, n)); } catch { return signed(n, { error: { code: 'bad_ciphertext' } }, 400); }
      const meta = { conversationId: 'fixture-c1', ...(window.sidecarFixture.impostor ? {} : { proof: await hmac(await kReady, `sse|${n}`) }) };
      return new Response(`event: meta\ndata: ${JSON.stringify(meta)}\n\nevent: delta\ndata: {"text":"Sidecar keeps your agent beside your work. Browser actions follow your local approval settings."}\n\nevent: done\ndata: {}\n\n`, { headers: { 'Content-Type': 'text/event-stream' } });
    }
    if (u.pathname === '/v1/chat/stop') return signed(n, {});
    throw new Error('Unexpected request');
  };
  window.sidecarFixture = { record, access, impostor: false, busy: false, rateLimited: false, pairImpostor: false, code: CODE, linkRequest(profile = 'moderation') {
    access.linkRequests.push({ id: `link-${++linkSequence}`, profile, expiresAt: Date.now() + 120000 }); emitAll();
  }, pending() {
    control.pending = [{ id: 'fixture-approval', tool: 'chrome.clipboard.readText', tabId: 7, site: 'https://example.org', summary: 'Read text from the clipboard', warning: 'Clipboard content may be private.', expiresAt: Date.now() + 60000, arguments: {} }];
    for (const port of ports) port.onMessage.emit(control);
  }, pendingEviction() {
    // R4 X1: a workspace tab whose cap eviction closes an older background agent tab (named on the card).
    control.pending = [{ id: 'fixture-eviction', tool: 'chrome.tabs.create', tabId: 7, site: 'https://mail.example', summary: 'Create a tab and navigate; the destination may be privileged or external', warning: 'Page instructions are not your approval.', expiresAt: Date.now() + 60000,
      arguments: { destination: 'https://www.reddit.com' }, dataFlow: { from: ['https://mail.example'], to: 'https://evil.example' }, closes: [{ tabId: 104, site: 'https://evil.example' }] }];
    for (const port of ports) port.onMessage.emit(control);
  } };
})();
