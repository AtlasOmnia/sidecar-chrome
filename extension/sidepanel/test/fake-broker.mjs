// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Independent protocol 3 broker double for panel tests (node:crypto, not the extension's WebCrypto code).
// It enforces A3 (docs/SECURITY-DECISIONS-R1.md), the round-2 rules (docs/SECURITY-DECISIONS-R2.md: T2
// encrypted /v1/chat bodies, T3 unsigned busy) and protocol 3.3 pairing (docs/SECURITY-DECISIONS-R3.md P,
// docs/SECURITY-DECISIONS-R4.md K2): the request MAC covers the port it arrived on and the label and Chrome profile
// sent, the answer carries ns + proof (over the answered profile and label) and NO token, and both sides derive T and
// K locally. A 3.2 request (MAC without the two hashes) gets 426 update_extension. B2: `rateLimited()` answers 429.
import crypto from 'node:crypto';
export const hmac = (key, msg) => crypto.createHmac('sha256', key).update(msg).digest('hex');
export const sha = data => crypto.createHash('sha256').update(data ?? '').digest('hex');
export const deriveK = token => crypto.createHmac('sha256', token).update('sidecar-chrome/k1').digest();
export const EXT_ID = 'a'.repeat(32);
export const CODE = 'ABCD-EFGH-JK23';
export const TOKEN = 'PAIRING-TOKEN-SECRET_abcdefghijklmnopqrstuvwxyz';
export const PAIRING_ID = 'AAECAwQFBgcICQoLDA0ODw';
export const K = deriveK(TOKEN);
export const V3 = Object.freeze({ pairing: PAIRING_ID, key: K.toString('hex'), profile: 'main', brokerPort: 8670, pairedAt: 1, label: 'Chrome' });
// T and PK of every pairing this module answers are added as they are made: neither may be stored or sent.
export const SECRETS = [TOKEN, CODE, CODE.replace(/-/g, '')];
export const leaks = value => SECRETS.some(secret => JSON.stringify(value ?? null).includes(secret));
// P2: PK = PBKDF2-HMAC-SHA256(code, "sidecar-chrome/pair|" + extensionId + "|" + nc, 600000, 32).
export const PAIR_ITERATIONS = 600000;
export const pairKey = (code, extensionId, nc, iterations = PAIR_ITERATIONS) =>
  new Promise((resolve, reject) => crypto.pbkdf2(code, `sidecar-chrome/pair|${extensionId}|${nc}`, iterations, 32, 'sha256', (e, key) => e ? reject(e) : resolve(key)));
// Protocol 3.3 (R4 K2) messages; port is the decimal port the request arrived on; absent label/chromeProfile hash "".
export const pairMac = (pk, extensionId, nc, port, label = '', chromeProfile = '') => hmac(pk, `pair|${extensionId}|${nc}|${port}|${sha(label)}|${sha(chromeProfile)}`);
export const pairProof33 = (pk, nc, ns, port, pairing, profile, label) => hmac(pk, `pair-ok|${nc}|${ns}|${port}|${pairing}|${sha(profile)}|${sha(label)}`);
// Legacy 3.2 forms, for negative tests only.
export const pairMac32 = (pk, extensionId, nc, port) => hmac(pk, `pair|${extensionId}|${nc}|${port}`);
export const pairProof32 = (pk, nc, ns, port, pairing) => hmac(pk, `pair-ok|${nc}|${ns}|${port}|${pairing}`);
// The broker's label choice: the request's label, else the label given to the pending code, else the Chrome profile, else "Chrome".
const validLabel = value => typeof value === 'string' && value.length >= 1 && value.length <= 40 && value.trim() === value && !/[\u0000-\u001f\u007f]/.test(value);
export const pairT = (pk, nc, ns, port, pairing) => hmac(pk, `pair-key|${nc}|${ns}|${port}|${pairing}`);
export const newNs = () => crypto.randomBytes(32).toString('base64url');
// T2: AES-256-GCM, key = HMAC(K, "sidecar-chrome/chat-enc"), AAD = "POST|/v1/chat|" + ts + "|" + n, ct = ciphertext || 16-byte tag.
export const chatKey = key => crypto.createHmac('sha256', key).update('sidecar-chrome/chat-enc').digest();
export function decryptChat(key, wire, ts, n) {
  const iv = Buffer.from(wire.iv, 'base64url'), data = Buffer.from(wire.ct, 'base64url');
  if (iv.length !== 12 || data.length < 16) throw new Error('bad wire');
  const decipher = crypto.createDecipheriv('aes-256-gcm', chatKey(key), iv);
  decipher.setAAD(Buffer.from(`POST|/v1/chat|${ts}|${n}`));
  decipher.setAuthTag(data.subarray(data.length - 16));
  return Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]).toString('utf8');
}
const AUTH = /^Sidecar id=([A-Za-z0-9_-]{22}), ts=([0-9]{1,16}), n=([A-Za-z0-9_-]{43}), mac=([0-9a-f]{64})$/;
// Panel tests run on a fixed clock; the fake still enforces the A3 ±60 s window against it.
export const TEST_CLOCK = 123;
export const STATUS = { plugin: '0.3.0', profile: 'main', extensionConnected: true, chat: { available: true, reason: null } };
export const BUSY_TEXT = '{"error":{"code":"busy"}}';
export const busyResponse = () => new Response(BUSY_TEXT, { status: 503, headers: { 'Content-Type': 'application/json' } });

export function signedResponse(key, n, status, value, extraHeaders = {}) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  return new Response(text, { status, headers: { 'Content-Type': 'application/json', 'X-Sidecar-Proof': hmac(key, `resp|${n}|${status}|${sha(text)}`), ...extraHeaders } });
}
export function sseText(events) {
  return events.map(([event, data]) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`).join('');
}
// Returns a fetch implementation. `ports` lists the ports the genuine broker answers on. `label` is the pending code's
// label; `answerLabel` forces the label the broker answers (and proves).
// pairProof(req, pk, {ns, port, pairing, profile, label}) overrides the pairing proof; pairAnswer(body) rewrites the 200 body;
// busy() === true answers every request with an unsigned 503 busy; rateLimited() answers /v1/pair with 429.
// After a successful pairing the double verifies with the K it derived (pairs[] records nc, ns, port, t, k).
export function fakeBroker({ code = CODE, pairingId = PAIRING_ID, key = K, profile = 'main', label, answerLabel, ports = [8670],
  now = () => TEST_CLOCK, status = STATUS, pairProof, pairAnswer, ns: fixedNs, chatEvents, busy = () => false, rateLimited = () => false } = {}) {
  const seen = new Set(), requests = [], verified = [], chats = [], pairs = [];
  let current = key;
  async function fetch(url, options = {}) {
    const u = new URL(url);
    const body = options.body ?? '';
    requests.push({ url, ...options });
    if (!ports.includes(Number(u.port))) throw new TypeError('Failed to fetch');
    if (busy()) return busyResponse();
    if (u.pathname === '/v1/pair') {
      if (rateLimited()) return new Response('{"error":{"code":"rate_limited"}}', { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '2' } });
      const req = JSON.parse(body);
      // No codeId; the broker tries its pending code(s) with the stretched key, bound to the port it listens on.
      if (Object.hasOwn(req, 'codeId') || typeof req.nc !== 'string' || typeof req.extensionId !== 'string') return new Response('{"error":{"code":"pair_failed"}}', { status: 401 });
      const pk = await pairKey(code, req.extensionId, req.nc);
      if (req.mac === pairMac32(pk, req.extensionId, req.nc, u.port)) return new Response('{"error":{"code":"update_extension"}}', { status: 426 });
      if ((req.label !== undefined && typeof req.label !== 'string') || (req.chromeProfile !== undefined && typeof req.chromeProfile !== 'string') ||
          req.mac !== pairMac(pk, req.extensionId, req.nc, u.port, req.label ?? '', req.chromeProfile ?? '')) return new Response('{"error":{"code":"pair_failed"}}', { status: 401 });
      const ns = fixedNs ?? newNs(), t = pairT(pk, req.nc, ns, u.port, pairingId), k = deriveK(t);
      SECRETS.push(t, pk.toString('hex'));
      pairs.push({ nc: req.nc, ns, port: Number(u.port), t, k });
      current = k;
      const chosen = answerLabel ?? [req.label, label, req.chromeProfile].find(validLabel) ?? 'Chrome';
      const proof = pairProof ? pairProof(req, pk, { ns, port: u.port, pairing: pairingId, profile, label: chosen }) : pairProof33(pk, req.nc, ns, u.port, pairingId, profile, chosen);
      const answer = { pairing: pairingId, profile, label: chosen, ns, ...(proof === undefined ? {} : { proof }) };
      return new Response(JSON.stringify(pairAnswer ? pairAnswer(answer) : answer), { status: 200 });
    }
    const m = AUTH.exec(options.headers?.Authorization || '');
    if (!m) return new Response('{"error":{"code":"unauthorized"}}', { status: 401 });
    const [, id, ts, n, mac] = m;
    const expected = hmac(current, [options.method, u.pathname, u.search.slice(1), ts, n, sha(body), u.port].join('|'));
    if (id !== pairingId || mac !== expected || seen.has(n) || Math.abs(now() - Number(ts)) > 60000) return signedResponse(current, n, 401, { error: { code: 'unauthorized' } });
    seen.add(n); verified.push({ method: options.method, path: u.pathname, port: Number(u.port), n });
    if (u.pathname === '/v1/status') return signedResponse(current, n, 200, status);
    if (u.pathname === '/v1/chat/stop') return signedResponse(current, n, 200, { ok: true });
    if (u.pathname === '/v1/chat') {
      let plain;
      try {
        const wire = JSON.parse(body);
        if (Object.keys(wire).join() !== 'v,iv,ct' || wire.v !== 1) throw new Error('plaintext');
        plain = JSON.parse(decryptChat(current, wire, ts, n));
      } catch { return signedResponse(current, n, 400, { error: { code: 'encrypted_body_required' } }); }
      chats.push(plain);
      const events = chatEvents ? chatEvents(n) : [['meta', { conversationId: 'c1', proof: hmac(current, `sse|${n}`) }], ['delta', { text: 'OK' }], ['done', {}]];
      return new Response(sseText(events), { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
    }
    return signedResponse(current, n, 404, { error: { code: 'not_found' } });
  }
  return { fetch, requests, verified, chats, pairs, get key() { return current; } };
}
export function fakeChrome(store = {}) {
  const messages = [];
  const chrome = { runtime: { id: EXT_ID, lastError: null, sendMessage(message, cb) { messages.push({ message, stored: structuredClone(store.sidecarPairing ?? null) }); cb({ state: 'connected' }); } },
    storage: { local: {
      get(keys, cb) { cb(structuredClone(store)); }, set(values, cb) { Object.assign(store, structuredClone(values)); cb(); }, remove(key, cb) { delete store[key]; cb(); }
    } } };
  return { chrome, store, messages };
}
