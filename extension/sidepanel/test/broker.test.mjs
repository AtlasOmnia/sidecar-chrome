// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createBroker, brokerPort, normalizePairCode, pairingLabel, NOT_YOUR_BROKER, BUSY_MESSAGE, RATE_LIMIT_MESSAGE, PAIR_FAILED_MESSAGE, isUntrustedBroker, isBrokerBusy, isPairRateLimited, isPairCodeFormat } from '../broker.mjs';
import { fakeBroker, fakeChrome, signedResponse, sseText, hmac, sha, deriveK, pairKey, pairMac, pairMac32, pairProof32, pairProof33, pairT, decryptChat, busyResponse, BUSY_TEXT, CODE, TOKEN, PAIRING_ID, K, V3, EXT_ID, STATUS, leaks } from './fake-broker.mjs';
const untrusted = error => isUntrustedBroker(error) && error.message.startsWith(NOT_YOUR_BROKER) && !leaks(error.message);
const busyError = error => isBrokerBusy(error) && !isUntrustedBroker(error) && error.message === BUSY_MESSAGE;
const nOf = options => options.headers.Authorization.match(/n=([^,]+)/)[1];
const tsOf = options => options.headers.Authorization.match(/ts=(\d+)/)[1];
const paths = requests => requests.map(r => new URL(r.url).pathname);
const CHAT = { message: 'private chat text', conversationId: null, tab: { title: 'Quarterly secrets', url: 'https://intranet.example/q3?id=7' } };
const PLAINTEXT = ['private chat text', 'Quarterly secrets', 'intranet.example', 'conversationId', 'message'];
function fixture(options = {}) {
  const c = fakeChrome(options.store ? structuredClone(options.store) : {});
  const b = fakeBroker(options);
  return { ...c, ...b, broker: createBroker({ chrome: c.chrome, fetch: options.fetch || b.fetch, now: options.now || (() => 123), ...(options.iv ? { iv: options.iv } : {}) }) };
}
async function paired(options = {}) {
  const f = fixture({ ...options, store: { sidecarPairing: { ...V3 } } });
  await f.broker.load();
  return f;
}

test('P (3.3) pairing sends {extensionId, nc, mac} only, the MAC binds the port (and the absent label/profile); K is derived locally from ns and the pairing id and stored alone', async () => {
  const f = fixture();
  await f.broker.pair(CODE, '8670');
  const body = JSON.parse(f.requests[0].body);
  assert.deepEqual(Object.keys(body).sort(), ['extensionId', 'mac', 'nc']);
  assert.equal(body.extensionId, EXT_ID);
  assert.match(body.nc, /^[A-Za-z0-9_-]{43}$/);
  const pk = await pairKey(CODE, EXT_ID, body.nc);
  assert.equal(body.mac, pairMac(pk, EXT_ID, body.nc, '8670'));
  assert.notEqual(body.mac, hmac(pk, `pair|${EXT_ID}|${body.nc}`), 'not the protocol-3.1 MAC (no port)');
  assert.notEqual(body.mac, pairMac32(pk, EXT_ID, body.nc, '8670'), 'not the protocol-3.2 MAC (no label/profile hashes)');
  assert.equal(f.requests[0].headers.Authorization, undefined);
  assert.ok(!leaks(f.requests), 'the pairing code never travels');
  // T = HMAC(PK, pair-key|nc|ns|port|pairing), K = HMAC(T, sidecar-chrome/k1): the panel's K equals the broker's.
  const [{ ns, t, k }] = f.pairs;
  assert.equal(t, pairT(pk, body.nc, ns, '8670', PAIRING_ID));
  assert.deepEqual(f.store.sidecarPairing, { pairing: PAIRING_ID, key: k.toString('hex'), profile: 'main', brokerPort: 8670, pairedAt: 123, label: 'Chrome' });
  assert.notEqual(k.toString('hex'), K.toString('hex'));
  assert.ok(!leaks(f.store), 'T is never stored');
  assert.ok(!leaks(f.broker.pairing));
  assert.equal(f.messages.length, 1); assert.deepEqual(f.messages[0].message, { type: 'sidecar:paired' });
  assert.ok(f.messages[0].stored, 'storage finished before the worker was told');
});

test('R2-02 an impostor at pairing time receives only a stretched MAC: one HMAC per guess no longer tests the code', async () => {
  const captured = [];
  const listener = async (url, options) => { captured.push({ url, ...options }); return new Response('{"error":{"code":"pair_failed"}}', { status: 401 }); };
  const f = fixture({ fetch: listener });
  await assert.rejects(f.broker.pair(CODE), /Pairing failed/);
  assert.equal(captured.length, 1);
  const req = JSON.parse(captured[0].body);
  assert.deepEqual(Object.keys(req).sort(), ['extensionId', 'mac', 'nc'], 'nothing public is derived from the code (no codeId)');
  const msg = `pair|${req.extensionId}|${req.nc}|8670|${sha('')}|${sha('')}`;
  // The attacker's round-1 check (one HMAC keyed by the code) fails for the right code ...
  assert.notEqual(req.mac, hmac(CODE, msg));
  assert.notEqual(req.mac, hmac(CODE.replace(/-/g, ''), msg));
  // ... the MAC verifies only through PBKDF2-HMAC-SHA256 at exactly 600000 iterations with the per-request salt.
  assert.equal(req.mac, hmac(await pairKey(CODE, EXT_ID, req.nc), msg));
  assert.notEqual(req.mac, hmac(await pairKey(CODE, EXT_ID, req.nc, 599999), msg));
  assert.notEqual(req.mac, hmac(await pairKey(CODE, EXT_ID, 'A'.repeat(43)), msg), 'salt binds the nonce');
  assert.ok(!leaks(captured)); assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0);
});

test('P2 a pairing proof made with the unstretched code is refused: nothing saved, not your broker', async () => {
  for (const pairProof of [(req, _pk, a) => pairProof33(CODE, req.nc, a.ns, a.port, a.pairing, a.profile, a.label), (req, _pk, a) => pairProof33(CODE.replace(/-/g, ''), req.nc, a.ns, a.port, a.pairing, a.profile, a.label)]) {
    const f = fixture({ pairProof });
    await assert.rejects(f.broker.pair(CODE), untrusted);
    assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0); assert.equal(f.broker.pairing, null);
  }
});

test('A4 pairing with a listener that cannot prove the code saves nothing and says it is not your broker', async () => {
  for (const pairProof of [() => undefined, () => '0'.repeat(64), req => hmac('ZZZZ-ZZZZ-ZZZZ', `pair-ok|${req.nc}|x`),
    // 3.1- and 3.2-shaped proofs; proof for another ns, another port, another pairing id, another nonce, another profile or label.
    (req, pk) => hmac(pk, `pair-ok|${req.nc}|${sha(TOKEN)}`), (req, pk, a) => pairProof32(pk, req.nc, a.ns, a.port, a.pairing),
    (req, pk, a) => pairProof33(pk, req.nc, 'B'.repeat(43), a.port, a.pairing, a.profile, a.label),
    (req, pk, a) => pairProof33(pk, req.nc, a.ns, '9999', a.pairing, a.profile, a.label), (req, pk, a) => pairProof33(pk, req.nc, a.ns, a.port, 'BBECAwQFBgcICQoLDA0ODw', a.profile, a.label),
    (_req, pk, a) => pairProof33(pk, 'A'.repeat(43), a.ns, a.port, a.pairing, a.profile, a.label),
    (req, pk, a) => pairProof33(pk, req.nc, a.ns, a.port, a.pairing, 'other', a.label), (req, pk, a) => pairProof33(pk, req.nc, a.ns, a.port, a.pairing, a.profile, 'Other')]) {
    const f = fixture({ pairProof });
    await assert.rejects(f.broker.pair(CODE), untrusted);
    assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0); assert.equal(f.broker.pairing, null);
  }
  // Replay: a genuine pairing response captured for another nonce does not verify for this one.
  const first = fixture(); await first.broker.pair(CODE);
  const captured = await (await first.fetch('http://127.0.0.1:8670/v1/pair', { method: 'POST', body: first.requests[0].body })).text();
  const replay = fixture({ fetch: async () => new Response(captured, { status: 200 }) });
  await assert.rejects(replay.broker.pair(CODE), untrusted);
  assert.deepEqual(replay.store, {});
});

test('P1 pairing code: 12 symbols XXXX-XXXX-XXXX, normalized for input; 10-symbol codes and bad alphabet rejected before network', async () => {
  assert.equal(normalizePairCode('abcd-efgh-jk23'), 'ABCD-EFGH-JK23');
  assert.equal(normalizePairCode(' abcd efgh jk23 '), 'ABCD-EFGH-JK23');
  assert.equal(normalizePairCode('ABCDEFGHJK23'), 'ABCD-EFGH-JK23');
  assert.equal(normalizePairCode('ab cd-ef gh\tjk 23'), 'ABCD-EFGH-JK23');
  assert.equal(normalizePairCode('ABCDE-FGH23'), 'ABCDE-FGH23', 'a 10-symbol code is left as typed');
  assert.equal(normalizePairCode('ABC'), 'ABC');
  const f = fixture();
  for (const value of ['ABCDE-FGH23', 'ABCD-EFGH', 'abcd-efgh-jk23', 'ABCDEFGHJK23', ' ABCD-EFGH-JK23', 'ABCD-EFGH-JK23 ', 'ABCD-EFGH-JK20', 'ABCO-EFGH-JK23', 'ABCD-EFGH-JK2I', 'ABCD-EFGH-JK231']) await assert.rejects(f.broker.pair(value), /XXXX-XXXX-XXXX/);
  await assert.rejects(f.broker.pair(normalizePairCode('abcd0efghjk23')), /XXXX-XXXX-XXXX/);
  for (const value of ['0', '65536', '8e3', '8670/path', '', ' 8670']) assert.throws(() => brokerPort(value), /port/);
  f.chrome.runtime.id = 'z'.repeat(32); await assert.rejects(f.broker.pair(CODE), /installed/);
  assert.equal(f.requests.length, 0); assert.deepEqual(f.store, {});
  const g = fixture(); await g.broker.pair(normalizePairCode('abcd efgh jk23'));
  assert.deepEqual(Object.keys(JSON.parse(g.requests[0].body)).sort(), ['extensionId', 'mac', 'nc']);
});

test('P2 pairing reports progress: deriving (before any request), then sending, then verifying', async () => {
  const phases = [];
  const g = fakeBroker();
  const f = fixture({ fetch: async (url, options) => { phases.push('fetch'); return g.fetch(url, options); } });
  await f.broker.pair(CODE, 8670, { onProgress: phase => phases.push(phase) });
  assert.deepEqual(phases, ['deriving', 'sending', 'fetch', 'verifying']);
  // A throwing progress callback never breaks pairing.
  const h = fixture();
  await h.broker.pair(CODE, 8670, { onProgress: () => { throw new Error('ui gone'); } });
  assert.equal(h.store.sidecarPairing.pairing, PAIRING_ID);
});

test('pair failure and malformed responses never persist or expose response secrets', async () => {
  // A proven answer with a malformed ns or pairing id is still refused.
  const f = fixture({ ns: 'short' });
  await assert.rejects(f.broker.pair(CODE), /Invalid pairing/); assert.deepEqual(f.store, {});
  const e = fixture({ pairAnswer: answer => ({ ...answer, profile: 7 }) });
  await assert.rejects(e.broker.pair(CODE), /Invalid pairing/); assert.deepEqual(e.store, {});
  const g = fixture({ pairingId: 'label not id' });
  await assert.rejects(g.broker.pair(CODE), /Invalid pairing/); assert.deepEqual(g.store, {});
  const h = fixture({ fetch: async () => new Response('secret-server-body', { status: 401 }) });
  await assert.rejects(h.broker.pair(CODE), error => !error.message.includes('secret-server-body') && /Pairing failed/.test(error.message));
  const wrong = fixture({ code: 'ZZZZ-ZZZZ-ZZZZ' });
  await assert.rejects(wrong.broker.pair(CODE), /Pairing failed/); assert.deepEqual(wrong.store, {});
});

test('storage write failure does not notify or accept pairing', async () => {
  const f = fixture(); f.chrome.storage.local.set = (_values, cb) => { f.chrome.runtime.lastError = { message: 'storage failed' }; cb(); f.chrome.runtime.lastError = null; };
  await assert.rejects(f.broker.pair(CODE), /storage failed/);
  assert.equal(f.broker.pairing, null); assert.equal(f.messages.length, 0);
});

test('A3 panel requests carry a Sidecar MAC (no Bearer) bound to method, path, body and port; reload, port change and unpair read back', async () => {
  const f = fixture({ ports: [8670, 9001] }); await f.broker.pair(CODE, 8670);
  const restored = createBroker({ chrome: f.chrome, fetch: f.fetch, now: () => 123 }); await restored.load();
  assert.deepEqual(restored.pairing, f.store.sidecarPairing);
  assert.equal(restored.trust, 'unknown');
  assert.deepEqual(await restored.status(), STATUS);
  assert.equal(restored.trust, 'verified');
  const request = f.requests.at(-1);
  assert.equal(request.url, 'http://127.0.0.1:8670/v1/status'); assert.equal(request.method, 'GET');
  assert.match(request.headers.Authorization, /^Sidecar id=AAECAwQFBgcICQoLDA0ODw, ts=\d+, n=[A-Za-z0-9_-]{43}, mac=[0-9a-f]{64}$/);
  assert.doesNotMatch(JSON.stringify(f.requests), /Bearer/);
  assert.deepEqual(f.verified.map(r => r.path), ['/v1/status'], 'the genuine broker accepted the MAC');
  await restored.setPort(9001); assert.equal(f.store.sidecarPairing.brokerPort, 9001);
  await restored.status(); assert.equal(f.requests.at(-1).url, 'http://127.0.0.1:9001/v1/status');
  assert.deepEqual(f.verified.at(-1), { ...f.verified.at(-1), path: '/v1/status', port: 9001 });
  await restored.unpair(); assert.equal(f.store.sidecarPairing, undefined); assert.equal(restored.pairing, null);
  assert.ok(!leaks(f.store) && !leaks(f.requests));
});

test('F-01/SC2-01 a status listener without a valid proof is not your broker; chat content then never leaves the panel', async () => {
  const text = JSON.stringify(STATUS);
  const impostors = [
    async () => new Response(text, { status: 200 }),
    async () => new Response(text, { status: 200, headers: { 'X-Sidecar-Proof': '0'.repeat(64) } }),
    async (_url, options) => signedResponse(deriveK('other-token'), nOf(options), 200, STATUS),
    async () => new Response('{"error":{"code":"unauthorized"}}', { status: 401 }),
    // Proof bound to another status, or to another body, does not cover this response.
    async (_url, options) => new Response(text, { status: 200, headers: { 'X-Sidecar-Proof': hmac(K, `resp|${nOf(options)}|201|${sha(text)}`) } }),
    async (_url, options) => new Response(text, { status: 200, headers: { 'X-Sidecar-Proof': hmac(K, `resp|${nOf(options)}|200|${sha('{}')}`) } }),
    // A busy-looking body that is not exactly a 503 busy is not "busy".
    async () => new Response(BUSY_TEXT, { status: 200 }),
    async () => new Response('{"error":{"code":"busy-ish"}}', { status: 503 })
  ];
  for (const impostor of impostors) {
    const requests = [];
    const f = await paired({ fetch: async (url, options) => { requests.push({ url, ...options }); return impostor(url, options); } });
    // Chat on a not-yet-proven port: only the signed status probe goes out, never the message.
    await assert.rejects(f.broker.chat(CHAT, undefined, () => {}), untrusted);
    assert.deepEqual(paths(requests), ['/v1/status']);
    await assert.rejects(f.broker.status(), untrusted);
    assert.equal(f.broker.trust, 'untrusted');
    const sent = requests.length, events = [];
    await assert.rejects(f.broker.chat(CHAT, undefined, e => events.push(e)), untrusted);
    await assert.rejects(f.broker.stop('c1'), untrusted);
    assert.equal(requests.length, sent, 'no chat or stop request after a failed proof');
    assert.equal(events.length, 0);
    assert.doesNotMatch(JSON.stringify(requests), /private chat text|Quarterly|Bearer/);
  }
});

test('replayed genuine response (captured for an earlier nonce) is rejected', async () => {
  const genuine = await paired(); let captured;
  const f = await paired({ fetch: async (url, options) => { if (!captured) { captured = await genuine.fetch(url, options); return captured.clone(); } return captured.clone(); } });
  await f.broker.status(); assert.equal(f.broker.trust, 'verified');
  await assert.rejects(f.broker.status(), untrusted);
  assert.equal(f.broker.trust, 'untrusted');
});

test('a genuine 401 carries a proof: pairing invalid, not an impostor', async () => {
  const stale = fakeChrome({ sidecarPairing: { ...V3 } });
  const skewed = createBroker({ chrome: stale.chrome, fetch: fakeBroker().fetch, now: () => 123 + 61000 }); await skewed.load();
  await assert.rejects(skewed.status(), error => error.status === 401 && !isUntrustedBroker(error));
  const f = await paired({ pairingId: 'BBECAwQFBgcICQoLDA0ODw' });
  await assert.rejects(f.broker.status(), error => !isUntrustedBroker(error) && /no longer valid/.test(error.message) && error.status === 401);
  assert.notEqual(f.broker.trust, 'untrusted');
});

test('chat proves the broker with a fresh status first, verifies the SSE meta proof and strips it; stop is signed too', async () => {
  const f = await paired();
  const events = [];
  await f.broker.chat({ message: 'Hello', conversationId: null, tab: null }, new AbortController().signal, e => events.push(e));
  const request = f.requests.at(-1);
  assert.equal(request.url, 'http://127.0.0.1:8670/v1/chat'); assert.equal(request.method, 'POST');
  assert.equal(request.headers.Accept, 'text/event-stream');
  assert.deepEqual(f.chats, [{ message: 'Hello', conversationId: null, tab: null }], 'the broker decrypted exactly the chat body');
  assert.deepEqual(events, [{ event: 'meta', data: { conversationId: 'c1' } }, { event: 'delta', data: { text: 'OK' } }, { event: 'done', data: {} }]);
  await f.broker.stop('c1'); assert.deepEqual(JSON.parse(f.requests.at(-1).body), { conversationId: 'c1' });
  assert.equal(f.requests.at(-1).url, 'http://127.0.0.1:8670/v1/chat/stop');
  assert.deepEqual(paths(f.requests), ['/v1/status', '/v1/chat', '/v1/chat/stop'], 'a signed status proof precedes chat content');
  assert.deepEqual(f.verified.map(r => r.path), ['/v1/status', '/v1/chat', '/v1/chat/stop']);
});

test('R2-07/RR2-01 every chat post follows its own fresh signed status probe (no 30 s cache)', async () => {
  let clock = 1000;
  const f = await paired({ now: () => clock });
  await f.broker.status(); assert.equal(f.broker.trust, 'verified');
  // A proof that verified 3 s ago (and one that verified 1 ms ago) is not enough: probe again right before the post.
  clock += 3000;
  await f.broker.chat({ message: 'one', conversationId: null, tab: null }, undefined, () => {});
  clock += 1;
  await f.broker.chat({ message: 'two', conversationId: 'c1', tab: null }, undefined, () => {});
  assert.deepEqual(paths(f.requests), ['/v1/status', '/v1/status', '/v1/chat', '/v1/status', '/v1/chat']);
  assert.deepEqual(f.chats.map(c => c.message), ['one', 'two']);
  // A probe that fails (the broker went away a moment after a valid proof) sends no chat at all.
  let down = false; const attempts = [];
  const genuine = fakeBroker();
  const h = await paired({ fetch: async (url, options) => { attempts.push(new URL(url).pathname); if (down) throw new TypeError('Failed to fetch'); return genuine.fetch(url, options); } });
  await h.broker.status(); down = true;
  await assert.rejects(h.broker.chat(CHAT, undefined, () => {}), /reach/);
  assert.deepEqual(attempts, ['/v1/status', '/v1/status'], 'the chat post never left the panel');
  assert.equal(genuine.chats.length, 0);
});

test('T2 a chat body is never readable by a listener: the capture holds {v,iv,ct} ciphertext only, MAC covers the wire body', async () => {
  const f = await paired();
  await f.broker.chat(CHAT, undefined, () => {});
  await f.broker.chat({ ...CHAT, conversationId: 'c1' }, undefined, () => {});
  const posts = f.requests.filter(r => r.url.endsWith('/v1/chat'));
  assert.equal(posts.length, 2);
  for (const needle of PLAINTEXT) assert.ok(!JSON.stringify(f.requests).includes(needle), `${needle} never on the wire`);
  const ivs = new Set();
  for (const post of posts) {
    const wire = JSON.parse(post.body);
    assert.equal(post.body, JSON.stringify({ v: 1, iv: wire.iv, ct: wire.ct }), 'exact wire shape');
    assert.match(wire.iv, /^[A-Za-z0-9_-]{16}$/); assert.match(wire.ct, /^[A-Za-z0-9_-]+$/);
    ivs.add(wire.iv);
    // The MAC covers exactly the wire (ciphertext) body.
    const ts = tsOf(post), n = nOf(post);
    assert.equal(post.headers.Authorization.match(/mac=([0-9a-f]{64})/)[1], hmac(K, ['POST', '/v1/chat', '', ts, n, sha(post.body), '8670'].join('|')));
    // Only K opens it, and only with this request's AAD.
    assert.deepEqual(JSON.parse(decryptChat(K, wire, ts, n)).tab, CHAT.tab);
    assert.throws(() => decryptChat(K, wire, ts, 'A'.repeat(43)));
    assert.throws(() => decryptChat(K, wire, String(Number(ts) + 1), n));
    assert.throws(() => decryptChat(deriveK('other-token'), wire, ts, n));
  }
  assert.equal(ivs.size, 2, 'fresh IV per post');
  assert.deepEqual(f.chats.map(c => c.conversationId), [null, 'c1']);
});

test('RR2-01 a listener that takes the port after a valid status receives only ciphertext and cannot elicit events', async () => {
  const genuine = fakeBroker(); const listener = [];
  const f = await paired({ fetch: async (url, options) => {
    if (url.endsWith('/v1/chat')) { listener.push({ url, ...options }); return new Response(sseText([['meta', { conversationId: 'x' }], ['delta', { text: 'forged' }]]), { status: 200 }); }
    return genuine.fetch(url, options);
  } });
  const events = [];
  await assert.rejects(f.broker.chat(CHAT, undefined, e => events.push(e)), untrusted);
  assert.deepEqual(events, []); assert.equal(f.broker.trust, 'untrusted');
  assert.equal(listener.length, 1);
  assert.deepEqual(Object.keys(JSON.parse(listener[0].body)), ['v', 'iv', 'ct']);
  for (const needle of PLAINTEXT) assert.ok(!JSON.stringify(listener).includes(needle), `listener never sees ${needle}`);
  // Without K the listener cannot open it (a key it might guess from public data fails).
  const wire = JSON.parse(listener[0].body);
  assert.deepEqual(JSON.parse(decryptChat(K, wire, tsOf(listener[0]), nOf(listener[0]))), CHAT, 'it is the real body, encrypted');
  assert.throws(() => decryptChat(Buffer.alloc(32), wire, tsOf(listener[0]), nOf(listener[0])));
  // Nothing further goes out after the failed stream proof.
  await assert.rejects(f.broker.chat(CHAT, undefined, () => {}), untrusted);
  assert.equal(listener.length, 1);
});

test('T2 the broker refuses a plaintext chat body (double conformance)', async () => {
  const f = await paired();
  const raw = JSON.stringify(CHAT), ts = '123', n = 'B'.repeat(43);
  const mac = hmac(K, ['POST', '/v1/chat', '', ts, n, sha(raw), '8670'].join('|'));
  const response = await f.fetch('http://127.0.0.1:8670/v1/chat', { method: 'POST', body: raw, headers: { Authorization: `Sidecar id=${PAIRING_ID}, ts=${ts}, n=${n}, mac=${mac}` } });
  assert.equal(response.status, 400); assert.deepEqual(f.chats, []);
});

test('SSE stream without a valid meta proof is discarded before any event reaches the UI', async () => {
  const streams = [
    () => [['meta', { conversationId: 'c1' }], ['delta', { text: 'forged' }], ['done', {}]],
    () => [['meta', { conversationId: 'c1', proof: '0'.repeat(64) }], ['delta', { text: 'forged' }], ['done', {}]],
    () => [['delta', { text: 'forged' }], ['meta', { conversationId: 'c1', proof: '0'.repeat(64) }], ['done', {}]],
    () => [['meta', { conversationId: 'c1', proof: hmac(K, `sse|${'A'.repeat(43)}`) }], ['delta', { text: 'forged' }], ['done', {}]],
    () => []
  ];
  for (const stream of streams) {
    const genuine = fakeBroker();
    const f = await paired({ fetch: async (url, options) => url.endsWith('/v1/chat')
      ? new Response(sseText(stream()), { status: 200, headers: { 'Content-Type': 'text/event-stream' } }) : genuine.fetch(url, options) });
    await f.broker.status();
    const events = [];
    await assert.rejects(f.broker.chat({ message: 'Hello', conversationId: null, tab: null }, undefined, e => events.push(e)), untrusted);
    assert.deepEqual(events, []); assert.equal(f.broker.trust, 'untrusted');
  }
  // Chat error responses must be signed as well.
  const genuine = fakeBroker();
  const g = await paired({ fetch: async (url, options) => url.endsWith('/v1/chat') ? new Response('{"error":{"code":"x"}}', { status: 503 }) : genuine.fetch(url, options) });
  await g.broker.status();
  await assert.rejects(g.broker.chat({ message: 'Hello', conversationId: null, tab: null }, undefined, () => {}), untrusted);
});

test('T3/R2-08 an unsigned 503 busy is "Sidecar is busy — retrying", never "not your broker"; no chat content goes out while busy', async () => {
  let busy = true;
  const f = await paired({ busy: () => busy });
  await assert.rejects(f.broker.status(), busyError);
  assert.notEqual(f.broker.trust, 'untrusted'); assert.equal(f.broker.busy, true);
  await assert.rejects(f.broker.chat(CHAT, undefined, () => {}), busyError);
  assert.deepEqual(paths(f.requests), ['/v1/status', '/v1/status'], 'only signed probes while busy');
  assert.equal(f.chats.length, 0);
  busy = false;
  assert.deepEqual(await f.broker.status(), STATUS);
  assert.equal(f.broker.trust, 'verified'); assert.equal(f.broker.busy, false);
  await f.broker.chat(CHAT, undefined, () => {});
  assert.equal(f.chats.length, 1);
  // Busy answered to the chat post itself (pool filled between probe and post): busy, not untrusted.
  const genuine = fakeBroker();
  const g = await paired({ fetch: async (url, options) => url.endsWith('/v1/chat') ? busyResponse() : genuine.fetch(url, options) });
  await assert.rejects(g.broker.chat(CHAT, undefined, () => {}), busyError);
  assert.notEqual(g.broker.trust, 'untrusted'); assert.equal(g.broker.busy, true);
  // A signed busy is busy as well.
  const s = await paired({ fetch: async (url, options) => signedResponse(K, nOf(options), 503, BUSY_TEXT) });
  await assert.rejects(s.broker.status(), busyError);
  // Busy at pairing: plain busy message, nothing saved.
  const p = fixture({ busy: () => true });
  await assert.rejects(p.broker.pair(CODE), error => isBrokerBusy(error) && !isUntrustedBroker(error));
  assert.deepEqual(p.store, {});
  // Busy during a port change: not saved, not untrusted.
  const q = await paired({ ports: [8670, 9001], fetch: async (url, options) => new URL(url).port === '9001' ? busyResponse() : genuine.fetch(url, options) });
  await assert.rejects(q.broker.setPort(9001), busyError);
  assert.equal(q.store.sidecarPairing.brokerPort, 8670);
  // A 503 "busy" that is oversized is not trusted as busy.
  const o = await paired({ fetch: async () => new Response(JSON.stringify({ error: { code: 'busy' }, pad: 'x'.repeat(70000) }), { status: 503 }) });
  await assert.rejects(o.broker.status(), untrusted);
});

test('SC2-01 port change is revalidated: an impostor or closed port is never saved and the worker is not told', async () => {
  const genuine = fakeBroker({ ports: [8670] });
  const f = await paired({ fetch: async (url, options) => new URL(url).port === '9001' ? new Response(JSON.stringify(STATUS), { status: 200 }) : genuine.fetch(url, options) });
  await f.broker.status();
  await assert.rejects(f.broker.setPort(9001), untrusted);
  assert.equal(f.store.sidecarPairing.brokerPort, 8670); assert.equal(f.broker.pairing.brokerPort, 8670); assert.equal(f.messages.length, 0);
  await assert.rejects(f.broker.setPort(9002), /reach/);
  assert.equal(f.store.sidecarPairing.brokerPort, 8670); assert.equal(f.messages.length, 0);
  // The current, proven broker stays usable.
  assert.equal(f.broker.trust, 'verified');
  await f.broker.chat({ message: 'Hello', conversationId: null, tab: null }, undefined, () => {});
  assert.ok(!genuine.requests.some(r => r.url.includes(':9001/v1/chat')));
});

test('A1 migration: a stored protocol-2 token is scrubbed and the panel asks to pair again', async () => {
  const c = fakeChrome({ sidecarPairing: { token: TOKEN, profile: 'main', brokerPort: 9100, pairedAt: 1, label: 'Work' } });
  const broker = createBroker({ chrome: c.chrome, fetch: async () => { throw new Error('no network expected'); } });
  assert.equal(await broker.load(), null);
  assert.equal(broker.needsRepair, true);
  assert.deepEqual(c.store.sidecarPairing, { needsRepair: true, brokerPort: 9100, label: 'Work' });
  assert.ok(!leaks(c.store));
  await assert.rejects(broker.status(), /Pair/);
  // Pairing again clears the marker.
  const b = fakeBroker({ ports: [9100] });
  const again = createBroker({ chrome: c.chrome, fetch: b.fetch, now: () => 5 }); await again.load();
  await again.pair(CODE, 9100);
  assert.equal(again.needsRepair, false); assert.equal(c.store.sidecarPairing.pairing, PAIRING_ID); assert.equal(c.store.sidecarPairing.needsRepair, undefined);
});

test('pairing label: trimmed, control characters removed, 40-char cap, default "Chrome"; sent to /v1/pair and stored', async () => {
  assert.equal(pairingLabel('  Mod account\u0007 '), 'Mod account');
  assert.equal(pairingLabel(''), 'Chrome');
  assert.equal(pairingLabel('', 'me@example.com'), 'me@example.com');
  assert.throws(() => pairingLabel('x'.repeat(41)), /40 characters/);
  const f = fixture({ label: 'Mod account' }); await f.broker.pair(CODE, 8670, { label: ' Mod account ', chromeProfile: 'me@example.com' });
  const body = JSON.parse(f.requests[0].body);
  assert.equal(body.label, 'Mod account'); assert.equal(body.chromeProfile, 'me@example.com');
  assert.equal(f.store.sidecarPairing.label, 'Mod account');
  const restored = createBroker(f); await restored.load(); assert.equal(restored.pairing.label, 'Mod account');
  const w = fixture({ label: 'Work' }); await w.broker.pair(CODE, 8670, { label: '  ', chromeProfile: 'me@example.com' });
  assert.equal(JSON.parse(w.requests[0].body).label, undefined);
  assert.equal(w.store.sidecarPairing.label, 'Work');
  const o = fixture(); await o.broker.pair(CODE, 8670, { chromeProfile: 'me@example.com' }); assert.equal(o.store.sidecarPairing.label, 'me@example.com');
  const g = fixture(); await assert.rejects(g.broker.pair(CODE, 8670, { label: 'y'.repeat(41) }), /40/); assert.equal(g.requests.length, 0);
});

test('panel request MAC and encrypted chat body match docs/protocol3-vectors.json exactly', async () => {
  const v = JSON.parse(fs.readFileSync(new URL('../../../docs/protocol3-vectors.json', import.meta.url), 'utf8'));
  const c = fakeChrome({ sidecarPairing: { pairing: v.pairingId, key: v.k.k_hex, profile: 'main', brokerPort: Number(v.port), pairedAt: 1, label: 'Chrome' } });
  const vk = Buffer.from(v.k.k_hex, 'hex');
  const enc = v.chat_enc;
  assert.ok(enc, 'docs/protocol3-vectors.json has the T2 chat_enc section');
  const seen = [];
  const fetch = async (url, options) => {
    seen.push({ url, ...options });
    if (url.endsWith('/v1/chat')) return new Response(sseText([['meta', { conversationId: 'c', proof: v.sse.proof }], ['done', {}]]), { status: 200 });
    const text = url.endsWith('/v1/chat/stop') ? v.response[0].body_utf8 : JSON.stringify(STATUS);
    return new Response(text, { status: 200, headers: { 'X-Sidecar-Proof': hmac(vk, `resp|${v.http[0].n}|200|${sha(text)}`) } });
  };
  const broker = createBroker({ chrome: c.chrome, fetch, now: () => Number(v.http[0].ts), nonce: () => v.http[0].n, iv: () => Uint8Array.from(Buffer.from(enc.iv_hex, 'hex')) });
  await broker.load();
  await broker.status();
  assert.equal(seen[0].headers.Authorization, v.http[0].authorization);
  await broker.chat(JSON.parse(enc.plaintext_utf8), undefined, () => {});
  // chat() re-proves first: seen[1] is the probe, seen[2] the encrypted post.
  assert.equal(new URL(seen[1].url).pathname, '/v1/status');
  assert.equal(seen[2].body, enc.wire_utf8);
  assert.equal(seen[2].headers.Authorization, enc.authorization);
  await broker.stop('c1');
  assert.equal(seen[3].body, v.http[3].body_utf8);
  assert.equal(seen[3].headers.Authorization, v.http[3].authorization);
});

test('K2 (3.3) panel pairing matches docs/protocol3-vectors.json pair33 byte for byte; every negative vector is refused and stores nothing', async () => {
  const all = JSON.parse(fs.readFileSync(new URL('../../../docs/protocol3-vectors.json', import.meta.url), 'utf8'));
  const v = all.pair33;
  assert.equal(v.profile, 'main');
  for (const typed of all.pair31.code_input_examples) assert.equal(normalizePairCode(typed), v.code);
  const run = async (answer, { port = Number(v.port), label = v.label, chromeProfile = v.chromeProfile } = {}) => {
    const c = fakeChrome(); c.chrome.runtime.id = v.extensionId;
    const seen = [];
    const fetch = async (url, options) => { seen.push({ url, body: options.body }); return new Response(JSON.stringify(answer), { status: 200 }); };
    const broker = createBroker({ chrome: c.chrome, fetch, now: () => 1, nonce: () => v.nc });
    const result = broker.pair(v.code, port, { label, chromeProfile }); result.catch(() => {});
    return { c, seen, result, broker };
  };
  const ok = await run(v.response_body);
  await ok.result;
  assert.equal(ok.seen[0].url, `http://127.0.0.1:${v.port}/v1/pair`);
  assert.equal(ok.seen[0].body, JSON.stringify(v.request_body), 'request body byte for byte (label and Chrome profile inside the MAC)');
  for (const old of ['mac_pair32', 'mac_pair31', 'mac_other_port_9999']) assert.notEqual(JSON.parse(ok.seen[0].body).mac, v.negative[old], old);
  assert.deepEqual(ok.c.store.sidecarPairing, { pairing: v.pairing, key: v.k_hex, profile: v.profile, brokerPort: Number(v.port), pairedAt: 1, label: v.label });
  assert.ok(!JSON.stringify(ok.c.store).includes(v.t), 'T is never stored');
  assert.deepEqual(ok.c.messages.map(m => m.message), [{ type: 'sidecar:paired' }]);
  // Neither label nor Chrome profile: both hash "", and the label the broker chose is the one stored (bound by the proof).
  const absent = await run(v.absent.response_body, { label: '', chromeProfile: '' });
  await absent.result;
  assert.equal(absent.seen[0].body, JSON.stringify(v.absent.request_body));
  assert.deepEqual(absent.c.store.sidecarPairing, { pairing: v.pairing, key: v.k_hex, profile: v.profile, brokerPort: Number(v.port), pairedAt: 1, label: v.absent.response_body.label });
  // The same request made for port 9999 carries the vector's other-port MAC, and the 8670 proof does not verify there.
  const other = await run(v.response_body, { port: 9999 });
  await assert.rejects(other.result, untrusted);
  assert.equal(JSON.parse(other.seen[0].body).mac, v.negative.mac_other_port_9999);
  assert.deepEqual(other.c.store, {});
  // F4-01: an answer whose profile or label is not the one the proof covers is refused; so is every other negative.
  const refusals = [['response_other_profile', v.negative.response_other_profile], ['response_other_label', v.negative.response_other_label],
    ['proof_pair32', { ...v.response_body, proof: v.negative.proof_pair32 }], ['proof_other_pairing', { ...v.response_body, proof: v.negative.proof_other_pairing }],
    ['proof_other_profile_default', { ...v.response_body, proof: v.negative.proof_other_profile_default }],
    ['proof_other_port_9999', { ...v.response_body, proof: v.negative.proof_other_port_9999 }], ['proof_unstretched', { ...v.response_body, proof: v.negative.proof_unstretched }],
    ['response_with_token', v.negative.response_with_token], ['absent proof with the full answer', { ...v.response_body, proof: v.absent.proof }],
    ['full proof with the broker-chosen label', { ...v.absent.response_body, proof: v.proof }]];
  for (const [name, answer] of refusals) {
    const bad = await run(answer);
    await assert.rejects(bad.result, untrusted, name);
    assert.deepEqual(bad.c.store, {}, name); assert.equal(bad.c.messages.length, 0, name); assert.equal(bad.broker.pairing, null, name);
  }
  // An answer without a label (or with a non-string profile or label) cannot be bound: refused, nothing stored.
  for (const [name, answer] of [['no label', (({ label, ...rest }) => rest)(v.response_body)], ['label 7', { ...v.response_body, label: 7 }], ['profile null', { ...v.response_body, profile: null }]]) {
    const bad = await run(answer);
    await assert.rejects(bad.result, /Invalid pairing|Not your broker/i, name);
    assert.deepEqual(bad.c.store, {}, name); assert.equal(bad.c.messages.length, 0, name);
  }
});

test('K2 (3.3) a label the panel would store differently from the proven one is refused (no silent fallback)', async () => {
  // The broker proves exactly what it answers; a proven label that is not a canonical pairing label is not replaced by a local one.
  for (const label of ['   ', ' padded ', 'x'.repeat(41), 'bell\u0007']) {
    const f = fixture({ pairAnswer: answer => answer, answerLabel: label });
    await assert.rejects(f.broker.pair(CODE, 8670, { label: 'Work' }), /Invalid pairing/, JSON.stringify(label));
    assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0);
  }
});

// ---------- Protocol 3.2 (docs/SECURITY-DECISIONS-R3.md P, R3-02): no secret on the wire, port bound ----------
test('P (3.2) a 200 answer that carries a token is refused even when its proof verifies; nothing is saved', async () => {
  for (const token of ['x'.repeat(64), '', null, 0]) {
    const f = fixture({ pairAnswer: answer => ({ ...answer, token }) });
    await assert.rejects(f.broker.pair(CODE), untrusted);
    assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0); assert.equal(f.broker.pairing, null);
  }
  // A protocol-3.1 answer (token + 3.1 proof, no ns) is refused too.
  const old = fixture({ fetch: async (_url, options) => {
    const req = JSON.parse(options.body), pk = await pairKey(CODE, EXT_ID, req.nc);
    return new Response(JSON.stringify({ token: TOKEN, pairing: PAIRING_ID, profile: 'main', proof: hmac(pk, `pair-ok|${req.nc}|${sha(TOKEN)}`) }), { status: 200 });
  } });
  await assert.rejects(old.broker.pair(CODE), untrusted); assert.deepEqual(old.store, {});
});

test('R3-02 relay: a pairing request forwarded to the broker on another port fails its MAC, and the transcript holds nothing that signs', async () => {
  // The genuine broker listens on 8670; the panel was pointed at 9001, where a relay forwards everything to 8670.
  const genuine = fakeBroker({ ports: [8670] });
  const transcript = [];
  const relay = async (url, options) => {
    const forwarded = await genuine.fetch(url.replace(':9001/', ':8670/'), options);
    const text = await forwarded.text(); transcript.push({ request: options.body, status: forwarded.status, answer: text });
    return new Response(text, { status: forwarded.status, headers: forwarded.headers });
  };
  const f = fixture({ fetch: relay });
  // I4: the code was right and still works on the real port, so the message never calls it wrong or used up.
  await assert.rejects(f.broker.pair(CODE, 9001), error => error.message === PAIR_FAILED_MESSAGE && !isPairCodeFormat(error) && !isUntrustedBroker(error));
  assert.equal(transcript[0].status, 401, 'the broker refused the MAC made for port 9001');
  assert.equal(genuine.pairs.length, 0, 'no pairing was created'); assert.deepEqual(f.store, {});
  // Even a relay that obtains a genuine 8670 answer cannot make the panel accept it on 9001: the proof is port-bound.
  const direct = fakeBroker({ ports: [8670] });
  const replayRelay = async (url, options) => {
    const req = JSON.parse(options.body), pk = await pairKey(CODE, EXT_ID, req.nc);
    // The best a relay can do: re-sign nothing (it has no PK) and pass the 8670 broker's answer for the same nc.
    return new Response(JSON.stringify({ pairing: PAIRING_ID, profile: 'main', label: 'Chrome', ns: 'C'.repeat(43), proof: pairProof33(pk, req.nc, 'C'.repeat(43), '8670', PAIRING_ID, 'main', 'Chrome') }), { status: 200 });
  };
  const g = fixture({ fetch: replayRelay });
  await assert.rejects(g.broker.pair(CODE, 9001), untrusted);
  assert.deepEqual(g.store, {});
  // A genuine pairing: neither T nor K (nor PK) ever appears on the wire, so a listener holds nothing that signs.
  const h = fixture({ fetch: async (url, options) => { const r = await direct.fetch(url, options); const text = await r.text(); transcript.push({ request: options.body, answer: text }); return new Response(text, { status: r.status }); } });
  await h.broker.pair(CODE, 8670);
  const wire = JSON.stringify(transcript);
  assert.ok(!leaks(wire), 'no code, PK or T on the wire');
  assert.ok(!wire.includes(h.store.sidecarPairing.key), 'K never on the wire');
  assert.ok(!JSON.parse(transcript.at(-1).answer).token, 'no token in the answer');
});

test('B2 (R3-04) a 429 at pairing says "Too many attempts — wait a moment", not "wrong code"; nothing saved; the same code then works', async () => {
  let limited = true;
  const f = fixture({ rateLimited: () => limited });
  await assert.rejects(f.broker.pair(CODE), error => isPairRateLimited(error) && error.message === RATE_LIMIT_MESSAGE && !isUntrustedBroker(error) && !/Pairing failed|fresh code/.test(error.message));
  assert.match(RATE_LIMIT_MESSAGE, /^Too many attempts — wait a moment/);
  assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0); assert.equal(f.broker.pairing, null);
  limited = false;
  await f.broker.pair(CODE);
  assert.equal(f.store.sidecarPairing.pairing, PAIRING_ID);
  // A wrong code is still "Pairing failed" (distinct message), not a rate limit.
  const w = fixture({ code: 'ZZZZ-ZZZZ-ZZZZ' });
  await assert.rejects(w.broker.pair(CODE), error => /Pairing failed/.test(error.message) && !isPairRateLimited(error));
});

test('I4: a refused pairing names the port, a running Hermes and the restart rule, never \"get a fresh code\" alone; only a malformed code is a code error', async () => {
  assert.match(PAIR_FAILED_MESSAGE, /^Pairing failed\./);
  assert.match(PAIR_FAILED_MESSAGE, /broker port/);
  assert.match(PAIR_FAILED_MESSAGE, /Hermes is running/);
  assert.match(PAIR_FAILED_MESSAGE, /same code may still work/);
  assert.match(PAIR_FAILED_MESSAGE, /restart voids it/);
  assert.ok(!PAIR_FAILED_MESSAGE.startsWith('Pairing failed. Get a fresh code'));
  const w = fixture({ code: 'ZZZZ-ZZZZ-ZZZZ' });
  await assert.rejects(w.broker.pair(CODE), error => error.message === PAIR_FAILED_MESSAGE && error.status === 401 && !isPairCodeFormat(error));
  assert.deepEqual(w.store, {});
  const f = fixture();
  for (const bad of ['ABCD-EFGH', 'abcd-efgh-jk23x', 42]) await assert.rejects(f.broker.pair(bad), isPairCodeFormat);
  assert.deepEqual(f.store, {});
  // An impostor's refusal is about the listener, not the code.
  const forged = fixture({ fetch: async () => new Response(JSON.stringify({ pairing: PAIRING_ID, profile: 'main', label: 'Chrome', ns: 'C'.repeat(43), proof: 'f'.repeat(64) }), { status: 200 }) });
  await assert.rejects(forged.broker.pair(CODE), error => untrusted(error) && !isPairCodeFormat(error));
  assert.deepEqual(forged.store, {});
});
