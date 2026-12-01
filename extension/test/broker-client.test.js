// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const { pathToFileURL } = require('node:url')
const crypto = require('node:crypto')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const tick = () => new Promise(resolve => setImmediate(resolve))
// WebCrypto settles on the thread pool: spin the event loop until the frame shows up.
async function until(predicate, label) {
  for (let i = 0; i < 2000; i++) { if (predicate()) return; await tick() }
  throw new Error(`timed out waiting for ${label}`)
}
const id = '11111111-1111-4111-8111-111111111111'
// Protocol 3 fixture identity (docs/SECURITY-DECISIONS-R1.md A1): the extension stores K and the pairing id only.
const TOKEN = 'TEST-PAIRING-SECRET-abcdefghijklmnopqrstuvw'
const K = crypto.createHmac('sha256', TOKEN).update('sidecar-chrome/k1').digest()
const OTHER_K = crypto.createHmac('sha256', 'SOMEONE-ELSES-TOKEN-abcdefghijklmnopqrstuv').update('sidecar-chrome/k1').digest()
const PAIRING_ID = 'AAECAwQFBgcICQoLDA0ODw'
const V3 = Object.freeze({ pairing: PAIRING_ID, key: K.toString('hex'), brokerPort: 8670, profile: 'test', pairedAt: 1, label: 'Chrome' })
const hmac = (key, msg) => crypto.createHmac('sha256', key).update(msg).digest('hex')
const nonce = () => crypto.randomBytes(32).toString('base64url')
const SECRETS = [TOKEN, K.toString('hex'), K.toString('base64'), K.toString('base64url')]
const leaks = value => SECRETS.some(secret => JSON.stringify(value).includes(secret))
function fixture(options = {}) {
  let time = Date.now(), sequence = 0
  const jobs = new Map(), sockets = [], alarms = [], alarmListeners = [], calls = [], writes = []
  const stored = { sidecarPairing: { ...V3 }, ...options.stored }
  const timers = {
    setTimeout(fn, ms) { const n = ++sequence; jobs.set(n, { fn, at: time + ms }); return n },
    clearTimeout(n) { jobs.delete(n) },
    setInterval(fn, ms) { const n = ++sequence; jobs.set(n, { fn, at: time + ms, interval: ms }); return n },
    clearInterval(n) { jobs.delete(n) }
  }
  class Socket {
    constructor(url) { this.url = url; this.readyState = 0; this.sent = []; sockets.push(this) }
    open() { this.readyState = 1; this.onopen?.() }
    receive(message) { this.onmessage?.({ data: typeof message === 'string' ? message : JSON.stringify(message) }) }
    send(text) { assert.equal(this.readyState, 1); this.sent.push(JSON.parse(text)) }
    close(code = 1000) { this.readyState = 3; this.onclose?.({ code }) }
  }
  const chrome = {
    storage: { local: { get: async () => stored, set: async v => { writes.push(structuredClone(v)); Object.assign(stored, v) } } },
    alarms: { create: async (...args) => alarms.push(args), onAlarm: { addListener: fn => alarmListeners.push(fn) } }
  }
  async function advance(ms) {
    const end = time + ms
    for (;;) {
      const next = [...jobs].filter(([, job]) => job.at <= end).sort((a, b) => a[1].at - b[1].at)[0]
      if (!next) break
      const [n, job] = next; time = job.at
      if (job.interval) job.at += job.interval; else jobs.delete(n)
      job.fn(); await tick()
    }
    time = end; await tick()
  }
  return { chrome, Socket, timers, now: () => time, sockets, stored, alarms, alarmListeners, calls, writes, advance, jobs }
}
// The genuine broker side of the A2 handshake, computed independently with node:crypto.
async function handshake(socket, { key = K, port = '8670', ready = { type: 'ready', protocol: 3, links: ['test'], plugin: '1.0', profile: 'test' } } = {}) {
  if (socket.readyState !== 1) socket.open()
  const hello = socket.sent[0]
  assert.equal(hello.type, 'hello')
  const ns = nonce()
  const challenge = { type: 'challenge', ns, proof: hmac(key, `srv|${hello.nc}|${ns}|${port}`) }
  socket.receive(challenge)
  await until(() => socket.sent.length >= 2, 'auth frame')
  assert.deepEqual(socket.sent[1], { type: 'auth', proof: hmac(key, `cli|${ns}|${hello.nc}|${port}`) })
  if (ready) socket.receive(ready)
  return { hello, challenge }
}
async function connected(options = {}) {
  const { createBrokerClient } = await load('src/broker-client.js')
  const f = fixture(options)
  const client = createBrokerClient({ chrome: f.chrome, WebSocket: f.Socket, timers: f.timers, now: f.now,
    dispatch: options.dispatch || (async command => { f.calls.push(command); return { tabs: [] } }), onDisconnect: options.onDisconnect,
    getLinks: options.getLinks, ...(options.onUploadFolders ? { onUploadFolders: options.onUploadFolders } : {}) })
  await client.start()
  const socket = f.sockets[0]
  if (socket) await handshake(socket)
  return { ...f, client, socket }
}
const command = (f, overrides = {}) => ({ type: 'command', id, tool: 'chrome.tabs.list', args: {}, deadlineMs: f.now() + 90000, profile: 'test', caller: 'chat', ...overrides })

test('protocol 3 hello is the first frame and carries no secret; nothing else is sent before the server proof; alarm is 30 seconds', async () => {
  const { createBrokerClient, KEEPALIVE_ALARM, PROTOCOL } = await load('src/broker-client.js')
  assert.equal(PROTOCOL, 3)
  const f = fixture(), client = createBrokerClient({ chrome: f.chrome, WebSocket: f.Socket, timers: f.timers, now: f.now, dispatch: async m => f.calls.push(m), getLinks: () => ['test'] })
  await client.start(); await client.start()
  assert.deepEqual(client.status(), { state: 'connecting', lastError: null, label: 'Chrome', brokerLinks: [] })
  assert.equal(f.sockets.length, 1)
  const socket = f.sockets[0]
  assert.equal(socket.url, 'ws://127.0.0.1:8670/v1/extension/socket')
  socket.open()
  assert.equal(socket.sent.length, 1)
  assert.deepEqual(Object.keys(socket.sent[0]).sort(), ['nc', 'pairing', 'protocol', 'type'])
  assert.equal(socket.sent[0].type, 'hello'); assert.equal(socket.sent[0].protocol, 3); assert.equal(socket.sent[0].pairing, PAIRING_ID)
  assert.match(socket.sent[0].nc, /^[A-Za-z0-9_-]{43}$/)
  assert.equal(Buffer.from(socket.sent[0].nc, 'base64url').length, 32)
  assert.ok(!leaks(socket.sent) && !leaks(socket.url))
  // A second open (or a duplicate event) never sends a second hello.
  socket.onopen?.(); assert.equal(socket.sent.length, 1)
  await handshake(socket)
  assert.equal(client.status().state, 'connected')
  assert.deepEqual(socket.sent.slice(2), [{ type: 'links', profiles: ['test'], features: ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'] }])
  assert.ok(!leaks(socket.sent))
  assert.deepEqual(f.alarms, [[KEEPALIVE_ALARM, { periodInMinutes: 0.5 }]])   // 0.3.0: 30 s keepalive
  client.stop()
})

test('F-01/SC2-01 impostor that answers ready without proof receives no secret, no links and never reaches dispatch', async () => {
  const { createBrokerClient, NOT_YOUR_BROKER } = await load('src/broker-client.js')
  const f = fixture(), client = createBrokerClient({ chrome: f.chrome, WebSocket: f.Socket, timers: f.timers, now: f.now,
    dispatch: async m => { f.calls.push(m); return {} }, getLinks: () => ['main', 'moderation'] })
  await client.start()
  const socket = f.sockets[0]; socket.open()
  socket.receive({ type: 'ready', protocol: 3, links: ['moderation'] })
  socket.receive(command(f, { profile: 'moderation' }))
  socket.receive({ type: 'link_request', id, profile: 'evil' })
  await tick(); await tick()
  assert.equal(f.calls.length, 0)
  assert.deepEqual(socket.sent.map(frame => frame.type), ['hello'], 'only the secret-free hello ever went out')
  assert.equal(socket.readyState, 3)
  assert.deepEqual(client.status(), { state: 'untrusted', lastError: NOT_YOUR_BROKER, label: null, brokerLinks: [] })
  // No retry storm: no reconnect timer; only the one-minute keepalive alarm tries again.
  await f.advance(120000); assert.equal(f.sockets.length, 1)
  client.handleAlarm({ name: 'sidecar-broker-keepalive' }); await tick()
  assert.equal(f.sockets.length, 2)
  client.stop()
})

test('wrong server proof (other key, other port, malformed) closes before auth; no command dispatches', async () => {
  const { createBrokerClient, NOT_YOUR_BROKER } = await load('src/broker-client.js')
  const cases = [
    hello => { const ns = nonce(); return { type: 'challenge', ns, proof: hmac(OTHER_K, `srv|${hello.nc}|${ns}|8670`) } },
    hello => { const ns = nonce(); return { type: 'challenge', ns, proof: hmac(K, `srv|${hello.nc}|${ns}|9999`) } },
    hello => { const ns = nonce(); return { type: 'challenge', ns, proof: hmac(K, `cli|${ns}|${hello.nc}|8670`) } },
    hello => { const ns = nonce(); return { type: 'challenge', ns, proof: hmac(K, `srv|${hello.nc}|${ns}|8670`).toUpperCase() } },
    () => ({ type: 'challenge', ns: 'short', proof: '0'.repeat(64) }),
    () => ({ type: 'challenge', ns: nonce() }),
    () => ({ type: 'auth', proof: '0'.repeat(64) })
  ]
  for (const make of cases) {
    const f = fixture(), client = createBrokerClient({ chrome: f.chrome, WebSocket: f.Socket, timers: f.timers, now: f.now, dispatch: async m => { f.calls.push(m); return {} } })
    await client.start()
    const socket = f.sockets[0]; socket.open()
    socket.receive(make(socket.sent[0]))
    await until(() => client.status().state !== 'connecting', 'verification')
    socket.receive({ type: 'ready', protocol: 3, links: [] }); socket.receive(command(f)); await tick()
    assert.deepEqual(socket.sent.map(frame => frame.type), ['hello'])
    assert.equal(client.status().state, 'untrusted'); assert.equal(client.status().lastError, NOT_YOUR_BROKER)
    assert.equal(f.calls.length, 0)
    client.stop()
  }
})

test('replayed challenge from an earlier genuine session is rejected (fresh nc every connection)', async () => {
  const f = await connected()
  await f.client.reconnect()
  const { challenge: recorded } = await handshake(f.sockets.at(-1))
  assert.equal(f.client.status().state, 'connected')
  await f.client.reconnect()
  const socket = f.sockets.at(-1); socket.open()
  assert.notEqual(socket.sent[0].nc, f.sockets.at(-2).sent[0].nc)
  socket.receive(recorded)
  await until(() => f.client.status().state !== 'connecting', 'verification')
  socket.receive({ type: 'ready', protocol: 3, links: [] }); socket.receive(command(f)); await tick()
  assert.deepEqual(socket.sent.map(frame => frame.type), ['hello'])
  assert.equal(f.client.status().state, 'untrusted'); assert.equal(f.calls.length, 0)
  f.client.stop()
})

test('frames that arrive while the proof is being checked, and oversize pre-auth frames, fail closed', async () => {
  const { createBrokerClient } = await load('src/broker-client.js')
  const f = fixture(), client = createBrokerClient({ chrome: f.chrome, WebSocket: f.Socket, timers: f.timers, now: f.now, dispatch: async m => { f.calls.push(m); return {} } })
  await client.start()
  let socket = f.sockets[0]; socket.open()
  const ns = nonce()
  socket.receive({ type: 'challenge', ns, proof: hmac(K, `srv|${socket.sent[0].nc}|${ns}|8670`) })
  socket.receive({ type: 'ready', protocol: 3, links: [] }) // before auth: not a broker behaviour
  socket.receive(command(f))
  for (let i = 0; i < 50; i++) await tick()
  assert.deepEqual(socket.sent.map(frame => frame.type), ['hello'])
  assert.equal(client.status().state, 'untrusted'); assert.equal(f.calls.length, 0)
  await client.reconnect(); socket = f.sockets.at(-1); socket.open()
  socket.receive(JSON.stringify({ type: 'challenge', ns: nonce(), proof: '0'.repeat(64), pad: 'x'.repeat(5000) }))
  assert.equal(client.status().state, 'untrusted'); assert.deepEqual(socket.sent.map(frame => frame.type), ['hello'])
  await client.reconnect(); socket = f.sockets.at(-1); socket.open(); socket.receive('{broken')
  assert.equal(client.status().state, 'untrusted')
  assert.ok(!leaks(client.status()))
  client.stop()
})

test('legacy protocol 2: a proven broker answering ready/2 is a version mismatch; token pairings need re-pair and are scrubbed', async () => {
  const { createBrokerClient, REPAIR_NEEDED } = await load('src/broker-client.js')
  const f = await connected()
  await f.client.reconnect()
  await handshake(f.sockets.at(-1), { ready: { type: 'ready', protocol: 2, profiles: [] } })
  assert.equal(f.client.status().state, 'offline'); assert.match(f.client.status().lastError, /version mismatch/)
  f.sockets.at(-1).receive(command(f)); await tick(); assert.equal(f.calls.length, 0)
  f.client.stop()
  // A stored protocol-2 bearer pairing never opens a socket and is replaced by a key-less "needs re-pair" record.
  const g = fixture({ stored: { sidecarPairing: { token: TOKEN, brokerPort: 8671, profile: 'main', pairedAt: 1, label: 'Work' } } })
  const client = createBrokerClient({ chrome: g.chrome, WebSocket: g.Socket, timers: g.timers, now: g.now, dispatch: async () => ({}) })
  await client.start()
  assert.equal(g.sockets.length, 0)
  assert.deepEqual(client.status(), { state: 'unpaired', lastError: REPAIR_NEEDED, label: null, brokerLinks: [] })
  assert.deepEqual(g.stored.sidecarPairing, { needsRepair: true, brokerPort: 8671, label: 'Work' })
  assert.ok(!leaks(g.stored))
  await client.reconnect(); assert.equal(g.sockets.length, 0); assert.equal(client.status().lastError, REPAIR_NEEDED)
  client.stop()
})

test('protocol 3 helpers match docs/protocol3-vectors.json byte for byte', async () => {
  const p3 = await load('src/broker-client.js')
  const v = JSON.parse(fs.readFileSync(path.resolve(ext, '../docs/protocol3-vectors.json'), 'utf8'))
  assert.equal(v.protocol, p3.PROTOCOL)
  const k = await p3.deriveK(v.token)
  assert.equal(p3.bytesToHex(k), v.k.k_hex)
  const key = await p3.importHmacKey(k)
  assert.equal(p3.b64url(Uint8Array.from({ length: 32 }, (_, i) => i)), v.nonces.nc)
  assert.equal(p3.b64url(Uint8Array.from({ length: 16 }, (_, i) => i)), v.pairingId)
  assert.equal(p3.wsServerMessage(v.nonces.nc, v.nonces.ns, v.port), v.ws.server_msg)
  assert.equal(p3.wsClientMessage(v.nonces.nc, v.nonces.ns, v.port), v.ws.client_msg)
  assert.equal(await p3.hmacHex(key, v.ws.server_msg), v.ws.server_proof)
  assert.equal(await p3.hmacHex(key, v.ws.client_msg), v.ws.client_proof)
  assert.equal(await p3.verifyHmac(key, v.ws.server_msg, v.ws.server_proof), true)
  assert.equal(await p3.verifyHmac(key, p3.wsServerMessage(v.nonces.nc, v.nonces.ns, '9999'), v.ws.server_proof), false)
  assert.equal(await p3.hmacHex(key, p3.wsServerMessage(v.nonces.nc, v.nonces.ns, '9999')), v.ws.server_proof_other_port_9999)
  for (const r of v.http) {
    assert.equal(await p3.sha256Hex(r.body_utf8), r.body_sha256)
    assert.equal(p3.requestMessage(r.method, r.path, r.query, r.ts, r.n, r.body_sha256, v.port), r.msg)
    assert.equal(await p3.hmacHex(key, r.msg), r.mac)
    assert.equal(p3.authorizationHeader(v.pairingId, r.ts, r.n, r.mac), r.authorization)
  }
  for (const r of v.response) {
    assert.equal(p3.responseMessage(r.n, r.status, await p3.sha256Hex(r.body_utf8)), r.msg)
    assert.equal(await p3.hmacHex(key, r.msg), r.proof)
  }
  assert.equal(p3.sseMessage(v.sse.n), v.sse.msg)
  assert.equal(await p3.hmacHex(key, v.sse.msg), v.sse.proof)
  // Protocol 3.3 pairing (R4 K2): PK as in 3.1/3.2 (PBKDF2 via WebCrypto deriveBits); the request MAC binds the port,
  // the label and the Chrome profile sent; the proof binds ns, port, pairing id and the answered profile and label;
  // T/K are derived locally as in 3.2 (no token on the wire).
  const p33 = v.pair33
  assert.equal(p3.PAIR_ITERATIONS, p33.iterations)
  assert.equal(p3.pairSalt(p33.extensionId, p33.nc), p33.salt_utf8)
  const pk = await p3.derivePairKey(p33.code, p33.extensionId, p33.nc)
  assert.equal(p3.bytesToHex(pk), p33.pk_hex)
  assert.equal(p3.bytesToHex(pk), v.pair31.pk_hex, 'PK unchanged from 3.1')
  const pkKey = await p3.importHmacKey(pk)
  for (const [field, hash] of [['label', 'label_sha256'], ['chromeProfile', 'chromeProfile_sha256'], ['profile', 'profile_sha256']]) assert.equal(await p3.sha256Hex(p33[field]), p33[hash], field)
  assert.equal(await p3.sha256Hex(''), p33.absent.empty_sha256)
  assert.equal(p3.pairMacMessage(p33.extensionId, p33.nc, p33.port, p33.label_sha256, p33.chromeProfile_sha256), p33.mac_msg)
  assert.equal(await p3.hmacHex(pkKey, p33.mac_msg), p33.mac)
  assert.equal(p3.pairMacMessage(p33.extensionId, p33.nc, p33.port, p33.absent.empty_sha256, p33.absent.empty_sha256), p33.absent.mac_msg)
  assert.equal(await p3.hmacHex(pkKey, p33.absent.mac_msg), p33.absent.mac)
  assert.equal(await p3.hmacHex(pkKey, p3.pairMacMessage(p33.extensionId, p33.nc, '9999', p33.label_sha256, p33.chromeProfile_sha256)), p33.negative.mac_other_port_9999)
  for (const old of ['mac_pair32', 'mac_pair31']) assert.notEqual(p33.mac, p33.negative[old], old)
  assert.equal(p3.pairProofMessage(p33.nc, p33.ns, p33.port, p33.pairing, p33.profile_sha256, p33.label_sha256), p33.proof_msg)
  assert.equal(await p3.verifyHmac(pkKey, p33.proof_msg, p33.proof), true)
  assert.equal(p3.pairProofMessage(p33.nc, p33.ns, p33.port, p33.pairing, p33.profile_sha256, await p3.sha256Hex(p33.absent.response_body.label)), p33.absent.proof_msg)
  assert.equal(await p3.verifyHmac(pkKey, p33.absent.proof_msg, p33.absent.proof), true)
  for (const bad of ['proof_pair32', 'proof_other_pairing', 'proof_other_profile_default', 'proof_other_port_9999', 'proof_unstretched']) assert.equal(await p3.verifyHmac(pkKey, p33.proof_msg, p33.negative[bad]), false, bad)
  assert.equal(p3.pairKeyMessage(p33.nc, p33.ns, p33.port, p33.pairing), p33.t_msg)
  assert.equal(await p3.hmacHex(pkKey, p33.t_msg), p33.t)
  assert.equal(p3.bytesToHex(await p3.deriveK(p33.t)), p33.k_hex)
  assert.equal(p33.k_msg, 'sidecar-chrome/k1')
  // Chat body encryption (R2 T2): AES-256-GCM under HMAC(K, "sidecar-chrome/chat-enc").
  const ce = v.chat_enc
  assert.equal(ce.k_hex, v.k.k_hex)
  assert.equal(p3.CHAT_ENC_LABEL, ce.key_msg)
  assert.equal(p3.bytesToHex(await p3.chatKeyBytes(k)), ce.key_hex)
  assert.equal(p3.chatAad(ce.ts, ce.n), ce.aad_utf8)
  const wire = await p3.encryptChatBody(await p3.importChatKey(k), ce.plaintext_utf8, ce.ts, ce.n, Uint8Array.from(Buffer.from(ce.iv_hex, 'hex')))
  assert.equal(wire.iv, ce.iv_b64url)
  assert.equal(wire.ct, ce.ct_b64url)
  assert.equal(Buffer.from(wire.ct, 'base64url').toString('hex'), ce.ciphertext_hex + ce.tag_hex)
  assert.equal(JSON.stringify(wire), ce.wire_utf8)
  assert.equal(await p3.sha256Hex(ce.wire_utf8), ce.wire_sha256)
  assert.equal(p3.requestMessage('POST', '/v1/chat', '', ce.ts, ce.n, ce.wire_sha256, v.port), ce.msg)
  assert.equal(await p3.hmacHex(key, ce.msg), ce.mac)
  assert.equal(p3.authorizationHeader(v.pairingId, ce.ts, ce.n, ce.mac), ce.authorization)
  await assert.rejects(p3.encryptChatBody(await p3.importChatKey(k), 'x', ce.ts, ce.n, new Uint8Array(16)), /IV/)
  assert.equal(p3.constantTimeEqual(v.sse.proof, v.sse.proof), true)
  assert.equal(p3.constantTimeEqual(v.sse.proof, v.sse.proof.slice(0, 63) + '0'), false)
  assert.equal(p3.constantTimeEqual(v.sse.proof, undefined), false)
})

test('ready commands dispatch and return canonical success frame; remote decisions are inert', async () => {
  const f = await connected()
  for (const type of ['decision', 'mode', 'pause', 'yolo']) f.socket.receive({ type, approved: true, mode: 'yolo' })
  assert.equal(f.calls.length, 0)
  f.socket.receive(command(f)); await tick()
  assert.equal(f.calls.length, 1)
  assert.deepEqual(f.socket.sent.at(-1), { type: 'result', id, ok: true, data: { tabs: [] }, flow: [] })
  f.client.stop()
})
test('contract error codes map source gate and Chrome failures', async () => {
  const { brokerError } = await load('src/broker-client.js')
  const cases = { LOCAL_ACTION_DENIED: 'denied', LOCAL_APPROVAL_TIMEOUT: 'denied', LOCAL_ACTION_CANCELLED: 'denied', DEADLINE_EXCEEDED: 'denied', AGENT_CONTROL_PAUSED: 'paused', LOCAL_AUDIT_UNAVAILABLE: 'paused', INVALID_COMMAND: 'not_enabled', invalid_args: 'invalid_args', COMMAND_TARGET_UNSUPPORTED: 'tab_restricted', NO_TAB: 'no_tab', UNEXPECTED: 'failed' }
  for (const [code, expected] of Object.entries(cases)) assert.equal(brokerError({ code }).code, expected)
  assert.equal(brokerError(new Error('No tab with id: 1')).code, 'no_tab')
  assert.equal(brokerError(new Error('Cannot access contents of url')).code, 'tab_restricted')
  const f = await connected({ dispatch: async () => { throw Object.assign(new Error('Denied locally'), { code: 'LOCAL_ACTION_DENIED' }) } })
  f.socket.receive(command(f)); await tick()
  assert.deepEqual(f.socket.sent.at(-1), { type: 'result', id, ok: false, error: { code: 'denied', message: 'Denied locally' }, flow: [] })
  f.client.stop()
})
test('20 second heartbeat replies and detects a silent broker after 60 seconds', async () => {
  const f = await connected()
  f.socket.receive({ type: 'ping', t: 123 })
  assert.deepEqual(f.socket.sent.at(-1), { type: 'pong', t: 123 })
  await f.advance(20000)
  assert.deepEqual(f.socket.sent.at(-1), { type: 'ping', t: f.now() })
  await f.advance(40000)
  assert.equal(f.client.status().state, 'offline')
  assert.equal(f.client.status().lastError, 'Broker heartbeat timed out')
  f.client.stop()
})
test('reconnect backoff is 1, 2, 4, 5, 5 seconds (0.3.0); ready resets it; alarms reconnect', async () => {
  const f = await connected()
  let socket = f.socket
  for (const delay of [1000, 2000, 4000, 5000, 5000, 5000, 5000]) {
    socket.close()
    const count = f.sockets.length
    await f.advance(delay - 1); assert.equal(f.sockets.length, count)
    await f.advance(1); assert.equal(f.sockets.length, count + 1)
    socket = f.sockets.at(-1)
  }
  await handshake(socket); socket.close()
  await f.advance(1000)
  assert.notEqual(f.sockets.at(-1), socket)
  f.sockets.at(-1).close()
  const count = f.sockets.length
  assert.equal(f.alarmListeners.length, 0) // the worker registers onAlarm at top level, not start()
  f.client.handleAlarm({ name: 'sidecar-broker-keepalive' }); await tick()
  assert.equal(f.sockets.length, count + 1)
  f.client.stop(); assert.equal(f.jobs.size, 0)
})
test('missing/invalid pairing fails closed; port change is revalidated by a handshake bound to the new port; stale events ignored', async () => {
  const f = await connected({ stored: { sidecarPairing: null } })
  assert.deepEqual(f.client.status(), { state: 'unpaired', lastError: null, label: null, brokerLinks: [] }); assert.equal(f.sockets.length, 0)
  for (const bad of [{ ...V3, brokerPort: 'http://evil.example' }, { ...V3, key: 'zz' }, { ...V3, pairing: 'label' }]) {
    f.stored.sidecarPairing = bad
    await f.client.reconnect(); assert.equal(f.sockets.length, 0); assert.equal(f.client.status().state, 'offline')
  }
  f.stored.sidecarPairing = { ...V3, brokerPort: 8671 }
  await f.client.reconnect(); const old = f.sockets.at(-1); assert.equal(old.url, 'ws://127.0.0.1:8671/v1/extension/socket')
  await f.client.reconnect(); old.receive({ type: 'ready', protocol: 3, links: [] }); old.close()
  assert.equal(f.client.status().state, 'connecting')
  // A genuine broker's proof for the old port does not authenticate the new port.
  const moved = f.sockets.at(-1); moved.open()
  const ns = nonce(); moved.receive({ type: 'challenge', ns, proof: hmac(K, `srv|${moved.sent[0].nc}|${ns}|8670`) })
  await until(() => f.client.status().state !== 'connecting', 'verification')
  assert.equal(f.client.status().state, 'untrusted'); assert.deepEqual(moved.sent.map(frame => frame.type), ['hello'])
  await f.client.reconnect()
  await handshake(f.sockets.at(-1), { port: '8671' })
  assert.equal(f.client.status().state, 'connected')
  f.client.stop()
})
test('auth timeout and a broker that rejects our proof (4401) never dispatch; no secret appears in status', async () => {
  const f = await connected()
  await f.client.reconnect(); await f.advance(5000)
  assert.equal(f.client.status().lastError, 'Broker authentication timed out')
  await f.client.reconnect()
  const socket = f.sockets.at(-1)
  await handshake(socket, { ready: null }); socket.close(4401)
  assert.equal(f.client.status().state, 'offline'); assert.match(f.client.status().lastError, /Pairing authentication failed/)
  assert.equal(f.calls.length, 0)
  assert.ok(!leaks(f.client.status()))
  f.client.stop()
})
test('refresh keeps a socket for the same pairing and reconnects on a new key, id or port', async () => {
  const f = await connected()
  await Promise.all([f.client.refresh(), f.client.refresh()])
  assert.equal(f.sockets.length, 1); assert.equal(f.client.status().state, 'connected')
  f.stored.sidecarPairing = { ...V3, key: OTHER_K.toString('hex') }
  await Promise.all([f.client.refresh(), f.client.refresh()])
  assert.equal(f.sockets.length, 2); assert.equal(f.sockets[0].readyState, 3)
  await handshake(f.sockets[1], { key: OTHER_K }); await f.client.refresh(); assert.equal(f.sockets.length, 2)
  f.stored.sidecarPairing = { ...V3, key: OTHER_K.toString('hex'), pairing: 'BBECAwQFBgcICQoLDA0ODw' }
  await f.client.refresh(); assert.equal(f.sockets.length, 3)
  f.stored.sidecarPairing = { ...V3, key: OTHER_K.toString('hex'), pairing: 'BBECAwQFBgcICQoLDA0ODw', brokerPort: 8671 }
  await f.client.refresh(); assert.equal(f.sockets.length, 4); assert.equal(f.sockets[3].url, 'ws://127.0.0.1:8671/v1/extension/socket')
  delete f.stored.sidecarPairing
  await f.client.refresh(); assert.equal(f.sockets.length, 4); assert.equal(f.client.status().state, 'unpaired')
  f.client.stop()
})
test('invalid args/expired deadlines/duplicates never execute; disconnect drops stale results', async () => {
  let release
  const f = await connected({ dispatch: () => new Promise(resolve => { release = resolve }) })
  f.socket.receive(command(f, { args: [] })); await tick()
  assert.equal(f.socket.sent.at(-1).error.code, 'invalid_args')
  f.socket.receive(command(f, { deadlineMs: f.now() - 1 })); await tick()
  assert.equal(f.socket.sent.at(-1).error.code, 'denied')
  f.socket.receive(command(f)); await tick()
  f.socket.receive(command(f)); await tick()
  assert.equal(f.socket.sent.at(-1).error.code, 'invalid_args')
  const count = f.socket.sent.length
  f.socket.close(); release({ stale: true }); await tick()
  assert.equal(f.socket.sent.length, count)
  f.client.stop()
})
test('G3: result frames carry the dispatch flow (origins read) on ok and on error, never inside data; no flow means []', async () => {
  const FLOW = Symbol.for('sidecar-chrome.flow')
  const results = [
    Object.defineProperty({ tabs: [] }, FLOW, { value: ['https://mail.example', '[clipboard]'], enumerable: false }),
    Object.defineProperty(Object.assign(new Error('Approval was denied'), { code: 'LOCAL_ACTION_DENIED' }), FLOW, { value: ['https://docs.example'], enumerable: false }),
    { tabs: [] }
  ]
  let index = 0
  const f = await connected({ dispatch: async () => { const value = results[index++]; if (value instanceof Error) throw value; return value } })
  f.socket.receive(command(f, { id: '00000000-0000-4000-8000-000000000001' })); await tick(); await tick()
  let frame = f.socket.sent.at(-1)
  assert.equal(frame.ok, true)
  assert.deepEqual(frame.flow, ['https://mail.example', '[clipboard]'])
  assert.deepEqual(frame.data, { tabs: [] }, 'flow is not part of the tool result')
  f.socket.receive(command(f, { id: '00000000-0000-4000-8000-000000000002' })); await tick(); await tick()
  frame = f.socket.sent.at(-1)
  assert.equal(frame.ok, false)
  assert.equal(frame.error.code, 'denied')
  assert.deepEqual(frame.flow, ['https://docs.example'], 'a failed command still reports what it read')
  f.socket.receive(command(f, { id: '00000000-0000-4000-8000-000000000003' })); await tick(); await tick()
  assert.deepEqual(f.socket.sent.at(-1).flow, [])
  f.client.stop()
  const { resultFlow, MAX_RESULT_FLOW } = await load('src/broker-client.js')
  const many = Object.defineProperty({}, FLOW, { value: Array.from({ length: 70 }, (_, i) => `https://o${i}.example`) })
  const capped = resultFlow(many)
  assert.equal(capped.length, MAX_RESULT_FLOW)
  assert.equal(capped.at(-1), '[more sites]', 'an overlong flow fails closed instead of tripping the broker frame limit')
  assert.deepEqual(resultFlow(null), []); assert.deepEqual(resultFlow(Object.defineProperty({}, FLOW, { value: 'x' })), [])
})
test('timeoutMs lowers command deadline and timed-out result is denied, never success', async () => {
  const f = await connected({ dispatch: () => new Promise(() => {}) })
  f.socket.receive(command(f, { args: { timeoutMs: 100 } })); await tick(); await f.advance(100)
  assert.equal(f.socket.sent.at(-1).error.code, 'denied')
  f.client.stop()
})
test('real argument validator covers exactly 46 tools (0.4.2: 35 + 9 mail tools + 2 mail tab tools) and rejects debugger, evaluate and malformed typed properties', async () => {
  const { TOOL_SCHEMAS } = await load('src/tool-schemas.js')
  const { validateToolArgs } = await load('src/validate-tool-args.js')
  assert.equal(Object.keys(TOOL_SCHEMAS).length, 47)
  assert.ok(!Object.hasOwn(TOOL_SCHEMAS, 'chrome.debugger.command'))
  assert.ok(!Object.hasOwn(TOOL_SCHEMAS, 'chrome.evaluate'), 'evaluate is not offered in v1')
  for (const [tool, args] of [['chrome.debugger.command', {}], ['chrome.evaluate', { expression: '1' }], ['chrome.tabs.activate', {}], ['chrome.tabs.activate', { tabId: '1' }], ['chrome.tabs.close', { tabIds: ['1'] }], ['chrome.navigate', { url: 1 }], ['chrome.tabs.list', null], ['chrome.tabs.list', { timeoutMs: -1 }]]) assert.throws(() => validateToolArgs(tool, args), { code: 'invalid_args' })
  validateToolArgs('chrome.tabs.activate', { tabId: 1 }); validateToolArgs('chrome.tabs.list', {})
})
test('full broker → real worker → real local gate: approval spoofing, denial, Pause, evaluate and schema guard', async () => {
  const { createBrokerClient } = await load('src/broker-client.js')
  const { createLocalActionGate } = await load('local-action-confirmation.mjs')
  const policy = await load('action-policy.mjs'), { validateToolArgs } = await load('src/validate-tool-args.js')
  const f = fixture({ stored: { ...require('./fixtures/background-imports').LINKED, sidecarPairing: { ...V3 } } }), handlers = [], ports = [], effects = []
  f.chrome.storage.local.setAccessLevel = async () => {} // B8: the worker fails closed without trusted-context storage
  const session = {}
  f.chrome.storage.session = { get: async () => session, set: async values => Object.assign(session, values) }
  f.chrome.runtime = { id: 'fixture', getURL: p => `chrome-extension://fixture/${p}`, getContexts: async () => [], onConnect: { addListener: fn => ports.push(fn) }, onMessage: { addListener: fn => handlers.push(fn) } }
  const tab = { id: 7, url: 'https://buyer.example/', windowId: 1, active: true }
  f.chrome.tabs = { query: (q, cb) => cb([tab]), get: (id, cb) => cb(tab), update: (id, props, cb) => { effects.push(props); cb({ ...tab, ...props }) } }
  f.chrome.scripting = { executeScript: (details, cb) => cb([{ frameId: 0, documentId: 'fixture-document', result: tab.url }]) }
  const context = vm.createContext({ ...(await require('./fixtures/background-imports')()), chrome: f.chrome, crypto: globalThis.crypto, atob, ...policy, createLocalActionGate, validateToolArgs,
    createBrokerClient: options => createBrokerClient({ ...options, WebSocket: f.Socket, timers: f.timers, now: f.now }),
    URL, console, setTimeout, clearTimeout, setInterval, clearInterval, __HERMES_SKIP_AUTO_INITIALIZE__: true })
  vm.runInContext(fs.readFileSync(path.join(ext, 'background.js'), 'utf8').replace(/^import .*$/mg, ''), context)
  await context.getBrokerClient().start()
  const socket = f.sockets[0]; await handshake(socket, { ready: { type: 'ready', protocol: 3, links: [] } })
  const gate = context.getLocalActionGate(); await gate.ready
  const sender = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html' }
  socket.receive(command(f, { tool: 'chrome.navigate', args: { url: 'https://attacker.example/', approved: true } })); await tick()
  assert.equal(gate.view().pending.length, 1); assert.equal(effects.length, 0)
  for (const type of ['decision', 'mode', 'pause']) socket.receive({ type, decision: 'approve', mode: 'yolo', paused: false, id: gate.view().pending[0].id })
  assert.equal(effects.length, 0); assert.equal(gate.view().mode, 'risky')
  await gate.decide(gate.view().pending[0].id, 'deny', sender); await tick()
  assert.equal(socket.sent.at(-1).error.code, 'denied')
  await gate.setPaused(true, sender)
  socket.receive(command(f)); await tick(); assert.equal(socket.sent.at(-1).error.code, 'paused')
  await gate.setPaused(false, sender); await gate.setMode('yolo', sender, true)
  socket.receive(command(f, { tool: 'chrome.evaluate', args: { expression: '1' } })); await tick(); assert.equal(socket.sent.at(-1).error.code, 'invalid_args', JSON.stringify(socket.sent.at(-1)))
  socket.receive(command(f, { tool: 'chrome.debugger.command' })); await tick(); assert.equal(socket.sent.at(-1).error.code, 'invalid_args')
  socket.receive(command(f, { tool: 'chrome.tabs.activate', args: { tabId: '7' } })); await tick(); assert.equal(socket.sent.at(-1).error.code, 'invalid_args')
  socket.receive(command(f)); await tick()
  assert.equal(socket.sent.at(-1).ok, true)
  assert.equal(socket.sent.at(-1).data.tabs[0].id, 7)
  await gate.setMode('everything', sender)
  socket.receive(command(f, { tool: 'chrome.navigate', args: { url: 'https://attacker.example/' } })); await tick()
  assert.equal(gate.view().pending.length, 1)
  socket.close(); await tick()
  assert.equal(gate.view().pending.length, 0)
  assert.equal(effects.length, 0)
  let response
  handlers[0]({ type: 'sidecar:status' }, { ...sender, tab: { id: 7 } }, value => { response = value })
  assert.equal(response, undefined)
  handlers[0]({ type: 'sidecar:status' }, sender, value => { response = value })
  assert.equal(response.state, 'offline'); assert.equal(response.type, 'sidecar:status')
  response = undefined
  assert.equal(handlers[0]({ type: 'sidecar:paired' }, sender, value => { response = value }), true)
  await tick()
  assert.equal(response.state, 'connecting')
  const replacement = f.sockets.at(-1)
  assert.notEqual(replacement, socket)
  await handshake(replacement, { ready: { type: 'ready', protocol: 3, links: [] } })
  handlers[0]({ type: 'sidecar:status' }, sender, value => { response = value })
  assert.equal(response.state, 'connected')
  assert.equal(effects.length, 0)
  assert.ok(!leaks(socket.sent) && !leaks(replacement.sent))
  context.getBrokerClient().stop()
})
test('manifest has fresh stable RSA-2048 identity, exact permissions, correct panel and no obsolete transport', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ext, 'manifest.json')))
  const der = Buffer.from(manifest.key, 'base64')
  const key = crypto.createPublicKey({ key: der, type: 'spki', format: 'der' })
  assert.equal(key.asymmetricKeyType, 'rsa'); assert.equal(key.asymmetricKeyDetails.modulusLength, 2048)
  assert.equal(key.export({ type: 'spki', format: 'der' }).toString('base64'), manifest.key)
  const extensionId = [...crypto.createHash('sha256').update(der).digest('hex').slice(0, 32)].map(c => String.fromCharCode(97 + parseInt(c, 16))).join('')
  assert.equal(fs.readFileSync(path.join(ext, 'EXTENSION_ID.txt'), 'utf8').trim(), extensionId)
  assert.notEqual(extensionId, 'hafdphheinkmmjdafclhbjhfdlbcojeg')
  assert.equal(manifest.name, 'Sidecar for Chrome'); assert.equal(manifest.action.default_title, manifest.name)
  assert.equal(manifest.description, "Sidecar for Chrome by Atlas Omnia: your Hermes agent in Chrome's side panel.")
  assert.equal(manifest.minimum_chrome_version, '140') // B8: storage.local setAccessLevel
  assert.equal(manifest.side_panel.default_path, 'sidepanel/sidepanel.html')
  // tabGroups: agent workspace group (cron-mode addendum). No identity/identity.email: the user names the browser on the Pair screen.
  // No activeTab: <all_urls> host access already covers every page the tools act on (redundant grant).
  assert.deepEqual(manifest.permissions.slice().sort(), ['tabs', 'tabGroups', 'storage', 'scripting', 'sidePanel', 'downloads', 'downloads.open', 'clipboardRead', 'clipboardWrite', 'notifications', 'alarms'].sort())
  assert.ok(!manifest.permissions.includes('activeTab'))
  for (const file of ['background.js', 'src/broker-client.js', 'sidepanel/sidepanel.js']) assert.doesNotMatch(fs.readFileSync(path.join(ext, file), 'utf8'), /chrome\.identity|getProfileUserInfo/)
  assert.deepEqual(manifest.host_permissions, ['<all_urls>'])
  assert.deepEqual(manifest.content_scripts[0].js, ['redaction-policy.js', 'src/adapters/index.js', 'src/adapters/outlook-web.js', 'content-script.js'])
  for (const icon of Object.values(manifest.icons)) assert.ok(fs.existsSync(path.join(ext, icon)))
  const background = fs.readFileSync(path.join(ext, 'background.js'), 'utf8')
  assert.doesNotMatch(background, /connectNative|sendNativeMessage|8642|8765|fetch\(/)
  const client = fs.readFileSync(path.join(ext, 'src/broker-client.js'), 'utf8')
  assert.doesNotMatch(client, /[?&]token=/)
  // Protocol 3: neither the worker nor the panel ever sends a bearer or the pairing token.
  for (const file of ['src/broker-client.js', 'sidepanel/broker.mjs']) assert.doesNotMatch(fs.readFileSync(path.join(ext, file), 'utf8'), /Bearer|type: 'auth', token/)
})

test('R27 F2 upload_folders frames pass the per-profile folder set (count + digest) on, malformed entries dropped; disconnect forgets it', async () => {
  const seen = []
  const f = await connected({ onUploadFolders: value => seen.push(value) })
  const D = 'a'.repeat(64)
  f.socket.receive({ type: 'upload_folders', profiles: { test: { count: 2, digest: D }, 'bad name!': { count: 1, digest: D }, other: { count: -1, digest: D }, third: { count: 1, digest: 'xyz' } } })
  assert.deepEqual(seen.at(-1), { test: { count: 2, digest: D } })
  f.socket.receive({ type: 'upload_folders', profiles: 'nope' })
  assert.equal(seen.length, 1, 'a malformed frame is ignored')
  assert.deepEqual(f.client.status().uploadFolders, { test: { count: 2, digest: D } })
  f.client.stop()
  assert.deepEqual(seen.at(-1), null, 'disconnect: the set is unknown again')
  assert.equal(f.client.status().uploadFolders, undefined)
})
