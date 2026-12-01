// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Hardening: trusted-only storage, top-level MV3 listeners, coalesced pairing reconnects,
// panel-as-tab pairing, clearer gate codes. Node-only; no browser or broker is contacted.
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const { pathToFileURL } = require('node:url')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const tick = () => new Promise(resolve => setImmediate(resolve))
const backgroundSource = () => fs.readFileSync(path.join(ext, 'background.js'), 'utf8').replace(/^import .*$/mg, '')
const p3 = require('./fixtures/protocol3')
const TOKEN_A = 'A'.repeat(43), TOKEN_B = 'B'.repeat(43)
const PAIRING_A = 'AAAAAAAAAAAAAAAAAAAAAA', PAIRING_B = 'BBBBBBBBBBBBBBBBBBBBBB'
const PANEL = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html' }

function listeners() {
  const registered = { onMessage: [], onConnect: [], onStartup: [], onInstalled: [], onChanged: [], onAlarm: [], onClicked: [] }
  const event = name => ({ addListener: fn => registered[name].push(fn) })
  return { registered, event }
}
async function policyStubs() {
  return require('./fixtures/background-imports')()
}
function baseChrome(event, storageLocal) {
  return {
    runtime: { id: 'fixture', getURL: p => `chrome-extension://fixture/${p}`, getContexts: async () => [], lastError: null,
      onMessage: event('onMessage'), onConnect: event('onConnect'), onStartup: event('onStartup'), onInstalled: event('onInstalled') },
    storage: { local: storageLocal, onChanged: event('onChanged') },
    alarms: { create: async () => {}, onAlarm: event('onAlarm') },
    notifications: { onClicked: event('onClicked') }
  }
}

test('worker restricts storage.local to trusted contexts and registers every wake-up listener synchronously at load', async () => {
  const { registered, event } = listeners()
  const accessCalls = [], clientCalls = []
  const local = { get: async () => ({}), set: async () => {}, setAccessLevel: async options => { accessCalls.push(options) } }
  const chrome = baseChrome(event, local)
  const client = { start: async () => {}, refresh: async () => clientCalls.push('refresh'), reconnect: async () => clientCalls.push('reconnect'),
    handleAlarm: alarm => clientCalls.push(['alarm', alarm.name]), stop() {}, status: () => ({ state: 'offline', lastError: null }) }
  const context = vm.createContext({ ...(await policyStubs()), createBrokerClient: () => client, chrome, URL, console,
    setTimeout, clearTimeout, setInterval, clearInterval, __HERMES_SKIP_AUTO_INITIALIZE__: true })
  vm.runInContext(backgroundSource(), context)
  // Synchronous: before any await or initialize().
  assert.equal(JSON.stringify(accessCalls), JSON.stringify([{ accessLevel: 'TRUSTED_CONTEXTS' }])) // vm realm objects
  for (const name of ['onMessage', 'onConnect', 'onStartup', 'onInstalled', 'onChanged', 'onAlarm']) assert.equal(registered[name].length, 1, name)
  await vm.runInContext('storageRestricted', context)
  assert.equal(vm.runInContext('storageAccessLevel', context), 'trusted')
  registered.onAlarm[0]({ name: 'sidecar-broker-keepalive' }); await tick()
  assert.deepEqual(clientCalls, [['alarm', 'sidecar-broker-keepalive']])
  registered.onChanged[0]({ sidecarPairing: { newValue: {} } }, 'local')
  registered.onChanged[0]({ sidecarPairing: { newValue: {} } }, 'sync')
  await p3.until(() => clientCalls.length > 1, 'refresh')
  assert.deepEqual(clientCalls.slice(1), ['refresh'])
})

// SECURITY-DECISIONS-R1 B8 (was: "still starts the worker"): fail closed, never connect to the broker.
test('older Chrome without local setAccessLevel (rejects or missing) never connects to the broker', async () => {
  for (const setAccessLevel of [async () => { throw new Error('This StorageArea does not support setAccessLevel') }, undefined]) {
    const { registered, event } = listeners()
    const local = { get: async () => ({}), set: async () => {}, ...(setAccessLevel ? { setAccessLevel } : {}) }
    let started = 0
    const client = { start: async () => { started++ }, refresh: async () => {}, reconnect: async () => {}, handleAlarm() {}, stop() {}, status: () => ({ state: 'offline', lastError: null }) }
    const chrome = { ...baseChrome(event, local), sidePanel: { setPanelBehavior: async () => {} } }
    const context = vm.createContext({ ...(await policyStubs()), createBrokerClient: () => client, chrome, URL, console,
      setTimeout, clearTimeout, setInterval, clearInterval, __HERMES_SKIP_AUTO_INITIALIZE__: true })
    vm.runInContext(backgroundSource(), context)
    assert.equal(await vm.runInContext('storageRestricted', context), false)
    assert.equal(vm.runInContext('storageAccessLevel', context), 'failed')
    await context.initialize()
    assert.equal(started, 0)
    assert.equal(registered.onAlarm.length, 1)
  }
})

test('content scripts never touch extension storage, so TRUSTED_CONTEXTS cannot break them', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ext, 'manifest.json')))
  const scripts = manifest.content_scripts.flatMap(entry => entry.js)
  assert.deepEqual(scripts, ['redaction-policy.js', 'src/adapters/index.js', 'src/adapters/outlook-web.js', 'content-script.js'])
  for (const file of scripts) assert.doesNotMatch(fs.readFileSync(path.join(ext, file), 'utf8'), /chrome\s*\.\s*storage|browser\s*\.\s*storage|\bstorage\s*\.\s*(local|sync|session)/, file)
})

function brokerFixture(stored) {
  const sockets = []
  class Socket {
    constructor(url) { this.url = url; this.readyState = 0; this.sent = []; sockets.push(this) }
    open() { this.readyState = 1; this.onopen?.() }
    receive(message) { this.onmessage?.({ data: JSON.stringify(message) }) }
    send(text) { this.sent.push(JSON.parse(text)) }
    close(code = 1000) { this.readyState = 3; this.onclose?.({ code }) }
  }
  const jobs = new Map(); let n = 0
  const timers = { setTimeout(fn) { jobs.set(++n, fn); return n }, clearTimeout(id) { jobs.delete(id) }, setInterval() { return ++n }, clearInterval() {} }
  const local = { get: async () => ({ ...stored }), set: async value => Object.assign(stored, value) }
  return { sockets, Socket, timers, local }
}

test('storage change plus sidecar:paired reconnect once; unchanged pairing keeps the socket; unpair disconnects', async () => {
  const { createBrokerClient } = await load('src/broker-client.js')
  const A = p3.pairingRecord({ token: TOKEN_A, pairing: PAIRING_A }), B = p3.pairingRecord({ token: TOKEN_B, pairing: PAIRING_B })
  const stored = { sidecarPairing: A }
  const f = brokerFixture(stored)
  const client = createBrokerClient({ chrome: { storage: { local: f.local } }, WebSocket: f.Socket, timers: f.timers, dispatch: async () => ({}) })
  await client.start()
  await p3.handshake(f.sockets[0], { key: p3.deriveK(TOKEN_A) })
  assert.equal(client.status().state, 'connected')
  // Same pairing (e.g. a stray notification): no reconnect.
  await Promise.all([client.refresh(), client.refresh()])
  assert.equal(f.sockets.length, 1); assert.equal(client.status().state, 'connected')
  // Re-pair: both the storage event and the panel message arrive.
  stored.sidecarPairing = B
  await Promise.all([client.refresh(), client.refresh()])
  assert.equal(f.sockets.length, 2)
  assert.equal(f.sockets[0].readyState, 3)
  f.sockets[1].open(); await p3.until(() => f.sockets[1].sent.length === 1, 'hello')
  assert.deepEqual(Object.keys(f.sockets[1].sent[0]).sort(), ['nc', 'pairing', 'protocol', 'type'])
  assert.equal(f.sockets[1].sent[0].pairing, PAIRING_B)
  assert.doesNotMatch(JSON.stringify(f.sockets[1].sent), new RegExp(`${TOKEN_B}|${B.key}`))
  await client.refresh(); assert.equal(f.sockets.length, 2)
  // Port change counts as a different pairing.
  stored.sidecarPairing = { ...B, brokerPort: 8671 }
  await client.refresh(); assert.equal(f.sockets.length, 3); assert.equal(f.sockets[2].url, 'ws://127.0.0.1:8671/v1/extension/socket')
  delete stored.sidecarPairing
  await client.refresh()
  assert.equal(f.sockets.length, 3); assert.deepEqual(client.status(), { state: 'unpaired', lastError: null, label: null, brokerLinks: [] })
  // A failing refresh does not wedge the queue.
  const failing = createBrokerClient({ chrome: { storage: { local: { get: async () => { throw new Error('gone') } } } }, WebSocket: f.Socket, timers: f.timers, dispatch: async () => ({}) })
  await failing.refresh(); await failing.refresh()
  assert.equal(failing.status().state, 'offline')
  client.stop(); failing.stop()
})

test('real worker: pairing from a panel opened as a tab is refused by the sender check yet still connects via storage', async () => {
  const { createBrokerClient } = await load('src/broker-client.js')
  const { registered, event } = listeners()
  const stored = {}
  const f = brokerFixture(stored)
  const chrome = baseChrome(event, { ...f.local, setAccessLevel: async () => {} })
  const context = vm.createContext({ ...(await policyStubs()), chrome, URL, console, setTimeout, clearTimeout, setInterval, clearInterval,
    createBrokerClient: options => createBrokerClient({ ...options, WebSocket: f.Socket, timers: f.timers }), __HERMES_SKIP_AUTO_INITIALIZE__: true })
  vm.runInContext(backgroundSource(), context)
  await context.getBrokerClient().start()
  assert.equal(f.sockets.length, 0)
  stored.sidecarPairing = p3.pairingRecord({ token: TOKEN_A, pairing: PAIRING_A, profile: 'p' })
  const tabSender = { ...PANEL, tab: { id: 9 } }
  let answered = false
  assert.equal(registered.onMessage[0]({ type: 'sidecar:paired' }, tabSender, () => { answered = true }), false)
  assert.equal(registered.onMessage[0]({ type: 'sidecar:status' }, tabSender, () => { answered = true }), false)
  assert.equal(answered, false)
  registered.onChanged[0]({ sidecarPairing: { newValue: stored.sidecarPairing } }, 'local')
  await p3.until(() => f.sockets.length === 1, 'socket')
  // The creating profile is linked locally BEFORE the socket can send its first links frame (A6: links frames only remove).
  assert.deepEqual([...context.getLocalActionGate().access.links()], ['p'])
  // The real side panel's own notification for the same pairing is coalesced into that connection.
  let response
  assert.equal(registered.onMessage[0]({ type: 'sidecar:paired' }, PANEL, value => { response = value }), true)
  await p3.until(() => response, 'status reply')
  assert.equal(f.sockets.length, 1); assert.equal(response.state, 'connecting')
  await p3.handshake(f.sockets[0], { key: p3.deriveK(TOKEN_A), ready: { type: 'ready', protocol: 3, profile: 'p', label: 'Chrome', links: ['p'] } })
  assert.equal(context.getBrokerClient().status().state, 'connected')
  assert.deepEqual(f.sockets[0].sent[2], { type: 'links', profiles: ['p'], features: ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'] })
  // Unpair: links and grants are revoked locally, the socket closes.
  delete stored.sidecarPairing
  registered.onChanged[0]({ sidecarPairing: { oldValue: {} } }, 'local')
  await p3.until(() => f.sockets[0].readyState === 3, 'close')
  await p3.until(() => context.getLocalActionGate().access.links().length === 0, 'links cleared')
  context.getBrokerClient().stop()
})

test('gate codes map to target_changed, busy and forbidden', async () => {
  const { brokerError } = await load('src/broker-client.js')
  const cases = { LOCAL_ACTION_TARGET_CHANGED: 'target_changed', LOCAL_ACTION_TARGET_UNAVAILABLE: 'target_changed',
    LOCAL_APPROVAL_QUEUE_FULL: 'busy', LOCAL_CONTROL_FORBIDDEN: 'forbidden' }
  for (const [code, expected] of Object.entries(cases)) {
    const error = Object.assign(new Error('Approved document changed'), { code })
    assert.deepEqual(brokerError(error), { code: expected, message: 'Approved document changed' })
  }
  // A message mentioning a restricted URL does not override an explicit gate code.
  assert.equal(brokerError(Object.assign(new Error('Cannot access chrome:// page'), { code: 'LOCAL_ACTION_TARGET_UNAVAILABLE' })).code, 'target_changed')
})
