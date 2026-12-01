// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R30 (extension 0.3.0): cron reliability.
// (1) Connection: the keepalive alarm fires every 30 s (Chrome's minimum) and a live one is not re-created (that
//     restarts its period); reconnect backoff caps at 5 s; an alarm drops a socket that went silent (Mac sleep).
// (2) chrome_ready (ready-v1): the broker's readiness frame is answered with this profile's own switches and, for
//     the asked origins only, whether its cron grants cover them; nothing about tabs, pages or the user.
// (3) Workspace recovery: a cron navigation naming an own tab whose provenance was lost (extension update/reload,
//     worker loss) never touches it; a fresh agent tab is opened (same grants and cap) and the reply names both.
//     A used tab, a user tab and an ungranted URL stay refused exactly as before.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const crypto = require('node:crypto')
const { pathToFileURL } = require('node:url')
const { workerFixture, restartWorker } = require('./fixtures/fake-chrome')

const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const tick = () => new Promise(resolve => setImmediate(resolve))
async function until(predicate, label) {
  for (let i = 0; i < 2000; i++) { if (predicate()) return; await tick() }
  throw new Error(`timed out waiting for ${label}`)
}
const TOKEN = 'TEST-PAIRING-SECRET-abcdefghijklmnopqrstuvw'
const K = crypto.createHmac('sha256', TOKEN).update('sidecar-chrome/k1').digest()
const V3 = Object.freeze({ pairing: 'AAECAwQFBgcICQoLDA0ODw', key: K.toString('hex'), brokerPort: 8670, profile: 'test', pairedAt: 1, label: 'Chrome' })
const hmac = (key, msg) => crypto.createHmac('sha256', key).update(msg).digest('hex')
const RID = '22222222-2222-4222-8222-222222222222'

function fixture({ existingAlarm } = {}) {
  let time = Date.now(), sequence = 0
  const jobs = new Map(), sockets = [], alarms = []
  const timers = {
    setTimeout(fn, ms) { const n = ++sequence; jobs.set(n, { fn, at: time + ms }); return n },
    clearTimeout(n) { jobs.delete(n) },
    setInterval(fn, ms) { const n = ++sequence; jobs.set(n, { fn, at: time + ms, interval: ms }); return n },
    clearInterval(n) { jobs.delete(n) }
  }
  class Socket {
    constructor(url) { this.url = url; this.readyState = 0; this.sent = []; sockets.push(this) }
    open() { this.readyState = 1; this.onopen?.() }
    receive(message) { this.onmessage?.({ data: JSON.stringify(message) }) }
    send(text) { this.sent.push(JSON.parse(text)) }
    close(code = 1000) { this.readyState = 3; this.onclose?.({ code }) }
  }
  const chrome = {
    storage: { local: { get: async () => ({ sidecarPairing: { ...V3 } }), set: async () => {} } },
    alarms: { create: async (...args) => alarms.push(args), get: async name => (existingAlarm && name === existingAlarm.name ? existingAlarm : undefined) }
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
  return { chrome, Socket, timers, now: () => time, sockets, alarms, advance, jobs }
}
async function handshake(socket) {
  if (socket.readyState !== 1) socket.open()
  const hello = socket.sent[0]
  const ns = crypto.randomBytes(32).toString('base64url')
  socket.receive({ type: 'challenge', ns, proof: hmac(K, `srv|${hello.nc}|${ns}|8670`) })
  await until(() => socket.sent.length >= 2, 'auth frame')
  socket.receive({ type: 'ready', protocol: 3, links: ['test'], plugin: '0.3.0', profile: 'test' })
}
async function client(options = {}) {
  const { createBrokerClient } = await load('src/broker-client.js')
  const f = fixture(options)
  const c = createBrokerClient({ chrome: f.chrome, WebSocket: f.Socket, timers: f.timers, now: f.now, dispatch: async () => ({}),
    getLinks: () => ['test'], onReadiness: options.onReadiness })
  await c.start()
  return { ...f, client: c }
}

test('R30 keepalive alarm is 30 s and a live alarm is kept, an old one-minute alarm replaced', async () => {
  const { KEEPALIVE_ALARM } = await load('src/broker-client.js')
  const fresh = await client()
  assert.deepEqual(fresh.alarms, [[KEEPALIVE_ALARM, { periodInMinutes: 0.5 }]])
  const kept = await client({ existingAlarm: { name: KEEPALIVE_ALARM, periodInMinutes: 0.5 } })
  assert.deepEqual(kept.alarms, [])
  const old = await client({ existingAlarm: { name: KEEPALIVE_ALARM, periodInMinutes: 1 } })
  assert.deepEqual(old.alarms, [[KEEPALIVE_ALARM, { periodInMinutes: 0.5 }]])
  for (const f of [fresh, kept, old]) f.client.stop()
})

test('R30 a gateway restart is found within 5 s of backoff; the links frame announces ready-v1', async () => {
  const f = await client()
  await handshake(f.sockets[0])
  assert.deepEqual(f.sockets[0].sent[2].features, ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'])
  for (let i = 0; i < 6; i++) {
    const count = f.sockets.length
    f.sockets.at(-1).close()
    await f.advance(5000)
    assert.equal(f.sockets.length, count + 1, `reconnect ${i} within 5 s`)
  }
  f.client.stop()
})

test('R30 keepalive alarm drops a socket that went silent while the machine slept and reconnects', async () => {
  const { KEEPALIVE_ALARM } = await load('src/broker-client.js')
  const f = await client()
  await handshake(f.sockets[0])
  assert.equal(f.client.status().state, 'connected')
  // Sleep: timers did not run, no frame arrived, the socket never closed.
  for (const job of f.jobs.values()) job.at += 120000
  await f.advance(61000)
  f.client.handleAlarm({ name: KEEPALIVE_ALARM }); await tick(); await tick()
  assert.equal(f.sockets.length, 2, 'a new socket was opened at once')
  assert.equal(f.sockets[0].readyState, 3)
  f.client.stop()
})

test('R30 readiness frame: never answered before the broker proved itself; then the asked origins only', async () => {
  const asked = []
  const onReadiness = async request => { asked.push(request); return { linked: true, paused: false, scripts: true, version: '0.3.0', grants: { 'https://a.example': true, 'https://secret.example': true } } }
  const early = await client({ onReadiness })
  early.sockets[0].open()
  early.sockets[0].receive({ type: 'readiness', id: RID, profile: 'test', origins: [] })   // before the proof
  await tick(); await tick()
  assert.equal(asked.length, 0)
  assert.ok(!early.sockets[0].sent.some(frame => frame.type === 'readiness_result'))
  early.client.stop()
  const f = await client({ onReadiness })
  const socket = f.sockets[0]
  await handshake(socket)
  socket.sent.length = 0
  socket.receive({ type: 'readiness', id: RID, profile: 'test', client: 'script', origins: ['https://a.example', 'https://b.example'] })
  await until(() => socket.sent.length, 'readiness_result')
  assert.deepEqual(socket.sent[0], { type: 'readiness_result', id: RID, linked: true, paused: false, scripts: true, version: '0.3.0',
    grants: { 'https://a.example': true, 'https://b.example': false } })
  assert.deepEqual(asked, [{ profile: 'test', client: 'script', origins: ['https://a.example', 'https://b.example'] }])
  socket.receive({ type: 'readiness', id: 'not-a-uuid', profile: 'test', origins: [] }); await tick()
  assert.equal(socket.sent.length, 1)
  f.client.stop()
})

test('R30 readiness answer from the worker: own switches and cron grants only', async () => {
  const f = await workerFixture({ grants: ['https://*.reddit.com'] })
  const plain = value => JSON.parse(JSON.stringify({ ...value, version: null }))   // the worker runs in its own realm
  const yes = await f.context.readinessAnswer({ profile: 'moderation', origins: ['https://www.reddit.com', 'https://x.com'] })
  assert.deepEqual(plain(yes), { linked: true, paused: false, scripts: false, grants: { 'https://www.reddit.com': true, 'https://x.com': false }, version: null })
  const other = await f.context.readinessAnswer({ profile: 'not-linked', origins: ['https://www.reddit.com'] })
  assert.deepEqual(plain(other), { linked: false, paused: false, scripts: false, grants: { 'https://www.reddit.com': false }, version: null })
  const paused = await workerFixture({ extraStored: { hermesLocalControl: { approvalVersion: 1, mode: 'risky', previousMode: 'risky', yoloConfirmed: false, paused: true, log: [] } } })
  assert.equal((await paused.context.readinessAnswer({ profile: 'moderation', origins: [] })).paused, true)
})

const R = 'https://www.reddit.com'
function probe(f, answer) {
  const original = f.chrome.scripting.executeScript
  f.chrome.scripting.executeScript = (d, cb) => d.target.allFrames ? cb(answer) : original(d, cb)
}
async function staleOwnTab(f) {
  const created = await f.run('chrome.tabs.create', { url: R + '/old' })
  f = await restartWorker(f)
  probe(f, [])   // the old document cannot be re-verified in the new worker: provenance unknown
  return { f, id: created.tab.id }
}

test('R30 cron navigate on an unverifiable own tab opens a fresh agent tab and leaves the old one alone', async () => {
  let { f, id } = await staleOwnTab(await workerFixture())
  const before = f.tabs.get(id).url
  const result = await f.run('chrome.navigate', { tabId: id, url: R + '/next' })
  assert.equal(result.action, 'created'); assert.equal(result.workspace, true)
  assert.equal(result.replacedTabId, id); assert.equal(result.recovery, 'fresh_tab')
  assert.notEqual(result.tab.id, id); assert.match(result.note, /could not be verified/)
  assert.deepEqual(f.log.tabsUpdate, []); assert.deepEqual(f.log.tabsRemove, [])
  assert.equal(f.tabs.get(id).url, before)
  assert.equal(f.tabs.get(result.tab.id).url, R + '/next')
  // Reads of the old tab stay refused; the new tab is the profile's own.
  await assert.rejects(f.run('chrome.dom.snapshot', { tabId: id }), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
})

test('R30 the fresh tab still needs a granted URL: ungranted destination is refused, nothing created', async () => {
  let { f, id } = await staleOwnTab(await workerFixture())
  const count = f.tabs.size
  await assert.rejects(f.run('chrome.navigate', { tabId: id, url: 'https://mail.example/inbox' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.equal(f.tabs.size, count); assert.deepEqual(f.log.tabsUpdate, [])
})

test('R30 a used own tab and a user tab stay refused (no redirect)', async () => {
  const f = await workerFixture({ mode: 'yolo' })
  const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f, [{ frameId: 0, documentId: 'main', result: { active: true, children: 0 } }])
  await assert.rejects(f.run('chrome.navigate', { tabId: tab.id, url: R + '/x' }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  await assert.rejects(f.run('chrome.navigate', { tabId: f.userTab.id, url: R + '/x' }), { code: 'OUTSIDE_WORKSPACE' })
  assert.deepEqual(f.log.tabsUpdate, [])
})

test('R30 tab list notes tell a cron to open a fresh tab for unverifiable tabs', async () => {
  let { f, id } = await staleOwnTab(await workerFixture())
  const listed = await f.run('chrome.tabs.list', { includeDetails: true })
  assert.ok(!listed.tabs.some(t => t.id === id))
  const note = listed.notes.find(n => n.tabId === id)
  assert.equal(note.code, 'tab_unverifiable'); assert.match(note.hint, /fresh agent tab/)
})
