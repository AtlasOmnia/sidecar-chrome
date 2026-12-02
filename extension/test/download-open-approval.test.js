// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const vm = require('node:vm')
const { workerFixture, PANEL, UUID } = require('./fixtures/fake-chrome')
const TOOL = 'chrome.downloads.open'
const tick = () => new Promise(resolve => setImmediate(resolve))
const item = (id = 91) => ({ id, url: 'https://www.reddit.com/report', finalUrl: 'https://www.reddit.com/report', filename: `/private/report-${id}.txt`, state: 'complete', danger: 'safe', exists: true, startTime: '2026-01-01T00:00:00Z' })
async function fixture(t, options = {}) {
  // Registered production worker and real gate; Chrome open only records IDs, never calls the OS.
  const connections = []
  const f = await workerFixture({ mode: 'yolo', mayUseMyTabs: true, ...options, before: f => { f.chrome.runtime.onConnect.addListener = h => connections.push(h) } })
  f.downloads.push(item(), item(92))
  t.after(() => f.gate.cancelAll())
  const handlers = [], messages = [], closes = []
  assert.equal(connections.length, 2, 'worker forwarding and gate port listeners registered')
  const port = { name: 'hermes-local-control', sender: PANEL, postMessage: m => messages.push(m), disconnect() {}, onMessage: { addListener: h => handlers.push(h) }, onDisconnect: { addListener: h => closes.push(h) } }
  for (const connect of connections) connect(port)
  await tick()
  assert.equal(handlers.length, 1)
  f.panel = { send: m => handlers.forEach(h => h(m)), close: () => closes.forEach(h => h()), messages }
  return f
}
function start(f, args = { id: 91 }, extra = {}) {
  const promise = f.run(TOOL, args, { caller: 'chat', ...extra })
  promise.catch(() => {})
  return promise
}
async function card(f) {
  for (let n = 0; n < 100 && !f.gate.view().pending.length; n++) await tick()
  assert.equal(f.log.downloadsOpen.length, 0, 'no OS action before explicit approval')
  assert.equal(f.gate.view().pending.length, 1)
  return f.gate.view().pending[0]
}
async function approve(f, c) { f.panel.send({ type: 'decision', id: c.id, decision: 'approve' }); await tick() }
// Download refusals keep the stable code but name the download, not a visible tab.
const downloadChanged = error => error.code === 'LOCAL_ACTION_TARGET_CHANGED' && /downloaded file changed/.test(error.message) && !/visible tab/.test(error.message)
for (const mode of ['everything', 'risky', 'yolo']) {
  test(`download open policy and grant exclusion: ${mode}`, async () => {
    const { classifyForMode } = await import('../action-policy.mjs')
    const { grantCovers } = await import('../src/site-grants.mjs')
    assert.equal(classifyForMode(TOOL, mode, { approved: true }), 'ALWAYS_CONFIRM')
    assert.equal(grantCovers(TOOL, {}, { url: item().url }, ['https://*.reddit.com']), false)
  })
  test(`registered worker exact-target approve once, no remembered grant: ${mode}`, async t => {
    const f = await fixture(t, { mode })
    const p = start(f), c = await card(f)
    assert.equal(c.arguments.id, 91)
    assert.deepEqual(JSON.parse(JSON.stringify(c.downloads)), [{ id: 91, filename: 'report-91.txt', site: 'https://www.reddit.com' }])
    assert.match(c.summary, /operating.system|OS handler/i)
    await approve(f, c)
    assert.equal((await p).action, 'opened')
    assert.deepEqual(f.log.downloadsOpen, [91])
    await assert.rejects(f.gate.decide(c.id, 'approve', PANEL), { code: 'LOCAL_APPROVAL_STALE' })
    const again = start(f)
    for (let n = 0; n < 100 && !f.gate.view().pending.length; n++) await tick()
    assert.equal(f.gate.view().pending.length, 1)
    assert.deepEqual(f.log.downloadsOpen, [91])
    f.gate.cancelAll()
    await assert.rejects(again, { code: 'LOCAL_ACTION_CANCELLED' })
  })
  for (const extra of [{ caller: 'cron' }, { caller: 'unknown' }, { caller: 'chat', unattendedOnly: true }, { caller: 'chat', client: 'script' }]) {
    test(`download open no unattended card: ${mode}/${JSON.stringify(extra)}`, async t => {
      const f = await fixture(t, { mode, unattendedOnly: extra.unattendedOnly === true })
      if (extra.client) await f.gate.changeAccess({ action: 'scripts', profile: 'moderation', value: true }, PANEL)
      await assert.rejects(start(f, { id: 91 }, extra), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
      assert.equal(f.gate.view().pending.length, 0)
      assert.deepEqual(f.log.downloadsOpen, [])
    })
  }
}
test('download policy invalid mode and unknown tool remain DENY', async () => {
  const { classifyForMode } = await import('../action-policy.mjs')
  for (const mode of [undefined, null, '', 'invalid', 'YOLO']) assert.equal(classifyForMode(TOOL, mode), 'DENY')
  for (const mode of ['everything', 'risky', 'yolo', 'invalid']) assert.equal(classifyForMode('chrome.downloads.unknown', mode), 'DENY')
})
for (const change of ['filename', 'url', 'finalUrl', 'startTime', 'danger', 'state', 'exists', 'missing']) {
  test(`download exact-target recheck refuses ${change}`, async t => {
    const f = await fixture(t, { mode: 'risky' }), p = start(f), c = await card(f)
    if (change === 'missing') f.downloads.splice(0, 1)
    else f.downloads[0][change] = change === 'exists' ? false : 'changed'
    await approve(f, c)
    await assert.rejects(p, downloadChanged)
    assert.deepEqual(f.log.downloadsOpen, [])
  })
}
for (const outcome of ['deny', 'cancel', 'revoke', 'pause', 'mode', 'timeout', 'closed-panel']) {
  test(`download approval refusal: ${outcome}`, async t => {
    const f = await fixture(t), p = start(f, { id: 91 }, { id: UUID(800), ...(outcome === 'timeout' ? { deadlineMs: Date.now() + 1000 } : {}) }), c = await card(f)
    let code = 'LOCAL_ACTION_CANCELLED'
    if (outcome === 'deny') { f.panel.send({ type: 'decision', id: c.id, decision: 'deny' }); code = 'LOCAL_ACTION_DENIED' }
    if (outcome === 'cancel') f.gate.cancel(UUID(800))
    if (outcome === 'revoke') await f.gate.changeAccess({ action: 'grant-remove', profile: 'moderation', origin: 'https://*.reddit.com' }, PANEL)
    if (outcome === 'pause') { await f.gate.setPaused(true, PANEL); code = 'AGENT_CONTROL_PAUSED' }
    if (outcome === 'mode') await f.gate.setMode('risky', PANEL)
    if (outcome === 'timeout') code = 'LOCAL_APPROVAL_TIMEOUT'
    if (outcome === 'closed-panel') { f.panel.close(); await approve(f, c); assert.equal(f.gate.view().pending.length, 1); f.gate.cancelAll() }
    await assert.rejects(p, { code })
    await assert.rejects(f.gate.decide(c.id, 'approve', PANEL), { code: 'LOCAL_APPROVAL_STALE' })
    assert.deepEqual(f.log.downloadsOpen, [])
  })
}
test('caller approval flags cannot authorize download open', async t => {
  const f = await fixture(t)
  const p = start(f, { id: 91, approved: true, mode: 'yolo', __hermesPolicyAuto: true, __hermesSiteGrant: true })
  await card(f)
  f.gate.cancelAll()
  await assert.rejects(p, { code: 'LOCAL_ACTION_CANCELLED' })
  assert.deepEqual(f.log.downloadsOpen, [])
})
for (const outcome of ['cancel', 'revoke', 'pause', 'mode', 'expired', 'lookup-error']) {
  test(`download final lookup rechecks authority: ${outcome}`, async t => {
    const f = await fixture(t, { mode: 'risky' }), p = start(f), c = await card(f)
    const original = f.chrome.downloads.search
    let release
    f.chrome.downloads.search = (q, cb) => { release = () => original(q, cb) }
    await approve(f, c)
    assert.equal(typeof release, 'function', 'final Chrome lookup must happen before open')
    assert.deepEqual(f.log.downloadsOpen, [])
    let code = 'LOCAL_ACTION_CANCELLED'
    if (outcome === 'cancel') f.context.cancelBrokerCommands()
    if (outcome === 'revoke') await f.gate.changeAccess({ action: 'grant-remove', profile: 'moderation', origin: 'https://*.reddit.com' }, PANEL)
    if (outcome === 'pause') { await f.gate.setPaused(true, PANEL); code = 'AGENT_CONTROL_PAUSED' }
    if (outcome === 'mode') await f.gate.setMode('everything', PANEL)
    if (outcome === 'expired') {
      // Move only the worker clock after approval; no production timeout is weakened.
      f.context.Date = class extends Date { static now() { return super.now() + 60000 } }
      code = 'DEADLINE_EXCEEDED'
    }
    if (outcome === 'lookup-error') f.chrome.runtime.lastError = { message: 'lookup unavailable' }
    release()
    await assert.rejects(p, outcome === 'lookup-error' ? /lookup unavailable/ : { code })
    assert.deepEqual(f.log.downloadsOpen, [])
  })
}
test('approval for one download cannot release another pending target', async t => {
  const f = await fixture(t, { mode: 'risky' }), a = start(f), ca = await card(f)
  const b = start(f, { id: 92 })
  for (let n = 0; n < 100 && f.gate.view().pending.length < 2; n++) await tick()
  assert.equal(f.gate.view().pending.length, 2)
  await approve(f, ca)
  assert.equal((await a).id, 91)
  assert.deepEqual(f.log.downloadsOpen, [91])
  assert.equal(f.gate.view().pending[0].arguments.id, 92)
  f.gate.cancelAll(); await assert.rejects(b, { code: 'LOCAL_ACTION_CANCELLED' })
})
test('unbound direct download handler never opens a file', async t => {
  const f = await fixture(t)
  await assert.rejects(Promise.resolve().then(() => f.context.handleDownloadsOpen({ id: 91 })), downloadChanged)
  assert.deepEqual(f.log.downloadsOpen, [])
})
test('approved download request object is single-use: replaying it opens nothing', async t => {
  const f = await fixture(t)
  // Capture the exact parameters object the worker binds after approval (registered path, inert open fake).
  vm.runInContext(`(() => { const set = approvedDownloadOpens.set.bind(approvedDownloadOpens); globalThis.__boundDownloadRequests = []
    approvedDownloadOpens.set = (key, value) => { globalThis.__boundDownloadRequests.push(key); return set(key, value) } })()`, f.context)
  const p = start(f), c = await card(f)
  assert.equal(f.context.__boundDownloadRequests.length, 0, 'no binding before approval')
  await approve(f, c)
  assert.equal((await p).action, 'opened')
  assert.deepEqual(f.log.downloadsOpen, [91])
  assert.equal(f.context.__boundDownloadRequests.length, 1)
  const [approved] = f.context.__boundDownloadRequests
  assert.equal(vm.runInContext('approvedDownloadOpens', f.context).has(approved), false, 'binding consumed by the first open')
  await assert.rejects(Promise.resolve().then(() => f.context.handleDownloadsOpen(approved)), downloadChanged)
  await assert.rejects(Promise.resolve().then(() => f.context.handleCommand(TOOL, approved, 'replay')), downloadChanged)
  assert.deepEqual(f.log.downloadsOpen, [91], 'replay opened nothing')
})
test('forged panel cannot approve a held download', async t => {
  const f = await fixture(t), p = start(f), c = await card(f)
  await assert.rejects(f.gate.decide(c.id, 'approve', { ...PANEL, tab: { id: 3 } }), { code: 'LOCAL_CONTROL_FORBIDDEN' })
  assert.deepEqual(f.log.downloadsOpen, [])
  f.gate.cancelAll(); await assert.rejects(p, { code: 'LOCAL_ACTION_CANCELLED' })
})
