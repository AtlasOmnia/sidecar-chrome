// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R10 uses real production worker VMs and shared Chrome/session storage.
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, restartWorker, PANEL } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
const tick = () => new Promise(resolve => setImmediate(resolve))
const effects = f => JSON.stringify({ tabs: [...f.tabs.values()], windows: [...f.windows.values()], remove: f.log.tabsRemove, update: f.log.tabsUpdate, create: f.log.tabsCreate })
async function fixture() {
  const f = await workerFixture({ links: ['moderation', 'other'], mayUseMyTabs: true })
  const ws = f.context.getAgentWorkspace()
  const a = (await ws.openTab('moderation', R + '/a')).tab
  const b = (await ws.openTab('moderation', R + '/b')).tab
  const other = (await ws.openTab('other', R + '/other')).tab
  return { f, a, b, other }
}
async function hang(f, b, extra = {}) {
  const remove = f.chrome.tabs.remove
  let release
  f.chrome.tabs.remove = id => id === b.id ? new Promise(resolve => { release = async () => { await remove(id); resolve() } }) : remove(id)
  await assert.rejects(f.run('chrome.tabs.close', { tabId: b.id }, { caller: 'chat', deadlineMs: Date.now() + 700, ...extra }), { code: 'LOCAL_ACTION_CLOSE_NOT_COMPLETED' })
  return release
}
for (const recovery of ['onRemoved', 'observed-gone']) test(`R10 restored unresolved removal fences before first command; ${recovery} clears`, async () => {
  const { f, a, b, other } = await fixture()
  const release = await hang(f, b)
  const g = await restartWorker(f)
  const before = effects(g)
  await assert.rejects(g.run('chrome.tabs.activate', { tabId: b.id }), { code: 'LOCAL_ACTION_WINDOW_SETTLING' })
  assert.equal(effects(g), before)
  await g.run('chrome.tabs.activate', { tabId: other.id }, { profile: 'other' })
  if (recovery === 'onRemoved') await release()
  else g.tabs.delete(b.id)
  await tick()
  await g.run('chrome.tabs.activate', { tabId: a.id })
  assert.equal(g.tabs.get(a.id).active, true)
  assert.equal(g.tabs.has(b.id), false)
})
for (const kind of ['remove', 'activate']) test(`R10 session write failure refuses ${kind} before dispatch`, async () => {
  const { f, b } = await fixture()
  // Load session state before injecting a failed marker write.
  await f.run('chrome.tabs.list')
  f.chrome.storage.session.set = async () => { throw new Error('storage unavailable') }
  const before = effects(f)
  await assert.rejects(f.run(kind === 'remove' ? 'chrome.tabs.close' : 'chrome.tabs.activate', { tabId: b.id }, { caller: 'chat' }))
  assert.equal(effects(f), before)
})
test('R10 a new browser-session marker drops stale unresolved IDs', async () => {
  const { f, b } = await fixture()
  await hang(f, b)
  f.session.sidecarBrowserSession = 'de'.repeat(16)
  const g = await restartWorker(f)
  await g.run('chrome.tabs.activate', { tabId: b.id }, { caller: 'chat' })
  assert.equal(g.tabs.get(b.id).active, true)
})
test('R10 visible screenshot in fenced window is read-only and succeeds', async () => {
  const { f, a, b } = await fixture()
  await hang(f, b)
  const before = effects(f)
  const result = await f.run('chrome.screenshot', { tabId: a.id })
  assert.ok(result)
  assert.equal(effects(f), before)
  assert.deepEqual(f.log.captured, [a.windowId])
})
for (const focused of [false, true]) test(`R10 YOLO last user-window close has no card; focused=${focused}`, async () => {
  const f = await workerFixture({ mode: 'yolo', mayUseMyTabs: true })
  const win = f.addWindow({ focused })
  if (focused) for (const w of f.windows.values()) w.focused = w.id === win.id
  const tab = f.addTab({ windowId: win.id, url: R + '/only', active: true })
  const result = await f.run('chrome.tabs.close', { tabId: tab.id }, { caller: 'chat', deadlineMs: Date.now() + 700 })
  assert.equal(result.action, 'closed')
  assert.equal(f.gate.view().pending.length, 0)
  assert.deepEqual(f.log.tabsRemove, [tab.id])
})
test('R10 unfocused-window card does not claim another window comes forward', async () => {
  const f = await workerFixture({ grants: [], mayUseMyTabs: true })
  const win = f.addWindow()
  const tab = f.addTab({ windowId: win.id, url: R + '/only', active: true })
  const run = f.run('chrome.tabs.close', { tabId: tab.id }, { caller: 'chat' }); run.catch(() => {})
  for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await tick()
  const card = f.gate.view().pending[0]
  assert.ok(card)
  const before = effects(f)
  await f.gate.decide(card.id, 'deny', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_DENIED' })
  assert.equal(effects(f), before)
  assert.match(card.summary, /window will close/)
  assert.doesNotMatch(card.summary, /another window will come forward/)
})
test('R10 dispatched stuck close after queue wait retains close_not_completed', async () => {
  const { f, b, other } = await fixture()
  const update = f.chrome.tabs.update
  let release
  f.chrome.tabs.update = (id, ...args) => id === other.id ? new Promise(resolve => { release = async () => resolve(await update(id, ...args)) }) : update(id, ...args)
  const first = f.run('chrome.tabs.activate', { tabId: other.id }, { profile: 'other', deadlineMs: Date.now() + 120000 })
  for (let i = 0; i < 100 && !release; i++) await tick()
  f.chrome.tabs.remove = () => new Promise(() => {})
  const second = f.run('chrome.tabs.close', { tabId: b.id }, { caller: 'chat', deadlineMs: Date.now() + 120000 })
  for (let i = 0; i < 20; i++) await tick()
  // Simulate 59 seconds spent queued without a minute-long wall-clock test.
  f.context.Date = class extends Date { static now() { return Date.now() + 59000 } }
  await release(); await first
  await assert.rejects(second, { code: 'LOCAL_ACTION_CLOSE_NOT_COMPLETED' })
})
test('R10 settling wording offers user close or Leave, never a generic prompt answer', async () => {
  const { f, b } = await fixture()
  await hang(f, b)
  const error = await f.run('chrome.tabs.activate', { tabId: b.id }).catch(e => e)
  assert.match(error.message, /close.*(?:yourself|themselves)|(?:yourself|themselves).*close/)
  assert.match(error.message, /Leave/)
  assert.doesNotMatch(error.message, /after.*prompt.*answered/)
})
// Inject a user activation immediately before each Chrome read, including the
// extra bounded-call read. Only the final snapshot's own observation gap remains.
for (const layout of ['background', 'visible']) test(`R10 Chrome-read interleaving sweep: ${layout}`, async () => {
  let positions = 0, visibleRemovals = 0
  for (let at = 1; at <= 90; at++) {
    const { f, a, b } = await fixture()
    if (layout === 'visible') f.activate(f.tabs.get(b.id))
    let calls = 0, didInject = false
    for (const [api, method] of [[f.chrome.tabs, 'get'], [f.chrome.tabs, 'query'], [f.chrome.windows, 'getLastFocused']]) {
      const original = api[method]
      api[method] = (...args) => {
        const inject = ++calls === at
        const after = value => { if (inject) { didInject = true; f.activate(f.tabs.get(b.id)) }; return value }
        if (typeof args.at(-1) === 'function') { const cb = args.pop(); return original(...args, value => cb(after(value))) }
        return original(...args).then(after)
      }
    }
    const remove = f.chrome.tabs.remove
    f.chrome.tabs.remove = id => { if (id === b.id && f.tabs.get(b.id)?.active) visibleRemovals++; return remove(id) }
    await f.run('chrome.tabs.close', { tabId: b.id }, { caller: 'chat' }).catch(() => {})
    if (didInject) positions++
    if (at > calls) break
  }
  assert.ok(positions > 0)
  // R13 must make activation the final observation: Chrome has no atomic
  // topology+activation+remove API. Bound the two remaining cross-API gaps,
  // rather than moving a topology await after the activation safety check.
  assert.ok(visibleRemovals <= 2, `${layout}: ${visibleRemovals} vulnerable positions of ${positions}`)
})
