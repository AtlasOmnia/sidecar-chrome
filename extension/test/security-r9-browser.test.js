// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R9 production-worker regressions: real handlers, inert Chrome, no network.
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, PANEL } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
const tick = () => new Promise(resolve => setImmediate(resolve))
const SETTLING = 'LOCAL_ACTION_WINDOW_SETTLING'
for (const lateEffect of [false, true]) test(`R9 unresolved activation fences its window, delayed effect=${lateEffect}`, async () => {
  const { f, a, b, other } = await fixture()
  const update = f.chrome.tabs.update
  let release
  f.chrome.tabs.update = (id, ...args) => id === b.id ? new Promise(resolve => { release = async () => resolve(lateEffect ? await update(id, ...args) : undefined) }) : update(id, ...args)
  await assert.rejects(f.run('chrome.tabs.activate', { tabId: b.id }, { deadlineMs: Date.now() + 700 }), { code: 'DEADLINE_EXCEEDED' })
  const before = effects(f)
  await assert.rejects(f.run('chrome.tabs.activate', { tabId: a.id }), { code: SETTLING })
  assert.equal(effects(f), before)
  await f.run('chrome.tabs.activate', { tabId: other.id }, { profile: 'other' })
  await release(); await tick()
  await f.run('chrome.tabs.activate', { tabId: a.id })
})
for (const revoke of ['pause', 'grant-remove']) test(`R9 ${revoke} does not clear unresolved window fence`, async () => {
  const { f, b } = await fixture()
  await hungClose(f, b)
  if (revoke === 'pause') { await f.gate.setPaused(true, PANEL); await f.gate.setPaused(false, PANEL) }
  else await f.gate.changeAccess({ action: 'grant-remove', profile: 'moderation', origin: 'https://*.reddit.com' }, PANEL)
  const before = effects(f)
  await assert.rejects(f.run('chrome.tabs.activate', { tabId: b.id }, { caller: 'chat' }), { code: SETTLING })
  assert.equal(effects(f), before)
})
async function fixture() {
  const f = await workerFixture({ links: ['moderation', 'other'], mayUseMyTabs: true })
  const ws = f.context.getAgentWorkspace()
  const a = (await ws.openTab('moderation', R + '/a')).tab
  const b = (await ws.openTab('moderation', R + '/b')).tab
  const other = (await ws.openTab('other', R + '/other')).tab
  return { f, ws, a, b, other }
}
function effects(f) { const { notifications, ...log } = f.log; return JSON.stringify({ log: { ...log, executeScript: log.executeScript.filter(d => !d.target.allFrames) }, tabs: [...f.tabs.values()], windows: [...f.windows.values()] }) }
async function hungClose(f, b, lateEffect = false) {
  const remove = f.chrome.tabs.remove
  let release
  f.chrome.tabs.remove = id => id === b.id ? new Promise(resolve => { release = async () => { if (lateEffect) await remove(id); resolve() } }) : remove(id)
  await assert.rejects(f.run('chrome.tabs.close', { tabId: b.id }, { caller: 'chat', deadlineMs: Date.now() + 700 }), { code: 'LOCAL_ACTION_CLOSE_NOT_COMPLETED' })
  return release
}
test('R9 moving an unresolved tab is not proof of removal; both touched windows stay fenced', async () => {
  const { f, a, b, other } = await fixture()
  const release = await hungClose(f, b)
  f.tabs.get(b.id).windowId = other.windowId
  for (const tabId of [a.id, other.id]) {
    const before = effects(f)
    await assert.rejects(f.run('chrome.tabs.activate', { tabId }, { caller: 'chat' }), { code: SETTLING })
    assert.equal(effects(f), before)
  }
  await release(); await tick()
  await f.run('chrome.tabs.activate', { tabId: a.id })
})
for (const kind of ['activate', 'screenshot', 'close', 'focus', 'front-create', 'workspace-create']) test(`R9 unresolved removal refuses ${kind} in same window, no effects`, async () => {
  const { f, b } = await fixture()
  await hungClose(f, b)
  const [tool, args] = kind === 'activate' ? ['chrome.tabs.activate', { tabId: b.id }] :
    kind === 'screenshot' ? ['chrome.screenshot', { tabId: b.id }] :
    kind === 'close' ? ['chrome.tabs.close', { tabId: b.id }] :
    kind === 'focus' ? ['chrome.windows.focus', { windowId: b.windowId }] :
    ['chrome.tabs.create', kind === 'front-create' ? { url: R + '/new', windowId: b.windowId, active: true } : { url: R + '/new' }]
  const before = effects(f)
  await assert.rejects(f.run(tool, args, { caller: 'chat' }), { code: SETTLING })
  assert.equal(effects(f), before)
})
for (const clear of ['settle', 'removed', 'gone']) test(`R9 fence clears only on ${clear}; other window proceeds`, async () => {
  const { f, a, b, other } = await fixture()
  const release = await hungClose(f, b)
  await f.run('chrome.tabs.activate', { tabId: other.id }, { profile: 'other' })
  await assert.rejects(f.run('chrome.tabs.activate', { tabId: b.id }), { code: SETTLING })
  if (clear === 'settle') await release()
  if (clear === 'removed') { f.tabs.delete(b.id); f.hooks.removed(b.id, { windowId: b.windowId }) }
  if (clear === 'gone') f.tabs.delete(b.id)
  await tick()
  await f.run('chrome.tabs.activate', { tabId: a.id })
})
test('R9 delayed effect after close answer cannot reveal an unexpected page', async () => {
  const { f, a, b } = await fixture()
  const release = await hungClose(f, b, true)
  const before = effects(f)
  await assert.rejects(f.run('chrome.tabs.activate', { tabId: b.id }), { code: SETTLING })
  assert.equal(effects(f), before)
  await release(); await tick()
  assert.equal(f.tabs.has(b.id), false)
  assert.equal(f.tabs.get(a.id).active, true)
  assert.deepEqual(f.log.tabsRemove, [b.id])
  await f.run('chrome.tabs.activate', { tabId: a.id })
})
test('R9 hung oldest eviction: first create succeeds with note; next three refuse; onRemoved recovers', async () => {
  const { f, ws, a, b, other } = await fixture()
  for (let i = 0; i < 3; i++) await ws.openTab('moderation', R + '/fill' + i)
  const remove = f.chrome.tabs.remove
  let attempts = 0
  f.chrome.tabs.remove = id => { attempts++; return id === b.id ? new Promise(() => {}) : remove(id) }
  const first = await f.run('chrome.tabs.create', { url: R + '/six' }, { deadlineMs: Date.now() + 900 })
  assert.equal(first.action, 'created'); assert.match(first.note, /did not close|not.*clos/i)
  assert.equal((await ws.memberTabs('moderation')).length, 6)
  assert.ok(f.tabs.has(first.tab.id)); assert.equal(attempts, 1)
  for (let i = 0; i < 3; i++) {
    const before = effects(f)
    await assert.rejects(f.run('chrome.tabs.create', { url: R + '/refused' + i }), { code: SETTLING })
    assert.equal(effects(f), before); assert.equal(attempts, 1)
  }
  const plan = await ws.planEviction('moderation')
  assert.ok(!plan.some(tab => tab.id === b.id))
  await f.run('chrome.tabs.activate', { tabId: other.id }, { profile: 'other' })
  await remove(b.id); await tick()
  const after = await f.run('chrome.tabs.create', { url: R + '/recovered' })
  assert.equal(after.action, 'created'); assert.equal((await ws.memberTabs('moderation')).length, 5)
  assert.equal(f.tabs.get(a.id).active, true)
})
for (const mode of ['risky', 'everything', 'yolo']) for (const caller of ['chat', 'cron']) test(`R9 focused own-window close ${mode}/${caller}`, async () => {
  const f = await workerFixture({ mode })
  const own = (await f.context.getAgentWorkspace().openTab('moderation', R + '/only')).tab
  await f.chrome.windows.update(own.windowId, { focused: true })
  const before = effects(f)
  const run = f.run('chrome.tabs.close', { tabId: own.id }, { caller }); run.catch(() => {})
  if (caller === 'cron') {
    await assert.rejects(run, { code: 'LOCAL_ACTION_USER_WINDOW_CLOSE' })
    assert.equal(f.log.tabsRemove.length, 0); assert.ok(f.tabs.has(own.id))
  } else if (mode === 'yolo') {
    await run
    assert.equal(f.gate.view().pending.length, 0)
    assert.equal(f.windows.has(own.windowId), false)
  } else {
    for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await tick()
    const card = f.gate.view().pending[0]; assert.ok(card)
    assert.match(card.summary, /window will close.*another window.*come forward/i)
    assert.equal(effects(f), before)
    await f.gate.decide(card.id, 'approve', PANEL); await run
    assert.equal(f.windows.has(own.windowId), false); assert.equal(f.windows.get(1).focused, true)
  }
})
test('R9 own-window focus change while approval waits refuses target_changed', async () => {
  const f = await workerFixture()
  const own = (await f.context.getAgentWorkspace().openTab('moderation', R + '/only')).tab
  await f.chrome.windows.update(own.windowId, { focused: true })
  const run = f.run('chrome.tabs.close', { tabId: own.id }, { caller: 'chat' }); run.catch(() => {})
  for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await tick()
  assert.ok(f.gate.view().pending[0])
  await f.chrome.windows.update(1, { focused: true })
  const before = effects(f)
  await f.gate.decide(f.gate.view().pending[0].id, 'approve', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_TARGET_CHANGED' }); assert.equal(effects(f), before)
})
test('R9 own-window focus is rechecked at the final bounded-removal seam', async () => {
  const f = await workerFixture()
  const own = (await f.context.getAgentWorkspace().openTab('moderation', R + '/only')).tab
  const bounded = f.context.boundedChromeCall
  f.context.boundedChromeCall = (parameters, invoke, closingTabId, ...rest) => {
    if (closingTabId === own.id) for (const win of f.windows.values()) win.focused = win.id === own.windowId
    return bounded(parameters, invoke, closingTabId, ...rest)
  }
  await assert.rejects(f.run('chrome.tabs.close', { tabId: own.id }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.deepEqual(f.log.tabsRemove, []); assert.ok(f.tabs.has(own.id))
})
test('R9 target_changed reports earlier closed tab IDs through wire mapper', async () => {
  const { f, a, b } = await fixture()
  const c = f.addTab({ windowId: a.windowId, index: 2, url: R + '/c' })
  const remove = f.chrome.tabs.remove
  f.chrome.tabs.remove = async id => { await remove(id); f.activate(c) }
  const error = await f.run('chrome.tabs.close', { tabIds: [b.id, c.id] }, { caller: 'chat' }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_TARGET_CHANGED')
  const { brokerError } = await import('../src/broker-client.js')
  assert.deepEqual(brokerError(error).closedTabIds, [b.id]); assert.deepEqual(f.log.tabsRemove, [b.id])
})
