// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, PANEL } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
const tick = () => new Promise(resolve => setImmediate(resolve))
function only(f, type = 'normal') {
  const win = f.addWindow({ type })
  return f.addTab({ windowId: win.id, url: R + '/only', active: true })
}
test('R12 batch closes two unfocused windows, leaving focused user window untouched', async () => {
  const f = await workerFixture({ mode: 'yolo', mayUseMyTabs: true })
  const a = only(f), b = only(f), user = JSON.stringify(f.userTab)
  const result = await f.run('chrome.tabs.close', { tabIds: [a.id, b.id] }, { caller: 'chat' })
  assert.equal(result.action, 'closed')
  assert.deepEqual(f.log.tabsRemove, [a.id, b.id])
  assert.equal(f.windows.has(a.windowId), false); assert.equal(f.windows.has(b.windowId), false)
  assert.equal(JSON.stringify(f.tabs.get(f.userTab.id)), user)
  assert.equal(f.windows.get(1).focused, true)
})
for (const type of ['normal', 'popup']) test(`R12 approved last-tab close includes ${type} strip`, async () => {
  const f = await workerFixture({ grants: [], mayUseMyTabs: true })
  const a = only(f, type)
  const run = f.run('chrome.tabs.close', { tabId: a.id }, { caller: 'chat' }); run.catch(() => {})
  for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await tick()
  const card = f.gate.view().pending[0]; assert.ok(card)
  assert.deepEqual(f.log.tabsRemove, [])
  await f.gate.decide(card.id, 'approve', PANEL)
  assert.equal((await run).action, 'closed'); assert.deepEqual(f.log.tabsRemove, [a.id])
})
for (const focused of [false, true]) test(`R12 unrelated new window focused=${focused} during own-window close`, async () => {
  const f = await workerFixture()
  const a = (await f.context.getAgentWorkspace().openTab('moderation', R + '/own')).tab
  const getAll = f.chrome.windows.getAll
  let injected = false
  f.chrome.windows.getAll = async options => {
    if (options?.populate && !injected) {
      injected = true; const win = f.addWindow({ focused })
      if (focused) for (const w of f.windows.values()) w.focused = w.id === win.id
      f.addTab({ windowId: win.id, url: R + '/unrelated', active: true })
    }
    return getAll(options)
  }
  const result = await f.run('chrome.tabs.close', { tabId: a.id }).catch(e => e)
  assert.equal(injected, true)
  if (focused) { assert.equal(result.code, 'LOCAL_ACTION_TARGET_CHANGED'); assert.deepEqual(f.log.tabsRemove, []) }
  else { assert.equal(result.action, 'closed'); assert.deepEqual(f.log.tabsRemove, [a.id]) }
})
test('R12 external focus after first removal refuses remaining batch with truthful partial effects', async () => {
  const f = await workerFixture({ mode: 'yolo', mayUseMyTabs: true })
  const a = only(f), b = only(f), outsider = f.addWindow()
  const remove = f.chrome.tabs.remove
  f.chrome.tabs.remove = async id => { await remove(id); for (const w of f.windows.values()) w.focused = w.id === outsider.id }
  const error = await f.run('chrome.tabs.close', { tabIds: [a.id,b.id] }, { caller: 'chat' }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_TARGET_CHANGED')
  assert.deepEqual(Array.from(error.closedTabIds), [a.id]); assert.deepEqual(f.log.tabsRemove, [a.id]); assert.ok(f.tabs.has(b.id))
})
test('R12 eviction marker write failure returns the created tab and no-close note', async () => {
  const f = await workerFixture()
  const ws = f.context.getAgentWorkspace()
  for (let i = 0; i < 5; i++) await ws.openTab('moderation', R + '/' + i)
  await f.run('chrome.tabs.list')
  const set = f.chrome.storage.session.set
  f.chrome.storage.session.set = async values => { if (values.sidecarUnresolvedVisibility) throw new Error('storage unavailable'); return set(values) }
  const result = await f.run('chrome.tabs.create', { url: R + '/new' })
  assert.ok(f.tabs.has(result.tab.id)); assert.equal(f.tabs.get(result.tab.id).url, R + '/new')
  assert.match(result.note, /new tab was created.*old tab was not closed/i)
  assert.deepEqual(f.log.tabsRemove, [])
})
test('R12 second marker failure names earlier closed tabs instead of claiming nothing closed', async () => {
  const f = await workerFixture({ mode: 'yolo', mayUseMyTabs: true })
  const a = only(f), b = only(f), remove = f.chrome.tabs.remove
  f.chrome.tabs.remove = async id => { await remove(id); f.chrome.storage.session.set = async () => { throw new Error('storage unavailable') } }
  const error = await f.run('chrome.tabs.close', { tabIds: [a.id,b.id] }, { caller: 'chat' }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_NOT_DISPATCHED')
  assert.deepEqual(Array.from(error.closedTabIds), [a.id]); assert.deepEqual(f.log.tabsRemove, [a.id])
  assert.doesNotMatch(error.message, /nothing was closed/i); assert.match(error.message, new RegExp(String(a.id)))
})
