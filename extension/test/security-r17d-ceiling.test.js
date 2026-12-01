// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, restartWorker } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
function copies(f) {
  for (const [area, data] of [[f.chrome.storage.local, f.stored], [f.chrome.storage.session, f.session]]) {
    const set = area.set
    area.set = values => set(JSON.parse(JSON.stringify(values)))
    area.get = async () => JSON.parse(JSON.stringify(data))
  }
}
function unknown(f, kind) {
  f.chrome.scripting.executeScript = (details, cb) => {
    if (kind === 'restricted') {
      f.chrome.runtime.lastError = { message: 'Cannot access page' }; cb(); f.chrome.runtime.lastError = null
    } else cb([{ frameId: 0, documentId: 'top', result: { active: false, children: 1 } }])
  }
}
for (const tabPlacement of ['window', 'group']) for (const kind of ['incomplete', 'restricted']) for (const restart of [false, true]) {
  test(`F18-01 25 creates ${tabPlacement}/${kind}, restart=${restart}: ten open, fifteen refused, no unknown eviction`, async () => {
    let f = await workerFixture({ mode: 'yolo', tabPlacement }); copies(f); unknown(f, kind)
    const ids = [], errors = []
    for (let i = 0; i < 25; i++) {
      try { ids.push((await f.context.getAgentWorkspace().openTab('moderation', R + '/' + i)).tab.id) }
      catch (error) { errors.push(error) }
      if (restart) f = await restartWorker(f)
    }
    assert.equal(ids.length, 10); assert.equal(errors.length, 15)
    for (const error of errors) {
      assert.equal(error.code, 'LOCAL_ACTION_AGENT_TABS_FULL'); assert.match(error.message, /close.*agent tabs/i)
    }
    assert.ok(ids.every(id => f.tabs.has(id))); assert.deepEqual(f.log.tabsRemove, [])
    const before = f.tabs.size
    await assert.rejects(f.run('chrome.tabs.create', { url: R + '/blocked' }), { code: 'LOCAL_ACTION_AGENT_TABS_FULL' })
    assert.equal(f.tabs.size, before)
  })
}
test('F18-01 ceiling counts own tabs moved out of the agent window and recovers after manual close', async () => {
  const f = await workerFixture(); copies(f); unknown(f, 'incomplete')
  const ws = f.context.getAgentWorkspace(), ids = []
  for (let i = 0; i < 10; i++) ids.push((await ws.openTab('moderation', R)).tab.id)
  f.tabs.get(ids[1]).windowId = f.userTab.windowId
  f.tabs.get(ids[1]).groupId = -1
  await assert.rejects(ws.openTab('moderation', R), { code: 'LOCAL_ACTION_AGENT_TABS_FULL' })
  f.tabs.delete(ids[2]) // Confirmed closed without an onRemoved event.
  assert.ok((await ws.openTab('moderation', R)).tab)
  assert.deepEqual(f.log.tabsRemove, [])
})
test('F18-01 ceiling is per profile and concurrent creates cannot overshoot', async () => {
  const f = await workerFixture(); copies(f); unknown(f, 'incomplete')
  const ws = f.context.getAgentWorkspace()
  const results = await Promise.allSettled(Array.from({ length: 25 }, () => ws.openTab('moderation', R)))
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 10)
  assert.equal(results.filter(r => r.reason?.code === 'LOCAL_ACTION_AGENT_TABS_FULL').length, 15)
  assert.ok((await ws.openTab('other-profile', R)).tab)
  assert.deepEqual(f.log.tabsRemove, [])
})
test('F18-01 healthy 25-create control retains five working tabs and safe eviction', async () => {
  const f = await workerFixture(), ws = f.context.getAgentWorkspace()
  for (let i = 0; i < 25; i++) await ws.openTab('moderation', R)
  assert.equal((await ws.memberTabs('moderation')).length, 5)
  assert.equal(f.log.tabsRemove.length, 20)
})
test('F18-01 named ceiling and wire error are explicit', async () => {
  const { HARD_TAB_CEILING, WORKSPACE_TAB_CAP } = await import('../src/agent-workspace.mjs')
  const { brokerError } = await import('../src/broker-client.js')
  assert.equal(HARD_TAB_CEILING, 2 * WORKSPACE_TAB_CAP)
  assert.equal(HARD_TAB_CEILING, 10)
  assert.equal(brokerError({ code: 'LOCAL_ACTION_AGENT_TABS_FULL' }).code, 'agent_tabs_full')
})
