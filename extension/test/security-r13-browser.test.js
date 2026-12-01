// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, PANEL } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
const tick = () => new Promise(resolve => setImmediate(resolve))
const inactive = [{ frameId: 0, documentId: 'main', result: { active: false, children: 0 } }]
function probe(f, answer) {
  const original = f.chrome.scripting.executeScript
  f.chrome.scripting.executeScript = (details, cb) => {
    if (!details.target.allFrames) return original(details, cb)
    const result = typeof answer === 'function' ? answer(details) : answer
    if (result === 'hang') return
    if (result instanceof Error) { f.chrome.runtime.lastError = { message: result.message }; cb(); f.chrome.runtime.lastError = null; return }
    cb(result)
  }
}
for (const [name, answer] of Object.entries({ active: [{ ...inactive[0], result: { active: true, children: 0 } }],
  iframe: [{ ...inactive[0], result: { active: false, children: 1 } }, { frameId: 2, documentId: 'child', result: { active: true, children: 0 } }],
  incomplete: [{ ...inactive[0], result: { active: false, children: 1 } }], empty: [], malformed: [{ frameId: 0, result: false }],
  restricted: new Error('Cannot access'), timeout: 'hang' })) {
  test(`R13 cron close refuses ${name} with no removal, including last tab`, async () => {
    const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
    probe(f, answer)
    const error = await f.run('chrome.tabs.close', { tabId: tab.id }).catch(e => e)
    assert.equal(error.code, ['active', 'iframe'].includes(name) ? 'LOCAL_ACTION_USER_USED_TAB' : 'LOCAL_ACTION_TAB_UNVERIFIABLE')
    assert.deepEqual(f.log.tabsRemove, []); assert.ok(f.tabs.has(tab.id))
  })
}
test('R13 eviction skips activated oldest and picks oldest verified inactive', async () => {
  const f = await workerFixture(), ws = f.context.getAgentWorkspace(), tabs = []
  for (let i = 0; i < 5; i++) tabs.push((await ws.openTab('moderation', R + '/' + i)).tab)
  probe(f, d => [{ ...inactive[0], result: { active: d.target.tabId === tabs[1].id, children: 0 } }])
  await f.run('chrome.tabs.create', { url: R + '/new' })
  assert.deepEqual(f.log.tabsRemove, [tabs[2].id]); assert.ok(f.tabs.has(tabs[1].id))
})
for (const caller of ['cron', 'chat']) test(`R13 ${caller} create fails before effects when no inactive eviction exists`, async () => {
  const f = await workerFixture({ mode: 'yolo' }), ws = f.context.getAgentWorkspace()
  for (let i = 0; i < 5; i++) await ws.openTab('moderation', R + '/' + i)
  probe(f, [{...inactive[0],result:{active:true,children:0}}])
  const before = f.log.tabsCreate.length
  const error = await f.run('chrome.tabs.create', { url: R + '/new' }, { caller }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS')
  assert.equal(f.log.tabsCreate.length, before); assert.deepEqual(f.log.tabsRemove, [])
})
test('R13 activation during the final topology read is refused before explicit removal', async () => {
  const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  let armed = false, activated = false; const set = f.chrome.storage.session.set, getAll = f.chrome.windows.getAll
  f.chrome.storage.session.set = async values => { await set(values); if (JSON.stringify(values).includes('remove')) armed = true }
  f.chrome.windows.getAll = async options => { const value = await getAll(options); if (armed && options?.populate) activated = true; return value }
  probe(f, () => [{ ...inactive[0], result: { active: activated, children: 0 } }])
  await assert.rejects(f.run('chrome.tabs.close', { tabId: tab.id }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  assert.deepEqual(f.log.tabsRemove, [])
})
test('R13 activation after durable close record is rechecked before removal', async () => {
  const f = await workerFixture(), ws = f.context.getAgentWorkspace()
  const tab = (await ws.openTab('moderation', R)).tab
  let activated = false; const set = f.chrome.storage.session.set
  f.chrome.storage.session.set = async values => { await set(values); if (values.sidecarUnresolvedVisibility?.records?.length || JSON.stringify(values).includes('remove')) activated = true }
  probe(f, () => [{ ...inactive[0], result: { active: activated, children: 0 } }])
  const error = await f.run('chrome.tabs.close', { tabId: tab.id }).catch(e => e)
  assert.equal(activated, true); assert.equal(error.code, 'LOCAL_ACTION_USER_USED_TAB'); assert.deepEqual(f.log.tabsRemove, [])
})
for (const tool of ['chrome.navigate', 'chrome.tabs.reload']) test(`R13 cron ${tool} refuses activated agent page`, async () => {
  const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f, [{ ...inactive[0], result: { active: true, children: 0 } }])
  const error = await f.run(tool, { tabId: tab.id, ...(tool === 'chrome.navigate' ? { url: R + '/next' } : {}) }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_USER_USED_TAB'); assert.deepEqual(f.log.tabsUpdate, [])
})
test('R13 wire mapper exposes the new fixed code', async () => {
  const { brokerError } = await import('../src/broker-client.js')
  assert.equal(brokerError({ code: 'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS' }).code, 'cap_reached_user_used_tabs')
})
for (const answer of [[], 'hang', [{ ...inactive[0], result: { active: true, children: 0 } }]]) test(`R13 eviction final recheck refuses ${JSON.stringify(answer)}`, async () => {
  const f = await workerFixture(), ws = f.context.getAgentWorkspace()
  for (let i = 0; i < 5; i++) await ws.openTab('moderation', R + '/' + i)
  let armed = false; const set = f.chrome.storage.session.set
  f.chrome.storage.session.set = async values => { await set(values); if (JSON.stringify(values).includes('remove')) armed = true }
  probe(f, () => armed ? answer : inactive)
  const error = await f.run('chrome.tabs.create', { url: R + '/new' }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS'); assert.deepEqual(f.log.tabsRemove, [])
})
test('R13 discarded last agent tab is unknown and never removed', async () => {
  const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  f.tabs.get(tab.id).discarded = true
  await assert.rejects(f.run('chrome.tabs.close', { tabId: tab.id }), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
  assert.deepEqual(f.log.tabsRemove, [])
})
test('R13 complete inactive iframe tree permits cron close', async () => {
  const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f, [{ ...inactive[0], result: { active: false, children: 1, path: [] } }, { frameId: 2, documentId: 'child', result: { active: false, children: 0, path: [0] } }])
  assert.equal((await f.run('chrome.tabs.close', { tabId: tab.id })).action, 'closed')
  assert.deepEqual(f.log.tabsRemove, [tab.id])
})
for (const tool of ['chrome.navigate', 'chrome.tabs.reload']) test(`R13 ${tool} rechecks activation inside visibility queue`, async () => {
  const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  let probes = 0
  probe(f, () => [{ ...inactive[0], result: { active: ++probes > 1, children: 0 } }])
  await assert.rejects(f.run(tool, { tabId: tab.id, ...(tool === 'chrome.navigate' ? { url: R + '/next' } : {}) }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  assert.deepEqual(f.log.tabsUpdate, [])
})
for (const tool of ['chrome.tabs.close', 'chrome.navigate', 'chrome.tabs.reload']) test(`R13 attended Deny ${tool} preserves agent page`, async () => {
  const f = await workerFixture({ mode: 'yolo' }); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f, [])
  const run = f.run(tool, { tabId: tab.id, ...(tool === 'chrome.navigate' ? { url: R + '/next' } : {}) }, { caller: 'chat' }); run.catch(() => {})
  for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await tick()
  await f.gate.decide(f.gate.view().pending[0].id, 'deny', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_DENIED' })
  assert.deepEqual(f.log.tabsRemove, []); assert.deepEqual(f.log.tabsUpdate, [])
})
for (const tool of ['chrome.tabs.close', 'chrome.navigate', 'chrome.tabs.reload']) test(`R13 attended YOLO ${tool} requires explicit prompt warning approval`, async () => {
  const f = await workerFixture({ mode: 'yolo' }); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f, [])
  const run = f.run(tool, { tabId: tab.id, ...(tool === 'chrome.navigate' ? { url: R + '/next' } : {}) }, { caller: 'chat' }); run.catch(() => {})
  for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await tick()
  const card = f.gate.view().pending[0]; assert.ok(card)
  assert.match(JSON.stringify(card), /Leave site\?/); assert.match(JSON.stringify(card), /typing.*clicks? back/i)
  assert.deepEqual(f.log.tabsRemove, []); assert.deepEqual(f.log.tabsUpdate, [])
  await f.gate.decide(card.id, 'approve', PANEL)
  assert.ok(await run)
})
