// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, restartWorker, PANEL } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
const active = [{ frameId: 0, documentId: 'main', result: { active: true, children: 0 } }]
function probe(f, answer = active) {
  const original = f.chrome.scripting.executeScript
  f.chrome.scripting.executeScript = (d, cb) => d.target.allFrames ? cb(typeof answer === 'function' ? answer(d) : answer) : original(d, cb)
}
const reads = ['chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.findElement', 'chrome.waitForSelector', 'chrome.selection.get', 'chrome.frames.list', 'chrome.screenshot']
const writes = ['chrome.click', 'chrome.clickByText', 'chrome.clickAt', 'chrome.type', 'chrome.typeIntoField', 'chrome.keypress', 'chrome.selection.set', 'chrome.clipboard.pasteText', 'chrome.uploadFile']
for (const tool of [...reads, ...writes]) test(`R14 cron activated workspace ${tool} refuses before page dispatch`, async () => {
  const f = await workerFixture({ mode: 'yolo' })
  const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f)
  await assert.rejects(f.run(tool, { tabId: tab.id, selector: 'button', text: 'x', keys: ['Enter'], x: 1, y: 1, start: 0, end: 1 }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  assert.equal(f.log.sent.filter(x => x.message.type === 'hermes-command').length, 0)
  assert.equal(f.log.captured.length, 0)
})
for (const owner of ['other', 'user']) for (const tool of ['chrome.tabs.close', 'chrome.navigate', 'chrome.tabs.reload', 'chrome.click']) test(`R14 ${tool} protects ${owner} tab with my-tabs`, async () => {
  const f = await workerFixture({ mode: 'yolo', mayUseMyTabs: true, links: ['moderation', 'other'] })
  const tab = owner === 'other' ? (await f.context.getAgentWorkspace().openTab('other', R)).tab : f.userTab
  f.tabs.get(tab.id).url = R
  probe(f)
  await assert.rejects(f.run(tool, { tabId: tab.id, url: R + '/next', selector: 'button' }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  assert.deepEqual(f.log.tabsRemove, []); assert.deepEqual(f.log.tabsUpdate, [])
})
for (const answer of [[], [{ frameId: 0, documentId: 'main', result: { active: false, children: 1 } }],
  [{ frameId: 0, documentId: 'main', result: { active: false, children: 1 } }, { frameId: 9, documentId: 'child', result: { active: true, children: 0 } }]]) test(`R14 whole read refuses unknown or iframe activation ${JSON.stringify(answer)}`, async () => {
  const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f, answer)
  await assert.rejects(f.run('chrome.dom.snapshot', { tabId: tab.id }), { code: answer.some(entry => entry.result?.active) ? 'LOCAL_ACTION_USER_USED_TAB' : 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
})
test('R14 blank cron tab is about:blank and can navigate then close', async () => {
  const f = await workerFixture()
  const execute = f.chrome.scripting.executeScript
  f.chrome.scripting.executeScript = (details, cb) => {
    if (f.tabs.get(details.target.tabId)?.url === 'about:blank') {
      f.chrome.runtime.lastError = { message: 'Cannot access contents of about:blank' }; cb(); f.chrome.runtime.lastError = null
    } else execute(details, cb)
  }
  const result = await f.run('chrome.tabs.create')
  assert.equal(f.tabs.get(result.tab.id).url, 'about:blank')
  await f.run('chrome.navigate', { tabId: result.tab.id, url: R })
  await f.run('chrome.tabs.close', { tabId: result.tab.id })
  assert.ok(!f.tabs.has(result.tab.id))
})
for (const reload of [false, true]) test(`R14 blank certification waits for initial load, reload=${reload}`, async () => {
  const f = await workerFixture(), ws = f.context.getAgentWorkspace(), create = f.chrome.windows.create
  f.chrome.windows.create = async props => {
    const win = await create(props), id = win.tabs[0].id
    win.tabs[0].status = 'loading'; f.tabs.get(id).status = 'complete'
    ws.navigated(id, { status: 'loading', url: 'about:blank' })
    if (reload) ws.navigated(id, { status: 'loading' })
    return win
  }
  const created = await f.run('chrome.tabs.create'); probe(f, [])
  if (reload) await assert.rejects(f.run('chrome.tabs.close', { tabId: created.tab.id }), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
  else assert.equal((await f.run('chrome.tabs.close', { tabId: created.tab.id })).action, 'closed')
})
for (const invalidation of ['navigation', 'worker-restart', 'untracked']) test(`R14 blank provenance fails closed after ${invalidation}`, async () => {
  let f = await workerFixture({ mayUseMyTabs: true })
  const created = await f.run('chrome.tabs.create')
  let id = created.tab.id
  if (invalidation === 'navigation') f.context.getAgentWorkspace().navigated(id, { status: 'loading' })
  if (invalidation === 'worker-restart') f = await restartWorker(f)
  if (invalidation === 'untracked') { id = f.userTab.id; f.tabs.get(id).url = 'about:blank' }
  probe(f, [])
  if (invalidation === 'untracked') await assert.rejects(f.run('chrome.navigate', { tabId: id, url: R }), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
  else {
    // 0.3.0 workspace recovery: the unverifiable own tab is never navigated; a fresh agent tab is opened instead.
    const result = await f.run('chrome.navigate', { tabId: id, url: R })
    assert.equal(result.replacedTabId, id); assert.equal(result.recovery, 'fresh_tab'); assert.notEqual(result.tab.id, id)
  }
  assert.deepEqual(f.log.tabsUpdate, [])
})
test('R14 blank departure exception never authorizes a screenshot read', async () => {
  const f = await workerFixture(), created = await f.run('chrome.tabs.create')
  probe(f, [])
  await assert.rejects(f.run('chrome.screenshot', { tabId: created.tab.id }), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
  assert.deepEqual(f.log.captured, [])
})
test('R14 attended read even YOLO asks with current-contents warning then runs once', async () => {
  const f = await workerFixture({ mode: 'yolo' }); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  probe(f)
  const pending = f.run('chrome.dom.snapshot', { tabId: tab.id }, { caller: 'chat' }); pending.catch(() => {})
  for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await new Promise(r => setImmediate(r))
  const card = f.gate.view().pending[0]
  assert.ok(card); assert.match(JSON.stringify(card), /approving shares its current contents/i)
  await f.gate.decide(card.id, 'approve', PANEL)
  assert.ok(await pending)
})
test('R14 user-tab reads retain existing behaviour', async () => {
  const f = await workerFixture({ mode: 'yolo', mayUseMyTabs: true }); f.tabs.get(f.userTab.id).url = R; probe(f)
  assert.ok(await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }))
})
for (const phase of ['before', 'after']) test(`R14 screenshot ${phase} probe discards activation`, async () => {
  const f = await workerFixture(); const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  let activeNow = false, probes = 0
  probe(f, () => [{ frameId: 0, documentId: 'main', result: { active: activeNow || (phase === 'before' && ++probes >= 2), children: 0 } }])
  f.hooks.afterCapture = () => { activeNow = true }
  await assert.rejects(f.run('chrome.screenshot', { tabId: tab.id }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  assert.equal(f.log.captured.length, phase === 'before' ? 0 : 1)
})
for (const tool of ['chrome.tabs.list', 'chrome.tabs.query', 'chrome.windows.list']) test(`R14 ${tool} cannot leak activated agent metadata`, async () => {
  const f = await workerFixture(); await f.context.getAgentWorkspace().openTab('moderation', R); probe(f)
  await assert.rejects(f.run(tool, { includeDetails: true, populate: true }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
})
