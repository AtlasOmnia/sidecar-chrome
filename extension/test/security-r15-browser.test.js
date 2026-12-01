// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, restartWorker, PANEL } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
function activation(f, active) {
  const original = f.chrome.scripting.executeScript
  f.chrome.scripting.executeScript = (d, cb) => d.target.allFrames && !d.args ? cb([{frameId: 0, documentId: 'main', result: {active, children: 0}}]) : original(d, cb)
}
for (const change of ['navigate', 'reload', 'back', 'discard', 'worker']) test(`R15 tab quarantine survives ${change}`, async () => {
  let f = await workerFixture()
  const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  activation(f, true)
  await assert.rejects(f.run('chrome.dom.snapshot', {tabId: tab.id}), {code: 'LOCAL_ACTION_USER_USED_TAB'})
  activation(f, false)
  f.tabs.get(tab.id).url = R + '/new?PRIVATE_MARKER'
  if (change === 'discard') f.tabs.get(tab.id).discarded = true
  if (change === 'worker') f = await restartWorker(f)
  await assert.rejects(f.run(change === 'discard' ? 'chrome.tabs.activate' : 'chrome.dom.snapshot', {tabId: tab.id}), {code: 'LOCAL_ACTION_USER_USED_TAB'})
})
test('R15 missing session record on pre-existing workspace fails closed', async () => {
  let f = await workerFixture()
  const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  for (const key of Object.keys(f.session)) if (key !== 'sidecarBrowserSession') delete f.session[key]
  f = await restartWorker(f)
  await assert.rejects(f.run('chrome.dom.snapshot', {tabId: tab.id}), {code: 'LOCAL_ACTION_TAB_UNVERIFIABLE'})
})
test('R15 cron foreign downloads omitted even with my-tabs', async () => {
  const f = await workerFixture({mayUseMyTabs: true})
  f.downloads.push({id: 91, url: R + '/PRIVATE_MARKER', filename: 'PRIVATE_MARKER.txt', state: 'complete'})
  const result = await f.run('chrome.downloads.list')
  assert.equal(result.downloads.length, 0)
})
for (const title of ['PRIVATE*', 'different*']) test(`R15 title predicate cannot distinguish quarantine ${title}`, async () => {
  const f = await workerFixture()
  const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  f.tabs.get(tab.id).title = 'PRIVATE_MARKER'
  activation(f, true)
  const result = await f.run('chrome.tabs.query', {includeDetails: true, title})
  assert.equal(result.tabs.length, 0)
})
for (const tool of ['chrome.tabs.list', 'chrome.tabs.query', 'chrome.windows.list']) test(`R15 late workspace member is guarded by ${tool}`, async () => {
  const f = await workerFixture()
  await f.context.getAgentWorkspace().openTab('moderation', R)
  const authorize = f.gate.authorize
  let added
  f.gate.authorize = async (...args) => {
    const result = await authorize(...args)
    added = (await f.context.getAgentWorkspace().openTab('moderation', R + '/PRIVATE_MARKER')).tab
    activation(f, true)
    return result
  }
  await assert.rejects(f.run(tool, {includeDetails: true, populate: true}), {code: 'LOCAL_ACTION_USER_USED_TAB'})
  assert.ok(added)
})
async function pendingCard(f) {
  for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await new Promise(r => setImmediate(r))
  assert.equal(f.gate.view().pending.length, 1)
  return f.gate.view().pending[0]
}
test('R15 attended detailed list names tabs and refuses changed approved document', async () => {
  const f = await workerFixture({mode: 'yolo'})
  const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
  activation(f, true)
  const promise = f.run('chrome.tabs.list', {includeDetails: true}, {caller: 'chat'}); promise.catch(() => {})
  const card = await pendingCard(f)
  assert.ok(card.targets.some(target => target.tabId === tab.id && target.site.includes('reddit.com')))
  f.tabs.get(tab.id).url = R + '/replacement'
  await f.gate.decide(card.id, 'approve', PANEL)
  await assert.rejects(promise, {code: 'LOCAL_ACTION_TARGET_CHANGED'})
})
test('R15 attended foreign-download card names items; approval releases metadata', async () => {
  const f = await workerFixture({mode: 'yolo'})
  f.downloads.push({id: 91, url: R + '/report', filename: '/private/report.txt', state: 'complete'})
  const promise = f.run('chrome.downloads.list', {}, {caller: 'chat'}); promise.catch(() => {})
  const card = await pendingCard(f)
  assert.equal(card.downloads[0].id, 91)
  assert.equal(card.downloads[0].filename, 'report.txt')
  await f.gate.decide(card.id, 'approve', PANEL)
  assert.equal((await promise).downloads[0].id, 91)
})
test('R15 owned-download attribution is profile-specific and persisted before return', async () => {
  const f = await workerFixture()
  f.chrome.downloads.download = async () => 42
  await f.context.startSidecarDownload('other', {url: R + '/report'})
  f.downloads.push({id:42, url:R + '/report', filename:'report.txt', state:'complete'})
  assert.equal((await f.run('chrome.downloads.list')).downloads.length, 0)
  await f.context.startSidecarDownload('moderation', {url:R + '/report'})
  assert.equal((await f.run('chrome.downloads.list')).downloads[0].id, 42)
})
