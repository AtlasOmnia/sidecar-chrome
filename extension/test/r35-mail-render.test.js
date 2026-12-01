// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { pathToFileURL } = require('node:url')
const path = require('node:path')
const { loadOwa } = require('./fixtures/owa-dom')
const { workerFixture } = require('./fixtures/cron-worker')
const CLOUD = 'https://outlook.cloud.microsoft'
const broker = () => import(pathToFileURL(path.resolve(__dirname, '../src/broker-client.js')).href)
const visible = (h, value) => { h.dom.doc.visibilityState = value ? 'visible' : 'hidden'; h.dom.doc.hidden = !value }

test('R35 missing New: safe stage and page visibility, no draft left behind', async () => {
  const h = loadOwa(); visible(h, false)
  h.owa.newMail.setAttribute('aria-label', 'Other')
  const e = await h.send('chrome.mail.draftNew', { body: 'Fixture body' }).catch(e => e)
  assert.deepEqual([e.code, e.stage, e.pageVisible, e.draftLeftBehind], ['MAIL_OP_FAILED', 'new_button', false, undefined])
})
test('R35 compose timeout after New: compose_wait, visibility, possible draft even without root/id', async () => {
  const h = loadOwa(); visible(h, false)
  h.owa.newMail.dispatchEvent = () => true
  const e = await h.send('chrome.mail.draftNew', { body: 'Fixture body', deadlineAt: Date.now() + 1600 }).catch(e => e)
  assert.deepEqual([e.code, e.stage, e.pageVisible, e.draftLeftBehind, e.draftId], ['MAIL_OP_FAILED', 'compose_wait', false, true, undefined])
})
test('R35 fields failure retains stage and draft identity for new and reply', async () => {
  for (const [tool, args] of [['draftNew', { body: 'Fixture body' }], ['draftReply', { id: 'AAQkFIX002', body: 'Fixture reply' }]]) {
    const h = loadOwa({ rejectBody: true }); visible(h, true)
    const e = await h.send('chrome.mail.' + tool, args).catch(e => e)
    assert.deepEqual([e.code, e.stage, e.pageVisible, e.draftLeftBehind], ['MAIL_OP_FAILED', 'fields', true, true])
    assert.match(e.draftId, /^d-[0-9a-f]{24}$/)
  }
})
test('R35 error wire allowlists diagnostic stages, never page-supplied stage text', async () => {
  const { brokerError } = await broker()
  const good = brokerError({ code: 'MAIL_OP_FAILED', stage: 'compose_wait', pageVisible: true, draftLeftBehind: true })
  assert.deepEqual([good.stage, good.pageVisible, good.draftLeftBehind], ['compose_wait', true, true])
  const bad = brokerError({ code: 'MAIL_OP_FAILED', stage: 'Private subject', pageVisible: 'yes' })
  assert.deepEqual([bad.stage, bad.pageVisible], ['unknown', false])
})
test('R35 mail opens a separate small unfocused normal window; generic tabs retain their window and selection', async () => {
  const f = await workerFixture({ profiles: { moderation: { grants: [CLOUD], mayUseMyTabs: false } } })
  const generic = (await f.run('chrome.tabs.create', { url: CLOUD + '/mail/' })).tab
  // A pre-existing generic mail tab must not be reused: it may be hidden behind another agent tab.
  await f.run('chrome.tabs.create', { url: CLOUD + '/mail/?other' })
  const opened = await f.run('chrome.mail.openTab', {})
  const mail = f.tabs.get(opened.tabId)
  assert.notEqual(mail.windowId, generic.windowId)
  assert.equal(mail.active, true)
  const props = f.log.windowsCreate.at(-1)
  assert.deepEqual([props.focused, props.type, props.width, props.height], [false, 'normal', 1280, 800])
  const reused = await f.run('chrome.mail.openTab', {})
  assert.equal(reused.tabId, mail.id)
  const later = (await f.run('chrome.tabs.create', { url: CLOUD + '/mail/?later' })).tab
  assert.equal(later.windowId, generic.windowId)
  assert.notEqual(later.windowId, mail.windowId)
})
