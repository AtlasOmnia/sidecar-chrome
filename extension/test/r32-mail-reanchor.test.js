// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R32 (0.4.1): the Outlook Web adapter re-anchored on the real page structure of the Phase 0 capture (structure only,
// 2026-11-29; the fixture fixtures/owa-dom.js reproduces its shapes with synthetic content). Covers the captured host,
// the version probe on real anchors, list fields derived from the row structure (accessible name parsed defensively,
// inside the extension only), the reading pane by its test ids, the lazily loaded account control, compose by its
// contenteditable/role=textbox body and ComposeSendButton, lane scoping of the real Send and toolbar controls, and the
// draft semantics of a page where opening a blank compose already creates a draft (draftId, draftLeftBehind, never
// discarded).
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { loadOwa, linkOwaTab, ACCOUNT, DISPLAY_NAME } = require('./fixtures/owa-dom')
const { workerFixture } = require('./fixtures/cron-worker')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const iso = text => new Date(text).toISOString()
const CLOUD = 'https://outlook.cloud.microsoft'
const NOT_TOUCHED = h => assert.deepEqual([h.owa.events.sent, h.owa.events.deleted, h.owa.events.moved, h.owa.events.discarded], [0, 0, 0, 0], 'nothing sent, deleted, moved or discarded')

test('R32 host: the captured host outlook.cloud.microsoft (inbox/id/:id route) is served; office.com/office365.com kept', async () => {
  for (const href of [`${CLOUD}/mail/inbox/id/AAQkFIX001`, 'https://outlook.office.com/mail/inbox', 'https://outlook.office365.com/mail/']) {
    const h = loadOwa({ href })
    const ready = await h.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })
    assert.deepEqual([ready.ready, ready.adapter, ready.adapterVersion, ready.signedIn], [true, 'outlook-web', 'owa-cloud-2026-11', 'match'], href)
    assert.equal((await h.send('chrome.mail.list', {})).items.length, 2, href)
  }
})

test('R32 version probe on the real anchors: folder tree with data-folder-name plus the top search box', async () => {
  const h = loadOwa()
  const strip = (selector, attribute) => { for (const node of h.dom.doc.querySelectorAll(selector)) node.removeAttribute(attribute) }
  assert.equal((await h.send('chrome.mail.ready', {})).adapterVersion, 'owa-cloud-2026-11')
  strip('[role="treeitem"]', 'data-folder-name')
  const noFolders = await h.send('chrome.mail.ready', {})
  assert.deepEqual([noFolders.ready, noFolders.reason], [false, 'adapter_version_unknown'])
  const other = loadOwa()
  other.dom.doc.getElementById('topSearchInput').removeAttribute('id')
  assert.equal((await other.send('chrome.mail.ready', {})).reason, 'adapter_version_unknown')
  await assert.rejects(other.send('chrome.mail.list', {}), { code: 'MAIL_ADAPTER_VERSION_UNKNOWN' })
})

test('R32 list fields from the row structure: prefix and category chip are not subject/preview; received from the time title', async () => {
  const h = loadOwa()
  const { items, folder } = await h.send('chrome.mail.list', {})
  assert.equal(folder, 'Inbox')
  assert.deepEqual(items[0], { id: 'AAQkFIX001', from: 'Pat Example <pat.example@contoso.example>', subject: 'Quarterly safety walk', received: iso('Fri 11/27/2026 9:05 AM'), unread: true, hasAttachments: true, snippet: 'Can we move the walk to Thursday?' })
  assert.deepEqual(items[1], { id: 'AAQkFIX002', from: 'Facilities Desk <facilities@contoso.example>', subject: 'Badge reader fixed', received: iso('Thu 11/26/2026 9:30 AM'), unread: false, hasAttachments: false, snippet: 'The east door reader works again.' })
  for (const word of ['External', 'Facilities category', 'Select a message', 'Mark as', 'Flag this']) assert.ok(!JSON.stringify(items).includes(word), word)
  assert.deepEqual(h.owa.events.clicks, [])
})

test('R32 list parses defensively: no accessible name -> unread from the row\'s own read toggle; unparseable time kept as text', async () => {
  const h = loadOwa()
  const row = h.owa.rowOf('AAQkFIX001')
  row.removeAttribute('aria-label')
  row.querySelector('span[title="Fri 11/27/2026 9:05 AM"]').setAttribute('title', 'yesterday-ish')
  const [first] = (await h.send('chrome.mail.list', {})).items
  assert.deepEqual([first.unread, first.received, first.subject], [true, 'yesterday-ish', 'Quarterly safety walk'])
  // A row with no titled sender span still lists (fields null), and never throws.
  for (const span of h.owa.rowOf('AAQkFIX002').querySelectorAll('span[title]')) span.removeAttribute('title')
  const second = (await h.send('chrome.mail.list', {})).items[1]
  assert.deepEqual([second.id, second.from, second.received], ['AAQkFIX002', null, null])
  // Folder names: data-folder-name, then the treeitem title, compared without case or spaces (sentitems = Sent Items).
  assert.equal((await h.send('chrome.mail.list', { folder: 'sentitems' })).folder, 'Sent Items')
  assert.equal((await h.send('chrome.mail.list', { folder: 'SENT ITEMS' })).folder, 'Sent Items')
})

test('R32 reading pane by RecipientWell / SentReceivedSavedTime / role=document; read state restored with the row\'s own toggle', async () => {
  const h = loadOwa()
  const message = await h.send('chrome.mail.open', { id: 'AAQkFIX001' })
  assert.deepEqual([message.subject, message.from, message.to, message.cc, message.received], ['Quarterly safety walk', 'Pat Example <pat.example@contoso.example>', [DISPLAY_NAME], ['Lee Example'], iso('Fri 11/27/2026 9:05 AM')])
  assert.match(message.body_text, /^Hi Jordan,/)
  for (const chrome of ['Reply all', 'Forward', 'More items', 'To:', 'Card']) assert.ok(!message.body_text.includes(chrome), chrome)
  assert.deepEqual([message.wasUnread, message.readStateRestored, h.owa.state.get('AAQkFIX001').unread], [true, true, true])
  assert.deepEqual(h.owa.state.get('AAQkFIX002').unread, false, 'no other row was toggled')
  assert.deepEqual(h.owa.events.clicks, ['row:AAQkFIX001', 'row-read-toggle:AAQkFIX001'])
})

test('R32 account: the lazily loaded account control is opened and closed by chrome_mail_ready only; the probe returns a verdict only', async () => {
  const h = loadOwa({ accountMenu: 'lazy' })
  const probe = expectAccount => h.message({ type: 'hermes-local-account', expectAccount }).then(r => r.result.account)
  assert.equal(await probe(ACCOUNT), 'unknown', 'the header button holds the display name only')
  await assert.rejects(h.send('chrome.mail.list', { __hermesExpectAccount: ACCOUNT }), { code: 'ACCOUNT_UNKNOWN' })
  assert.deepEqual(h.owa.events.clicks, [], 'neither the probe nor a mail op opens the menu')
  const ready = await h.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })
  assert.deepEqual([ready.ready, ready.signedIn], [true, 'match'])
  assert.ok(!JSON.stringify(ready).includes(ACCOUNT) && !JSON.stringify(ready).includes(DISPLAY_NAME), 'no account text in the answer')
  assert.deepEqual(h.owa.events.clicks, ['account-button', 'mectrl-trigger'], 'opened once, closed again')
  assert.equal(h.dom.doc.getElementById('mectrl_main_trigger').getAttribute('aria-expanded'), 'false', 'menu left closed')
  assert.equal(await probe(ACCOUNT), 'match', 'the loaded control stays in the page and is read without clicks')
  assert.equal(await probe('someone.else@contoso.example'), 'mismatch')
  assert.equal((await h.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })).signedIn, 'match')
  assert.equal(h.owa.events.clicks.length, 2, 'no further clicks once loaded')
  // A menu the person left open is read and left open; no click at all.
  const open = loadOwa({ accountMenu: 'open' })
  assert.equal((await open.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })).signedIn, 'match')
  assert.deepEqual(open.owa.events.clicks, [])
  // Another account behind the lazy control: mismatch, still no address in the answer.
  const other = loadOwa({ accountMenu: 'lazy', account: 'someone.else@contoso.example' })
  const answer = await other.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })
  assert.deepEqual([answer.ready, answer.reason, answer.signedIn], [false, 'account_mismatch', 'mismatch'])
  assert.ok(!JSON.stringify(answer).includes('someone.else'))
  // No account control at all: unknown, nothing clicked.
  const none = loadOwa({ accountMenu: 'none' })
  assert.deepEqual([(await none.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })).reason, none.owa.events.clicks], ['account_unknown', []])
})

test('R32 draft_new opens compose only when it has content to type and never for a missing New control', async () => {
  const h = loadOwa()
  for (const empty of [{}, { subject: '', body: '' }, { to: [], cc: [] }, { to: [' '], body: '   ' }]) {
    await assert.rejects(h.send('chrome.mail.draftNew', empty), { code: 'MAIL_DRAFT_EMPTY' }, JSON.stringify(empty))
  }
  assert.deepEqual([h.owa.events.draftsCreated, h.owa.events.clicks], [0, []], 'no compose was opened, so no draft was created')
  h.owa.newMail.setAttribute('aria-label', 'Something else')
  const error = await h.send('chrome.mail.draftNew', { body: 'x' }).catch(e => e)
  assert.equal(error.code, 'MAIL_OP_FAILED')
  assert.equal(error.draftLeftBehind, undefined, 'nothing was opened')
  assert.deepEqual([h.owa.events.draftsCreated, h.owa.events.clicks], [0, []])
  // The New split button's menu half (aria-haspopup) is never used to open compose.
  assert.deepEqual(h.owa.events.clicks.filter(name => name === 'new-menu'), [])
})

test('R32 draft_new reports draftId; a failure after compose opened reports draftLeftBehind with the draftId; never discarded', async () => {
  const ok = loadOwa()
  const created = await ok.send('chrome.mail.draftNew', { subject: 'Walk', body: 'Thursday works.' })
  assert.match(created.draftId, /^d-[0-9a-f]{24}$/)
  assert.equal(ok.owa.events.draftsCreated, 1)
  const h = loadOwa({ rejectBody: true })
  const error = await h.send('chrome.mail.draftNew', { to: ['pat.example@contoso.example'], subject: 'Walk', body: 'Thursday works.' }).catch(e => e)
  assert.equal(error.code, 'MAIL_OP_FAILED')
  assert.equal(error.draftLeftBehind, true)
  assert.match(error.draftId, /^d-[0-9a-f]{24}$/)
  assert.match(error.message, /draft .*left/i)
  assert.deepEqual([h.owa.events.draftsCreated, h.owa.drafts.length], [1, 1], 'the draft OWA created stays in Drafts')
  assert.deepEqual(h.owa.events.clicks, ['new-mail'], 'no Discard, no Send, nothing else')
  NOT_TOUCHED(h)
  // The draft can still be checked and changed with the reported id (no second compose).
  const back = await h.send('chrome.mail.draftReadback', { draftId: error.draftId })
  assert.deepEqual([back.draftId, back.subject, back.to], [error.draftId, 'Walk', ['pat.example@contoso.example']])
  await h.send('chrome.mail.draftUpdate', { draftId: error.draftId, subject: 'Walk (updated)' })
  assert.equal(h.owa.events.draftsCreated, 1)
  // A reply that fails after its compose opened: the same report, with inReplyTo.
  const reply = await loadOwa({ rejectBody: true }).send('chrome.mail.draftReply', { id: 'AAQkFIX002', body: 'Thanks.' }).catch(e => e)
  assert.deepEqual([reply.code, reply.draftLeftBehind, /^d-[0-9a-f]{24}$/.test(reply.draftId)], ['MAIL_OP_FAILED', true, true])
})

test('R32 draftLeftBehind and draftId reach the broker error (validated); other fields do not', async () => {
  const { brokerError } = await load('src/broker-client.js')
  const good = brokerError(Object.assign(new Error('x'), { code: 'MAIL_OP_FAILED', draftLeftBehind: true, draftId: 'd-0123456789abcdef01234567' }))
  assert.deepEqual([good.code, good.draftLeftBehind, good.draftId], ['mail_op_failed', true, 'd-0123456789abcdef01234567'])
  const bad = brokerError(Object.assign(new Error('x'), { code: 'MAIL_OP_FAILED', draftLeftBehind: 'yes', draftId: 'Quarterly safety walk' }))
  assert.deepEqual([bad.draftLeftBehind, bad.draftId], [undefined, undefined])
  const other = brokerError(Object.assign(new Error('x'), { code: 'LOCAL_ACTION_DENIED', draftLeftBehind: true, draftId: 'd-0123456789abcdef01234567' }))
  assert.deepEqual([other.draftLeftBehind, other.draftId], [undefined, undefined], 'only mail error codes carry them')
  assert.equal(brokerError(Object.assign(new Error('x'), { code: 'MAIL_DRAFT_EMPTY' })).code, 'invalid_args')
})

async function laneWorker(options, owa = {}) {
  const page = loadOwa({ href: `${CLOUD}/mail/inbox`, ...owa })
  const f = await workerFixture({ profiles: { moderation: { grants: [CLOUD], grantOptions: { [CLOUD]: options }, mayUseMyTabs: false } } })
  f.chrome.tabs.sendMessage = (tabId, message, opts, cb) => { f.log.sent.push({ tabId, message }); page.listener(message, {}, typeof opts === 'function' ? opts : cb) }
  linkOwaTab(f, page)
  const tab = (await f.run('chrome.tabs.create', { url: `${CLOUD}/mail/inbox` })).tab
  const call = (tool, args = {}) => f.run(tool, { tabId: tab.id, ...(['chrome.click', 'chrome.clickByText', 'chrome.findElement'].includes(tool) ? { visual: false } : {}), ...args })
  return { f, page, call, commands: () => f.log.sent.filter(item => item.message.type === 'hermes-command').map(item => item.message.commandId) }
}

test('R32 lane regression on the real controls: ComposeSendButton, Ribbon* and Floatie* toolbar elements unreachable in draft and read lanes', async () => {
  for (const lane of ['draft', 'read']) {
    const w = await laneWorker({ lane, expectAccount: ACCOUNT })
    // Open a compose the way a person would (page side), so the real Send and toolbars exist.
    w.page.owa.newMail.click()
    const clicks = w.page.owa.events.clicks.length
    const before = w.commands().length
    for (const [tool, args] of [
      ['chrome.click', { selector: '[data-testid="ComposeSendButton"]' }], ['chrome.click', { selector: '[data-testid="ComposeSendButton"] button' }],
      ['chrome.click', { selector: '[data-testid="ComposeSendButton"] button[aria-haspopup="menu"]' }],
      ['chrome.click', { selector: '[data-automation-type="RibbonSplitButton"]' }], ['chrome.click', { selector: '[data-automation-type="RibbonButton"]' }],
      ['chrome.click', { selector: '[data-automation-type="RibbonToggleButton"]' }], ['chrome.click', { selector: '[data-automation-type="RibbonFlyoutAnchor"]' }],
      ['chrome.click', { selector: '[data-automation-type="FloatieToggleButton"]' }], ['chrome.click', { selector: '[data-automation-type="FloatieSplitButton"]' }],
      ['chrome.click', { selector: 'button[aria-label="Discard"]' }], ['chrome.clickByText', { text: 'Send' }],
      ['chrome.keypress', { selector: '[role="textbox"][contenteditable="true"]', keys: ['Control', 'Enter'] }],
      ['chrome.type', { selector: '[role="textbox"][contenteditable="true"]', text: 'x' }], ['chrome.typeIntoField', { label: 'Subject', text: 'x' }]
    ]) await assert.rejects(w.call(tool, args), { code: 'LOCAL_ACTION_LANE_REFUSED' }, `${lane} ${tool} ${JSON.stringify(args)}`)
    assert.equal(w.commands().length, before, `${lane}: no refused command reached the page`)
    assert.equal(w.page.owa.events.clicks.length, clicks, `${lane}: no click reached the page`)
    NOT_TOUCHED(w.page)
    // The content script agrees: none of them is a navigation target.
    for (const selector of ['[data-testid="ComposeSendButton"] button', '[data-automation-type="RibbonSplitButton"]', '[data-automation-type="FloatieToggleButton"]', 'button[aria-label="Discard"]']) {
      const probe = await w.page.message({ type: 'hermes-local-lane', commandId: 'chrome.click', parameters: { selector } })
      assert.equal(probe.result.inNavRegion, false, selector)
    }
    // Plain list navigation still works on the real row.
    await w.call('chrome.click', { selector: '[data-convid="AAQkFIX002"]' })
    assert.equal(w.page.owa.events.clicks.at(-1), 'row:AAQkFIX002')
  }
})

test('R32 draftLeftBehind through the real worker on a draft lane: the error carries the draftId; readback works on it', async () => {
  const w = await laneWorker({ lane: 'draft', expectAccount: ACCOUNT }, { rejectBody: true })
  const error = await w.call('chrome.mail.draftNew', { subject: 'S', body: 'B' }).catch(e => e)
  assert.equal(error.code, 'MAIL_OP_FAILED')
  assert.equal(error.draftLeftBehind, true)
  assert.match(error.draftId, /^d-[0-9a-f]{24}$/)
  const { brokerError } = await load('src/broker-client.js')
  assert.deepEqual([brokerError(error).draftLeftBehind, brokerError(error).draftId], [true, error.draftId])
  assert.equal((await w.call('chrome.mail.draftReadback', { draftId: error.draftId })).subject, 'S')
  await assert.rejects(w.call('chrome.mail.draftNew', {}), error => error.code === 'MAIL_DRAFT_EMPTY' || error.code === 'invalid_args')
  assert.deepEqual([w.page.owa.events.draftsCreated, w.page.owa.events.discarded, w.page.owa.events.sent], [1, 0, 0])
})
