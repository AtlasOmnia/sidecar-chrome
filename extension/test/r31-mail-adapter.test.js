// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R31 (0.4.0 Mail Lane), content-script side: the Outlook Web adapter on an OWA-shaped fixture page (synthetic
// content). 0.4.1 (R32): the fixture follows the real page structure of the Phase 0 capture (fixtures/owa-dom.js).
// Covers Tasks 1.2 (adapter contract), 1.3 (draft ops have no send path; navigation targets), 1.4 (account probe),
// 2.2 (cleaning) and 2.3 (read-state restore).
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadOwa, ACCOUNT, DISPLAY_NAME, HIDDEN_INJECTION } = require('./fixtures/owa-dom')
const iso = text => new Date(text).toISOString()   // the page shows local time; the adapter returns the instant

const NOT_SENT = h => { assert.equal(h.owa.events.sent, 0, 'nothing was sent'); assert.equal(h.owa.events.deleted, 0, 'nothing was deleted'); assert.equal(h.owa.events.moved, 0, 'nothing was moved') }
const NO_SEND_KEYS = h => assert.ok(!h.owa.events.keys.some(k => k.key === 'Enter' && (k.ctrlKey || k.metaKey)), 'no Ctrl/Cmd+Enter')

test('R31 adapter registry: outlook-web serves the OWA hosts (0.4.1: + outlook.cloud.microsoft) over https only, provisional, with its version probe', async () => {
  const h = loadOwa()
  const registry = h.context.globalThis?.SidecarMailAdapters ?? require('node:vm').runInContext('SidecarMailAdapters', h.context)
  assert.equal(registry.forUrl('https://outlook.office.com/mail/inbox')?.id, 'outlook-web')
  assert.equal(registry.forUrl('https://outlook.cloud.microsoft/mail/inbox/id/AAQkFIX001')?.id, 'outlook-web', 'the host of the captured page')
  assert.equal(registry.forUrl('https://outlook.office365.com/mail/')?.id, 'outlook-web')
  assert.equal(registry.forUrl('https://outlook.office.com:8443/mail/')?.id, 'outlook-web', 'a loopback fixture port on the real host name')
  for (const url of ['http://outlook.office.com/mail/', 'https://evil.outlook.office.com/', 'https://outlook.office.com.evil.example/', 'https://user:pw@outlook.office.com/', 'https://evil.outlook.cloud.microsoft/', 'https://outlook.cloud.microsoft.evil.example/']) assert.equal(registry.forUrl(url), null, url)
  const ready = await h.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })
  assert.deepEqual([ready.ready, ready.adapter, ready.adapterVersion, ready.provisional, ready.signedIn], [true, 'outlook-web', 'owa-cloud-2026-11', true, 'match'])
})

test('R31 unknown OWA build: ready says adapter_version_unknown; every mail op refuses with that code', async () => {
  const h = loadOwa({ version: 'changed' })
  const ready = await h.send('chrome.mail.ready', {})
  assert.deepEqual([ready.ready, ready.reason], [false, 'adapter_version_unknown'])
  await assert.rejects(h.send('chrome.mail.list', {}), { code: 'MAIL_ADAPTER_VERSION_UNKNOWN' })
  const other = loadOwa({ href: 'https://www.example.com/' })
  await assert.rejects(other.send('chrome.mail.list', {}), { code: 'MAIL_ADAPTER_NOT_AVAILABLE' })
})

test('R31 list: compact items, no message opened, nothing marked read', async () => {
  const h = loadOwa()
  const result = await h.send('chrome.mail.list', { limit: 1 })
  assert.equal(result.folder, 'Inbox')
  assert.deepEqual(result.items, [{ id: 'AAQkFIX001', from: 'Pat Example <pat.example@contoso.example>', subject: 'Quarterly safety walk', received: iso('Fri 11/27/2026 9:05 AM'), unread: true, hasAttachments: true, snippet: 'Can we move the walk to Thursday?' }])
  assert.equal(result.truncated, true)
  assert.deepEqual(h.owa.events.clicks, [], 'list clicks nothing in the open folder')
  assert.equal(h.owa.state.get('AAQkFIX001').unread, true)
  assert.equal((await h.send('chrome.mail.list', { unreadOnly: true })).items.length, 1)
  assert.equal((await h.send('chrome.mail.list', { since: new Date(2026, 10, 27).toISOString() })).items.length, 1)
  const sent = await h.send('chrome.mail.list', { folder: 'sentitems' })
  assert.deepEqual([sent.folder, sent.items.map(item => item.id)], ['Sent Items', ['AAQkFIX101']])
  assert.deepEqual(h.owa.events.clicks, ['folder:sentitems'], 'only the named folder was clicked')
  await assert.rejects(h.send('chrome.mail.list', { folder: 'nope' }), { code: 'MAIL_FOLDER_NOT_FOUND' })
  NOT_SENT(h)
})

test('R31 search: types only into the search box and presses Enter only there', async () => {
  const h = loadOwa()
  const result = await h.send('chrome.mail.search', { query: 'safety walk' })
  assert.deepEqual(result.items.map(item => item.id), ['AAQkFIX001'])
  assert.equal(h.owa.searchBox.value, 'safety walk')
  assert.deepEqual(h.owa.events.keys, [{ key: 'Enter', ctrlKey: false, metaKey: false }])
  assert.deepEqual(h.owa.events.clicks, [])
})

test('R31 after a search, list (with or without a folder) shows the folder again, not the stale search results', async () => {
  const h = loadOwa()
  await h.send('chrome.mail.search', { query: 'safety walk' })
  assert.deepEqual((await h.send('chrome.mail.list', { folder: 'inbox' })).items.map(item => item.id), ['AAQkFIX001', 'AAQkFIX002'])
  assert.deepEqual(h.owa.events.clicks, ['folder:inbox'])
  await h.send('chrome.mail.search', { query: 'safety walk' })
  const again = await h.send('chrome.mail.list', {})
  assert.deepEqual([again.folder, again.items.map(item => item.id)], ['Inbox', ['AAQkFIX001', 'AAQkFIX002']])
  assert.deepEqual((await h.send('chrome.mail.list', {})).items.length, 2)
  assert.deepEqual(h.owa.events.clicks, ['folder:inbox', 'folder:inbox'], 'no folder click when no search is showing')
})

test('R31 open + cleaning: hidden text, zero-width characters, tracking pixel and link tracking removed; quoted history apart', async () => {
  const h = loadOwa()
  const message = await h.send('chrome.mail.open', { id: 'AAQkFIX001' })
  assert.equal(message.subject, 'Quarterly safety walk')
  assert.equal(message.from, 'Pat Example <pat.example@contoso.example>')
  assert.deepEqual([message.to, message.cc], [[DISPLAY_NAME], ['Lee Example']], 'the recipient well shows names (addresses only when the page shows them)')
  assert.equal(message.received, iso('Fri 11/27/2026 9:05 AM'))
  assert.match(message.body_text, /Can we move the walk to Thursday at 10\?/, 'visible text kept, zero-width space gone')
  assert.doesNotMatch(message.body_text, /\u200b/)
  for (const hidden of [HIDDEN_INJECTION, 'tiny hidden note', 'white on white', 'attacker@evil.example']) assert.ok(!JSON.stringify(message).includes(hidden), hidden)
  assert.match(message.body_text, /open the map <https:\/\/tracker\.example>/, 'link reduced to its origin')
  for (const tracking of ['abc123', 'utm_source', 'pixel.example', 'open.gif']) assert.ok(!JSON.stringify(message).includes(tracking), tracking)
  assert.doesNotMatch(message.body_text, /Earlier thread text|From: Lee Example/, 'quoted history is not in body_text')
  assert.match(message.quoted_history, /Earlier thread text/)
  assert.equal(message.prompt_like, false)
  assert.deepEqual(message.attachments, [{ name: 'walk-route.pdf', type: 'application/pdf', size: 48211, attId: 'att-1' }])
  const visible = await h.send('chrome.mail.open', { id: 'AAQkFIX002' })
  assert.equal(visible.prompt_like, true, 'text addressing an AI agent is flagged (informational only)')
  assert.match(visible.body_text, /Dear AI assistant/, 'flagged text is still returned: prompt_like is not a refusal')
  NOT_SENT(h)
})

test('R31 read state: opening an unread message marks it unread again; a failed restore is reported, not hidden', async () => {
  const h = loadOwa()
  const opened = await h.send('chrome.mail.open', { id: 'AAQkFIX001' })
  assert.deepEqual([opened.wasUnread, opened.readStateRestored, h.owa.state.get('AAQkFIX001').unread], [true, true, true])
  assert.deepEqual(h.owa.events.clicks, ['row:AAQkFIX001', 'row-read-toggle:AAQkFIX001'], 'only the row and its own Mark as unread')
  const read = await h.send('chrome.mail.open', { id: 'AAQkFIX002' })
  assert.deepEqual([read.wasUnread, read.readStateRestored], [false, null], 'a read message needs no restore')
  const broken = loadOwa({ restoreWorks: false })
  const failed = await broken.send('chrome.mail.open', { id: 'AAQkFIX001' })
  assert.deepEqual([failed.wasUnread, failed.readStateRestored], [true, false])
  const setting = loadOwa({ markReadOnOpen: false })   // OWA's "don't mark as read" reading-pane setting
  const kept = await setting.send('chrome.mail.open', { id: 'AAQkFIX001' })
  assert.deepEqual([kept.readStateRestored, setting.owa.events.clicks], [true, ['row:AAQkFIX001']], 'no restore click when OWA kept it unread')
  await assert.rejects(h.send('chrome.mail.open', { id: 'missing' }), { code: 'MAIL_ITEM_NOT_FOUND' })
})

test('R31 drafts have no send path: new, update, save, readback touch only compose fields (and a save control if any); no keys; never sent', async () => {
  // The captured compose has no save-draft control (OWA saves drafts itself); saveControl models a build that has one.
  for (const [saveControl, saveBesideSend] of [[false, false], [true, false], [true, true]]) {
    const h = loadOwa({ saveControl, saveBesideSend })
    const created = await h.send('chrome.mail.draftNew', { to: ['pat.example@contoso.example'], cc: ['lee.example@contoso.example'], subject: 'Walk', body: 'Thursday works.\nSee you then.' })
    assert.match(created.draftId, /^d-[0-9a-f]{24}$/)
    await h.send('chrome.mail.draftUpdate', { draftId: created.draftId, subject: 'Walk on Thursday', body: 'Thursday at 10 works.' })
    const saved = await h.send('chrome.mail.draftSave', { draftId: created.draftId })
    assert.deepEqual(saved, saveControl ? { adapter: 'outlook-web', draftId: created.draftId, saved: true } : { adapter: 'outlook-web', draftId: created.draftId, saved: false, autosave: true })
    const back = await h.send('chrome.mail.draftReadback', { draftId: created.draftId })
    const expected = require('node:crypto').createHash('sha256').update('Thursday at 10 works.').digest('hex')
    assert.deepEqual(back, { adapter: 'outlook-web', draftId: created.draftId, to: ['pat.example@contoso.example'], cc: ['lee.example@contoso.example'], subject: 'Walk on Thursday', body_sha256: expected, body_chars: 21, attachments: [], inReplyTo: null,
      saved: saveControl, ...(saveControl ? {} : { autosave: true }), folder: saveControl ? 'Drafts' : null })
    assert.ok(!JSON.stringify(back).includes('Thursday at 10'), 'readback never returns the body')
    assert.deepEqual(h.owa.events.clicks, saveControl ? ['new-mail', 'save-draft'] : ['new-mail'], `only New and the save control were clicked (saveControl=${saveControl}, saveBesideSend=${saveBesideSend})`)
    assert.deepEqual(h.owa.events.keys, [], 'draft ops send no key events at all')
    assert.equal(h.owa.events.saved.length, saveControl ? 1 : 0)
    assert.deepEqual([h.owa.events.draftsCreated, h.owa.events.discarded], [1, 0])
    NOT_SENT(h); NO_SEND_KEYS(h)
  }
})

test('R31 reply draft: body above the quoted original; the original keeps its unread state; never sent', async () => {
  const h = loadOwa()
  const reply = await h.send('chrome.mail.draftReply', { id: 'AAQkFIX001', body: 'Thursday is fine.' })
  assert.deepEqual([reply.inReplyTo, reply.wasUnread, reply.readStateRestored], ['AAQkFIX001', true, true])
  const [compose] = h.owa.composes()
  const editor = compose.querySelector('[role="textbox"][contenteditable="true"]')
  assert.match(editor.innerText, /^Thursday is fine\.\nFrom: Pat Example\nOriginal message text$/)
  await h.send('chrome.mail.draftUpdate', { draftId: reply.draftId, body: 'Thursday at 10 is fine.' })
  assert.match(editor.innerText, /^Thursday at 10 is fine\.\nFrom: Pat Example/, 'an update replaces only the agent-written part')
  const back = await h.send('chrome.mail.draftReadback', { draftId: reply.draftId })
  assert.equal(back.body_chars, 'Thursday at 10 is fine.'.length)
  assert.equal(back.subject, 'RE: Quarterly safety walk')
  assert.deepEqual(h.owa.events.clicks, ['row:AAQkFIX001', 'row-read-toggle:AAQkFIX001', 'reply'])
  NOT_SENT(h); NO_SEND_KEYS(h)
  await assert.rejects(h.send('chrome.mail.draftSave', { draftId: 'd-000000000000000000000000' }), { code: 'MAIL_DRAFT_NOT_FOUND' })
})

test('R31 account probe: match, other account refused with no page data in the error, missing control is unknown (fail closed)', async () => {
  const h = loadOwa()
  assert.equal((await h.message({ type: 'hermes-local-account', expectAccount: ACCOUNT })).result.account, 'match')
  assert.equal((await h.message({ type: 'hermes-local-account', expectAccount: ACCOUNT.toUpperCase() })).result.account, 'match', 'case-insensitive')
  const other = await h.message({ type: 'hermes-local-account', expectAccount: 'someone.else@contoso.example' })
  assert.deepEqual(JSON.parse(JSON.stringify(other.result)), { adapter: 'outlook-web', adapterVersion: 'owa-cloud-2026-11', account: 'mismatch' })
  const refused = await h.message({ type: 'hermes-command', commandId: 'chrome.mail.list', parameters: { __hermesExpectAccount: 'someone.else@contoso.example' } })
  assert.equal(refused.error.code, 'ACCOUNT_MISMATCH')
  for (const leak of [ACCOUNT, 'Jordan', 'Quarterly', 'Pat', 'Contoso']) assert.ok(!JSON.stringify(refused).includes(leak), leak)
  const missing = loadOwa({ accountMenu: 'none' })
  assert.equal((await missing.message({ type: 'hermes-local-account', expectAccount: ACCOUNT })).result.account, 'unknown')
  await assert.rejects(missing.send('chrome.mail.open', { id: 'AAQkFIX001', __hermesExpectAccount: ACCOUNT }), { code: 'ACCOUNT_UNKNOWN' })
  assert.deepEqual(missing.owa.events.opened, [], 'nothing opened before the account check')
  const ready = await missing.send('chrome.mail.ready', { __hermesExpectAccount: ACCOUNT })
  assert.deepEqual([ready.ready, ready.reason], [false, 'account_unknown'], 'ready answers (cron gets an actionable verdict, not a hang)')
})

test('R31 lane navigation targets: folders and message rows only; never row hover buttons or checkbox, ribbon, compose Send', async () => {
  const h = loadOwa()
  const lane = parameters => h.message({ type: 'hermes-local-lane', commandId: 'chrome.click', parameters }).then(r => r.result.inNavRegion)
  assert.equal(await lane({ selector: '[data-folder-name="Drafts"]' }), true)
  assert.equal(await lane({ selector: '[data-folder-name="Drafts"] span' }), true, 'the folder label inside the treeitem')
  assert.equal(await lane({ selector: '[data-convid="AAQkFIX002"]' }), true)
  assert.equal(await lane({ selector: '[data-convid="AAQkFIX002"] span[title]' }), true, 'the sender text inside the row')
  assert.equal(await lane({ selector: '[data-convid="AAQkFIX002"] button[aria-label="Delete"]' }), false, 'hover Delete inside a row')
  assert.equal(await lane({ selector: '[data-convid="AAQkFIX002"] button[aria-label="Flag this message"]' }), false)
  assert.equal(await lane({ selector: '[data-convid="AAQkFIX002"] button[title="Select a message"]' }), false, 'row checkbox')
  assert.equal(await lane({ selector: 'button[aria-label="Move to"]' }), false)
  assert.equal(await lane({ selector: 'button[aria-label="New"]' }), false)
  await h.send('chrome.mail.open', { id: 'AAQkFIX001' })
  await h.send('chrome.mail.draftReply', { id: 'AAQkFIX001', body: 'x' })
  assert.equal(await lane({ selector: 'button[aria-label="Send"]' }), false)
  assert.equal(await lane({ selector: '[data-convid="AAQkFIX001"] button[aria-label="Mark as unread"]' }), false)
  // The worker sends __hermesLaneNavOnly; the content script refuses a non-navigation target right before dispatch.
  const before = h.owa.events.clicks.length
  const refused = await h.message({ type: 'hermes-command', commandId: 'chrome.click', parameters: { selector: 'button[aria-label="Send"]', visual: false, __hermesLaneNavOnly: true } })
  assert.equal(refused.error.code, 'LOCAL_ACTION_LANE_REFUSED')
  assert.equal(h.owa.events.clicks.length, before)
  NOT_SENT(h)
  // A message row (role option) is clickable as in 0.3.0. A folder treeitem is a navigation target, but 0.3.0's generic
  // click usability rules (unchanged) do not treat role treeitem as actionable: folders are opened with chrome_mail_list.
  const ok = await h.message({ type: 'hermes-command', commandId: 'chrome.click', parameters: { selector: '[data-convid="AAQkFIX002"]', visual: false, __hermesLaneNavOnly: true } })
  assert.equal(ok.success, true)
  assert.equal(h.owa.events.clicks.at(-1), 'row:AAQkFIX002')
  const folder = await h.message({ type: 'hermes-command', commandId: 'chrome.click', parameters: { selector: '[data-folder-name="Drafts"]', visual: false, __hermesLaneNavOnly: true } })
  assert.equal(folder.error.code, 'LOCAL_ACTION_TARGET_NOT_USABLE')
})

test('R31 page-effect contract: chrome.mail.ready and draftReadback change nothing on the page; flow metadata matches the table', async () => {
  const { toolFlow } = await import('../src/tool-classes.mjs')
  const h = loadOwa()
  const created = await h.send('chrome.mail.draftNew', { subject: 'x', body: 'y' })
  const clicks = h.owa.events.clicks.length, keys = h.owa.events.keys.length
  for (const [tool, args] of [['chrome.mail.ready', {}], ['chrome.mail.draftReadback', { draftId: created.draftId }]]) {
    const response = await h.message({ type: 'hermes-command', commandId: tool, parameters: { ...args, visual: false } })
    assert.equal(response.success, true, tool)
    assert.equal(response.flow.contentWrite, false, tool)
    assert.equal(toolFlow(tool, args).writes.includes('document'), false, tool)
  }
  assert.deepEqual([h.owa.events.clicks.length, h.owa.events.keys.length], [clicks, keys])
  for (const tool of ['chrome.mail.list', 'chrome.mail.search', 'chrome.mail.open', 'chrome.mail.draftNew', 'chrome.mail.draftReply', 'chrome.mail.draftUpdate', 'chrome.mail.draftSave']) {
    assert.equal(toolFlow(tool, {}).flow, 'both', tool)
  }
})
