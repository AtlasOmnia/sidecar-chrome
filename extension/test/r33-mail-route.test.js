// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R33 (0.4.2): live findings of 0.4.1 on the real Outlook app (outlook.cloud.microsoft, real cron scheduler, local model).
//  1. chrome_mail_open answered target_changed: opening a message is a same-document route change /mail/ ->
//     /mail/inbox/id/:id made by the adapter's own row click; the content script compared the exact approved URL.
//  2. After a reload in a background tab the virtualised list rendered no rows for >30 s while its listbox existed; an
//     empty row list must not be read as "no mail".
//  3. A small local model could not manage tabs (it called chrome_tabs_create by a name the toolset did not offer and
//     never closed its tab): the mail tools now open, reuse and close the profile's own mail tab themselves.
// The fixture (fixtures/owa-dom.js) models the real behaviour: pushState on row/folder clicks, the reading pane rendered
// on a later task, the listbox's aria-activedescendant, unread signals from the accessible name and the row's toggle.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { loadOwa, linkOwaTab, ACCOUNT } = require('./fixtures/owa-dom')
const { workerFixture } = require('./fixtures/cron-worker')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const CLOUD = 'https://outlook.cloud.microsoft'
const OFFICE = 'https://outlook.office.com'
const START = `${CLOUD}/mail/`
const approvedAt = h => ({ __hermesApprovedDocumentUrl: h.dom.win.location.href })
const soon = ms => ({ deadlineAt: Date.now() + ms })

// ---------- 1. the expected route change of the adapter's own click ----------
test('R33 open: the row click routes /mail/ -> /mail/inbox/id/:id and re-renders the pane; open returns the message', async () => {
  const h = loadOwa({ href: START })
  const message = await h.send('chrome.mail.open', { id: 'AAQkFIX001', ...approvedAt(h) })
  assert.equal(message.subject, 'Quarterly safety walk')
  assert.match(message.body_text, /^Hi Jordan,/)
  assert.match(h.dom.win.location.href, /^https:\/\/outlook\.cloud\.microsoft\/mail\/inbox\/id\/AQMk/, 'the page routed')
  assert.deepEqual([message.wasUnread, message.readStateRestored, h.owa.state.get('AAQkFIX001').unread], [true, true, true])
  assert.deepEqual(h.owa.events.clicks, ['row:AAQkFIX001', 'row-read-toggle:AAQkFIX001'], 'one row click, then its own toggle')
  // The next operation starts from the routed URL (the worker binds the document's current URL) and works too.
  const again = await h.send('chrome.mail.open', { id: 'AAQkFIX002', ...approvedAt(h) })
  assert.deepEqual([again.subject, again.wasUnread, again.readStateRestored], ['Badge reader fixed', false, null])
})

test('R33 folder and search routes of the adapter\'s own clicks are part of the operation too', async () => {
  const h = loadOwa({ href: START })
  const sent = await h.send('chrome.mail.list', { folder: 'sentitems', ...approvedAt(h) })
  assert.deepEqual([sent.folder, sent.items.map(item => item.id)], ['Sent Items', ['AAQkFIX101']])
  assert.equal(h.dom.win.location.href, `${CLOUD}/mail/sentitems`)
  const inbox = await h.send('chrome.mail.list', { folder: 'inbox', ...approvedAt(h) })
  assert.equal(inbox.items.length, 2)
})

test('R33 unexpected changes stay target_changed: changed before the operation, a different message, a route out of mail', async () => {
  // The page moved on before the operation started (the person, or the app itself): nothing is clicked.
  const before = loadOwa({ href: START })
  const stale = approvedAt(before)
  before.owa.route('/mail/inbox/id/AQMkSomethingElse=')
  await assert.rejects(before.send('chrome.mail.open', { id: 'AAQkFIX001', ...stale }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.deepEqual(before.owa.events.clicks, [], 'no click on a page that changed before the operation')
  // The click opened a different message than the one asked for.
  const other = loadOwa({ href: START, openOther: 'AAQkFIX002' })
  const error = await other.send('chrome.mail.open', { id: 'AAQkFIX001', ...approvedAt(other) }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_TARGET_CHANGED')
  assert.ok(!/Badge reader|east door/.test(error.message), 'the refusal names nothing of the other message')
  // The route left the mail app after the click.
  const away = loadOwa({ href: START })
  away.owa.rowOf('AAQkFIX001').addEventListener('click', () => away.owa.route('/calendar/view/day'))
  await assert.rejects(away.send('chrome.mail.open', { id: 'AAQkFIX001', ...approvedAt(away) }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  // Generic tools keep the exact URL binding.
  const generic = loadOwa({ href: START })
  const url = approvedAt(generic)
  generic.owa.route('/mail/inbox/id/AQMkX=')
  await assert.rejects(generic.send('chrome.findElement', { selector: '[role="listbox"]', ...url }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
})

// ---------- unread signals (CONFIRMED on the real page) ----------
test('R33 unread signals: accessible name containing "Unread" (not only at the start) and the row toggle titled "Mark as read"', async () => {
  const h = loadOwa({ href: START })
  // Real toggles carry the label as title (aria-label too on the captured build); match on the title alone.
  for (const button of h.dom.doc.querySelectorAll('[role="option"] button[title^="Mark as"]')) button.removeAttribute('aria-label')
  let [first, second] = (await h.send('chrome.mail.list', {})).items
  assert.deepEqual([first.unread, second.unread], [true, false])
  // The name says "Collapsed Unread ..." (not at the start); without any toggle the name alone decides.
  for (const button of h.owa.rowOf('AAQkFIX001').querySelectorAll('button[title^="Mark as"]')) button.parentElement.removeChild(button)
  ;[first] = (await h.send('chrome.mail.list', {})).items
  assert.equal(first.unread, true)
  // The row's own toggle wins over words in the name: a read row whose subject says "Unread".
  h.owa.rowOf('AAQkFIX002').setAttribute('aria-label', 'Unread items report Facilities Desk Thu 9:30 AM')
  ;[, second] = (await h.send('chrome.mail.list', {})).items
  assert.equal(second.unread, false, 'toggle "Mark as unread" means read')
  // Restore uses the opened row's own toggle found by its title.
  const r = loadOwa({ href: START })
  for (const button of r.dom.doc.querySelectorAll('[role="option"] button[title^="Mark as"]')) button.removeAttribute('aria-label')
  const message = await r.send('chrome.mail.open', { id: 'AAQkFIX001', ...approvedAt(r) })
  assert.deepEqual([message.readStateRestored, r.owa.state.get('AAQkFIX001').unread, r.owa.state.get('AAQkFIX002').unread], [true, true, false])
})

// ---------- 2. background tab: the virtualised list has not rendered its rows ----------
test('R33 background tab: no rendered rows while the listbox names an active row -> mail_list_not_ready (never "no mail")', async () => {
  const h = loadOwa({ href: START, rowsRendered: false })
  const error = await h.send('chrome.mail.list', soon(1500)).catch(e => e)
  assert.equal(error.code, 'MAIL_LIST_NOT_READY')
  assert.match(error.message, /not rendered|background/i)
  await assert.rejects(h.send('chrome.mail.open', { id: 'AAQkFIX001', ...soon(1500) }), { code: 'MAIL_LIST_NOT_READY' })
  await assert.rejects(h.send('chrome.mail.search', { query: 'safety walk', ...soon(1500) }), { code: 'MAIL_LIST_NOT_READY' })
  assert.deepEqual(h.owa.events.clicks, [], 'nothing was clicked')
  const { brokerError } = await load('src/broker-client.js')
  assert.equal(brokerError(error).code, 'mail_list_not_ready')
  // Rows that render within the bounded wait are listed.
  const later = loadOwa({ href: START, rowsRendered: false, renderRowsAfterMs: 150 })
  assert.equal((await later.send('chrome.mail.list', soon(8000))).items.length, 2)
  // An empty folder (no active row named, nothing pending) is still an empty list.
  const empty = loadOwa({ href: START })
  const drafts = await empty.send('chrome.mail.list', { folder: 'drafts', ...soon(8000) })
  assert.deepEqual([drafts.folder, drafts.count, drafts.items], ['Drafts', 0, []])
})

// ---------- found by the R33 live run (background tab: the old pane stays while the new row is selected) ----------
test('R33 live: opening another message never reads the previous message\'s pane; an open message is read without a click', async () => {
  const h = loadOwa({ href: START, paneDelayMs: 120 })
  const first = await h.send('chrome.mail.open', { id: 'AAQkFIX001', ...approvedAt(h) })
  assert.equal(first.subject, 'Quarterly safety walk')
  const second = await h.send('chrome.mail.open', { id: 'AAQkFIX002', ...approvedAt(h) })
  assert.deepEqual([second.subject, /Thursday/.test(second.body_text)], ['Badge reader fixed', false], 'the pane of AAQkFIX002, not the one still shown')
  // Already open: read as shown, no second click (a click would re-render the pane under a reply compose).
  const clicks = h.owa.events.clicks.length
  const again = await h.send('chrome.mail.open', { id: 'AAQkFIX002', ...approvedAt(h) })
  assert.deepEqual([again.subject, h.owa.events.clicks.length], ['Badge reader fixed', clicks])
})

test('R33 live: open then reply to the same message in a slowly rendering tab keeps the reply draft and the unread state', async () => {
  const h = loadOwa({ href: START, paneDelayMs: 300 })
  const opened = await h.send('chrome.mail.open', { id: 'AAQkFIX001', ...approvedAt(h) })
  assert.equal(opened.readStateRestored, true)
  const reply = await h.send('chrome.mail.draftReply', { id: 'AAQkFIX001', body: 'Thursday works.', ...approvedAt(h) })
  await new Promise(resolve => setTimeout(resolve, 400))   // any late re-render would land now
  const saved = await h.send('chrome.mail.draftSave', { draftId: reply.draftId, ...approvedAt(h) })
  const back = await h.send('chrome.mail.draftReadback', { draftId: reply.draftId })
  assert.deepEqual([saved.draftId, back.inReplyTo, h.owa.state.get('AAQkFIX001').unread], [reply.draftId, 'AAQkFIX001', true])
  assert.deepEqual(h.owa.events.clicks.filter(name => name === 'row:AAQkFIX001').length, 1, 'the open row was not clicked again')
})

// ---------- worker: the expected route change through the real worker ----------
async function mailWorker({ profiles, owa = {}, before } = {}) {
  const page = loadOwa({ href: START, ...owa })
  const f = await workerFixture({ links: Object.keys(profiles), profiles, before })
  f.chrome.tabs.sendMessage = (tabId, message, opts, cb) => {
    f.log.sent.push({ tabId, message, options: opts })
    page.listener(message, {}, typeof opts === 'function' ? opts : cb)
  }
  linkOwaTab(f, page)
  const commands = () => f.log.sent.filter(item => item.message.type === 'hermes-command')
  return { f, page, commands }
}
const LANE = { [CLOUD]: { lane: 'draft', expectAccount: ACCOUNT } }

test('R33 live: a mail content command may wait on the page beyond the generic 5 s (rows rendering after 5.5 s), bounded at 20 s', async () => {
  const w = await mailWorker({ profiles: { moderation: { grants: [CLOUD], mayUseMyTabs: false } }, owa: { rowsRendered: false, renderRowsAfterMs: 5500 } })
  const tab = (await w.f.run('chrome.tabs.create', { url: START })).tab
  const listed = await w.f.run('chrome.mail.list', { tabId: tab.id })
  assert.equal(listed.items.length, 2)
  const sent = w.commands().find(item => item.message.commandId === 'chrome.mail.list')
  assert.equal(sent.message.parameters.timeoutMs, 20000)
  // A caller's lower timeout still wins.
  const short = await w.f.run('chrome.mail.list', { tabId: tab.id, timeoutMs: 3000 })
  assert.equal(short.items.length, 2)
  assert.equal(w.commands().filter(item => item.message.commandId === 'chrome.mail.list').at(-1).message.parameters.timeoutMs, 3000)
})

test('R33 worker: chrome.mail.open on a draft lane with account binding returns the message after the route change', async () => {
  const w = await mailWorker({ profiles: { moderation: { grants: [CLOUD], grantOptions: LANE, mayUseMyTabs: false } } })
  const tab = (await w.f.run('chrome.tabs.create', { url: START })).tab
  const message = await w.f.run('chrome.mail.open', { tabId: tab.id, id: 'AAQkFIX001' })
  assert.deepEqual([message.subject, message.readStateRestored], ['Quarterly safety walk', true])
  assert.match(w.f.tabs.get(tab.id).url, /\/mail\/inbox\/id\//)
  const next = await w.f.run('chrome.mail.list', { tabId: tab.id })
  assert.equal(next.items.length, 2)
})

// ---------- 3. the mail tab: open, reuse, close ----------
test('R33 the worker\'s mail sites are exactly the adapters\' hosts, each opened on the adapter\'s home route', async () => {
  const { MAIL_SITE_HOMES, MAIL_TAB_TOOLS, MAIL_TOOLS } = await load('action-policy.mjs')
  const h = loadOwa({ href: START })
  const adapters = vm => vm.SidecarMailAdapters.list()
  const hosts = adapters(h.context).flatMap(adapter => adapter.hosts.map(host => [host, adapter.home]))
  assert.deepEqual(JSON.stringify(Object.entries(MAIL_SITE_HOMES).sort()), JSON.stringify(hosts.sort()))
  assert.deepEqual([...MAIL_TAB_TOOLS], ['chrome.mail.openTab', 'chrome.mail.closeTab'])
  assert.ok(MAIL_TAB_TOOLS.every(tool => !MAIL_TOOLS.includes(tool)), 'the tab tools are not page (content) tools')
})

test('R33 mail tab lifecycle: open_tab opens the granted mail site in the profile\'s workspace, reuses it, mail tools default to it, close_tab closes it', async () => {
  const w = await mailWorker({ profiles: { moderation: { grants: [CLOUD], grantOptions: LANE, mayUseMyTabs: false },
    other: { grants: [CLOUD], mayUseMyTabs: false } } })
  const userMail = w.f.addTab({ windowId: 1, url: `${CLOUD}/mail/inbox` })   // the person's own Outlook tab
  const opened = await w.f.run('chrome.mail.openTab', {})
  assert.deepEqual([opened.reused, opened.site, typeof opened.tabId], [false, CLOUD, 'number'])
  const creates = () => [...w.f.log.windowsCreate, ...w.f.log.tabsCreate].map(props => props.url)
  assert.deepEqual(creates(), [START], 'one workspace tab (in the agent window) on the mail home')
  assert.notEqual(opened.tabId, userMail.id)
  const reused = await w.f.run('chrome.mail.openTab', {})
  assert.deepEqual([reused.reused, reused.tabId], [true, opened.tabId])
  assert.equal(creates().length, 1, 'no second tab')
  // No tabId: the mail tools use this profile's mail tab, never the person's tab.
  const ready = await w.f.run('chrome.mail.ready', {})
  assert.deepEqual([ready.ready, ready.signedIn, ready.lane], [true, 'match', 'draft'])
  const listed = await w.f.run('chrome.mail.list', {})
  assert.equal(listed.items.length, 2)
  assert.ok(w.commands().every(item => item.tabId === opened.tabId), 'every mail command went to the mail tab')
  // Another profile never reuses or closes this profile's tab.
  const theirs = await w.f.run('chrome.mail.openTab', {}, { profile: 'other' })
  assert.equal(theirs.reused, false)
  assert.notEqual(theirs.tabId, opened.tabId)
  const closed = await w.f.run('chrome.mail.closeTab', {})
  assert.deepEqual([...closed.closed], [opened.tabId])
  assert.deepEqual(w.f.log.tabsRemove, [opened.tabId], 'only the profile\'s own mail tab was closed')
  assert.ok(w.f.tabs.has(userMail.id) && w.f.tabs.has(theirs.tabId))
  assert.deepEqual([...(await w.f.run('chrome.mail.closeTab', {})).closed], [], 'nothing left to close')
  const fresh = await w.f.run('chrome.mail.openTab', {})
  assert.equal(fresh.reused, false)
  assert.notEqual(fresh.tabId, opened.tabId)
})

test('R33 mail tab: needs a grant on a mail site; several granted mail sites need site; Pause and the grant still apply', async () => {
  const none = await mailWorker({ profiles: { moderation: { grants: ['https://*.reddit.com'], mayUseMyTabs: false } } })
  const error = await none.f.run('chrome.mail.openTab', {}).catch(e => e)
  assert.equal(error.code, 'MAIL_SITE_NOT_GRANTED')
  const { brokerError } = await load('src/broker-client.js')
  assert.equal(brokerError(error).code, 'mail_site_not_granted')
  assert.equal(none.f.log.tabsCreate.length + none.f.log.windowsCreate.length, 0)
  const two = await mailWorker({ profiles: { moderation: { grants: [CLOUD, OFFICE], mayUseMyTabs: false } } })
  await assert.rejects(two.f.run('chrome.mail.openTab', {}), error => brokerError(error).code === 'invalid_args' && /site/.test(error.message))
  const office = await two.f.run('chrome.mail.openTab', { site: 'outlook.office.com' })
  assert.equal(office.site, OFFICE)
  await assert.rejects(two.f.run('chrome.mail.openTab', { site: 'mail.example' }), { code: 'MAIL_SITE_NOT_GRANTED' })
  const paused = await mailWorker({ profiles: { moderation: { grants: [CLOUD], mayUseMyTabs: false } }, before: f => { f.stored.hermesLocalControl.paused = true } })
  await assert.rejects(paused.f.run('chrome.mail.openTab', {}), { code: 'AGENT_CONTROL_PAUSED' })
  await assert.rejects(paused.f.run('chrome.mail.closeTab', {}), { code: 'AGENT_CONTROL_PAUSED' })
  assert.deepEqual([paused.f.log.tabsCreate.length + paused.f.log.windowsCreate.length, paused.f.log.tabsRemove.length], [0, 0])
})

test('R33 regression: without a mail tab the mail tools keep 0.4.1 targeting; generic tools on a lane origin stay refused', async () => {
  const w = await mailWorker({ profiles: { moderation: { grants: [CLOUD, 'https://*.reddit.com'], grantOptions: LANE, mayUseMyTabs: false } } })
  const tab = (await w.f.run('chrome.tabs.create', { url: 'https://www.reddit.com/r/test' })).tab
  // Restricted cron without a mail tab: the workspace default tab, as before. (The fixture answers every tab with the
  // Outlook page, so only where the command went matters here.)
  await w.f.run('chrome.mail.ready', {}).catch(() => {})
  assert.ok(w.commands().length > 0 && w.commands().every(item => item.tabId === tab.id))
  const mail = await w.f.run('chrome.mail.openTab', {})
  for (const [tool, args] of [['chrome.click', { selector: '[data-testid="ComposeSendButton"]', visual: false }], ['chrome.type', { selector: '#topSearchInput', text: 'x' }]]) {
    await assert.rejects(w.f.run(tool, { tabId: mail.tabId, ...args }), { code: 'LOCAL_ACTION_LANE_REFUSED' }, tool)
  }
})
