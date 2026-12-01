// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R31 (0.4.0 Mail Lane), worker side: grant options (Task 1.1), lane enforcement by capability scoping (1.3), account
// binding (1.4), the model-endpoint check of localModelOnly grants (3.1) and the private decision log (3.2). The real
// worker runs against the real content scripts on an OWA-shaped fixture page (synthetic content; 0.4.1: real page
// structure from the Phase 0 capture, on the captured host outlook.cloud.microsoft).
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { workerFixture } = require('./fixtures/cron-worker')
const { loadOwa, linkOwaTab, ACCOUNT, MESSAGES } = require('./fixtures/owa-dom')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)

const OWA = 'https://outlook.cloud.microsoft'
const ENDPOINT = 'http://127.0.0.1:18080/v1'
const LOCAL_ROUTES = { complete: true, routes: [{ key: 'model', endpoint: ENDPOINT }, { key: 'auxiliary.vision', endpoint: ENDPOINT }, { key: 'delegation', endpoint: ENDPOINT }] }
const CLOUD_ROUTES = { complete: true, routes: [{ key: 'model', endpoint: 'https://chatgpt.com/backend-api/codex' }, { key: 'auxiliary.vision', endpoint: null }] }
const draftLane = (extra = {}) => ({ lane: 'draft', expectAccount: ACCOUNT, ...extra })

async function mailWorker({ options, grants = [OWA], owa = {} } = {}) {
  const page = loadOwa({ href: `${OWA}/mail/inbox`, ...owa })
  const f = await workerFixture({ profiles: { moderation: { grants, ...(options ? { grantOptions: { [OWA]: options } } : {}), mayUseMyTabs: false } } })
  f.chrome.tabs.sendMessage = (tabId, message, opts, cb) => {
    f.log.sent.push({ tabId, message, options: opts })
    const callback = typeof opts === 'function' ? opts : cb
    page.listener(message, {}, callback)
  }
  linkOwaTab(f, page)
  const tab = (await f.run('chrome.tabs.create', { url: `${OWA}/mail/inbox` })).tab
  const call = (tool, args = {}, extra = {}) => f.run(tool, { tabId: tab.id, ...(['chrome.click', 'chrome.clickByText', 'chrome.findElement'].includes(tool) ? { visual: false } : {}), ...args }, extra)
  const types = () => f.log.sent.map(item => item.message.type)
  return { f, page, tab, call, types, commands: () => f.log.sent.filter(item => item.message.type === 'hermes-command').map(item => item.message.commandId) }
}

// ---------- Task 1.1: grant schema and storage ----------
function storage(saved) {
  const stored = { sidecarAgentAccess: saved }
  return { stored, chrome: { storage: { local: { get: async () => JSON.parse(JSON.stringify(stored)), set: async value => { Object.assign(stored, JSON.parse(JSON.stringify(value))) } } } } }
}
test('R31 1.1 legacy grants (0.3.0 storage, no options) load as the full lane; options set, validated and removed with the grant', async () => {
  const { createAccessControls } = await load('src/access-controls.mjs')
  const s = storage({ version: 1, links: ['p'], profiles: { p: { grants: [OWA, 'https://*.reddit.com'], mayUseMyTabs: false } }, tabPlacement: 'window', initialLink: 'p|x' })
  const controls = createAccessControls(s.chrome)
  await controls.ready
  assert.deepEqual(controls.view().profiles.p.grantOptions, {})
  assert.deepEqual(controls.grantOptionsFor('p', `${OWA}/mail/`), { lane: 'full', accounts: [], localModelOnly: false, allowedModelEndpoints: [] })
  assert.equal(controls.grantOptionsFor('p', 'https://www.example.com/'), null)
  const options = { lane: 'draft', expectAccount: 'Jordan.Fixture@Contoso.example', localModelOnly: true, allowedModelEndpoints: [ENDPOINT + '/'] }
  assert.deepEqual(await controls.handle({ action: 'grant-options', profile: 'p', origin: OWA, options }), { action: 'grant-options', profile: 'p', origin: OWA, lane: 'draft' })
  assert.deepEqual(s.stored.sidecarAgentAccess.profiles.p.grantOptions, { [OWA]: { lane: 'draft', expectAccount: ACCOUNT, localModelOnly: true, allowedModelEndpoints: [ENDPOINT] } })
  assert.deepEqual(controls.grantOptionsFor('p', `${OWA}/mail/`), { lane: 'draft', accounts: [ACCOUNT], localModelOnly: true, allowedModelEndpoints: [ENDPOINT] })
  for (const bad of [{ lane: 'send' }, { lane: 'draft', expectAccount: 'not an address' }, { localModelOnly: true }, { localModelOnly: true, allowedModelEndpoints: ['http://u:p@127.0.0.1/v1'] },
    { localModelOnly: true, allowedModelEndpoints: ['http://127.0.0.1:18080/v1?key=x'] }, { localModelOnly: 'yes', allowedModelEndpoints: [ENDPOINT] }]) {
    await assert.rejects(controls.handle({ action: 'grant-options', profile: 'p', origin: OWA, options: bad }), { code: 'LOCAL_GRANT_INVALID' }, JSON.stringify(bad))
  }
  await assert.rejects(controls.handle({ action: 'grant-options', profile: 'p', origin: 'https://other.example', options: { lane: 'read' } }), { code: 'LOCAL_GRANT_INVALID' }, 'only an existing grant')
  await controls.handle({ action: 'grant-remove', profile: 'p', origin: OWA })
  await controls.handle({ action: 'grant-add', profile: 'p', origin: OWA })
  assert.deepEqual(controls.view().profiles.p.grantOptions, {}, 'a re-added grant starts with the full lane')
})

test('R31 1.1 the strictest covering grant wins; unreadable stored options load as the strictest lane (fail closed)', async () => {
  const { createAccessControls } = await load('src/access-controls.mjs')
  const s = storage({ version: 1, links: ['p'], profiles: { p: { grants: [OWA, 'https://*.office.com'], grantOptions: { [OWA]: { lane: 'sideways' }, 'https://*.office.com': { lane: 'draft' } }, mayUseMyTabs: false } }, tabPlacement: 'window', initialLink: 'p|x' })
  const controls = createAccessControls(s.chrome)
  await controls.ready
  const got = controls.grantOptionsFor('p', `${OWA}/mail/`)
  assert.deepEqual([got.lane, got.localModelOnly, got.allowedModelEndpoints], ['read', true, []])
  assert.equal(controls.grantOptionsFor('p', 'https://www.office.com/').lane, 'draft')
})

test('R31 1.1 options change only through the trusted panel port; a change cancels the profile\'s pending approval cards', async () => {
  const f = await workerFixture({ profiles: { moderation: { grants: [OWA], mayUseMyTabs: false } } })
  // A broker frame can never carry an access change (it is not a tool).
  await assert.rejects(f.context.dispatchBrokerCommand({ id: 'x1', tool: 'grant-options', args: { origin: OWA, options: { lane: 'full' } }, deadlineMs: Date.now() + 5000, profile: 'moderation', caller: 'chat' }), { code: 'invalid_args' })
  // A non-panel sender (a page, a panel opened as a tab) is refused by the gate.
  await assert.rejects(f.gate.changeAccess({ action: 'grant-options', profile: 'moderation', origin: OWA, options: { lane: 'draft' } }, { id: 'fixture', url: 'https://outlook.office.com/', tab: { id: 1 } }))
  await assert.rejects(f.gate.changeAccess({ action: 'grant-options', profile: 'moderation', origin: OWA, options: { lane: 'draft' } }, { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html', tab: { id: 7 } }))
  // A pending attended card of the profile is cancelled by a lane change (the access layer emits revoke).
  const pending = f.context.dispatchBrokerCommand({ id: 'x2', tool: 'chrome.navigate', args: { tabId: f.userTab.id, url: 'https://news.example/' }, deadlineMs: Date.now() + 20000, profile: 'moderation', caller: 'chat' })
  const outcome = pending.then(() => 'resolved', error => error.code)
  for (let i = 0; i < 50 && !f.gate.view().pending.length; i++) await new Promise(resolve => setTimeout(resolve, 10))
  assert.equal(f.gate.view().pending.length, 1)
  await f.gate.access.handle({ action: 'grant-options', profile: 'moderation', origin: OWA, options: { lane: 'draft' } })
  assert.equal(await outcome, 'LOCAL_ACTION_CANCELLED')
})

// ---------- Task 1.3: capability scoping ----------
test('R31 1.3 draft lane: generic click/keypress/type on compose, toolbar, Send, Delete, Move are lane_refused; nothing reaches the page', async () => {
  const w = await mailWorker({ options: draftLane() })
  const draft = await w.call('chrome.mail.draftNew', { to: ['pat.example@contoso.example'], subject: 'S', body: 'B' })
  assert.match(draft.draftId, /^d-/)
  const before = w.commands().length
  for (const [tool, args] of [
    ['chrome.click', { selector: 'button[aria-label="Send"]' }], ['chrome.click', { selector: 'button[aria-label="Delete"]' }],
    ['chrome.click', { selector: 'button[aria-label="Move to"]' }], ['chrome.click', { selector: '[data-convid="AAQkFIX001"] button[aria-label="Delete"]' }],
    ['chrome.clickByText', { text: 'Send' }], ['chrome.clickAt', { x: 10, y: 10 }],
    ['chrome.keypress', { selector: '[aria-label="Message body"]', keys: ['Control', 'Enter'] }], ['chrome.keypress', { selector: 'body', keys: 'Delete' }],
    ['chrome.type', { selector: '[aria-label="Message body"]', text: 'x' }], ['chrome.typeIntoField', { label: 'To', text: 'x@y.example' }],
    ['chrome.clipboard.pasteText', { text: 'x' }], ['chrome.selection.set', { selector: 'input', start: 0, end: 1 }]
  ]) await assert.rejects(w.call(tool, args), { code: 'LOCAL_ACTION_LANE_REFUSED' }, `${tool} ${JSON.stringify(args)}`)
  assert.equal(w.commands().length, before, 'no refused command reached the page')
  assert.deepEqual([w.page.owa.events.sent, w.page.owa.events.deleted, w.page.owa.events.moved], [0, 0, 0])
  // Reads and adapter tools still work; plain list navigation is allowed.
  assert.equal((await w.call('chrome.mail.draftSave', { draftId: draft.draftId })).autosave, true, 'the real compose has no save control: OWA saves drafts itself')
  assert.equal((await w.call('chrome.mail.list', {})).items.length, 2)
  await w.call('chrome.click', { selector: '[data-convid="AAQkFIX002"]' })
  assert.equal(w.page.owa.events.clicks.at(-1), 'row:AAQkFIX002')
  assert.ok((await w.call('chrome.dom.snapshot', {})))
  assert.deepEqual([w.page.owa.events.sent, w.page.owa.events.discarded], [0, 0])
})

test('R31 1.3 the broker error names the chrome_mail_* tool to use', async () => {
  const w = await mailWorker({ options: draftLane() })
  const error = await w.call('chrome.keypress', { selector: 'body', keys: 'Enter' }).catch(e => e)
  const { brokerError } = await load('src/broker-client.js')
  assert.deepEqual(JSON.parse(JSON.stringify(brokerError(error))).code, 'lane_refused')
  assert.equal(brokerError(error).tool, 'chrome.keypress')
})

test('R31 1.3 read lane: draft tools refused as well; list/open/search still work', async () => {
  const w = await mailWorker({ options: { lane: 'read' } })
  for (const tool of ['chrome.mail.draftNew', 'chrome.mail.draftReply', 'chrome.mail.draftUpdate', 'chrome.mail.draftSave']) {
    await assert.rejects(w.call(tool, { id: 'AAQkFIX001', draftId: 'd-1', body: 'x' }), { code: 'LOCAL_ACTION_LANE_REFUSED' }, tool)
  }
  assert.equal((await w.call('chrome.mail.open', { id: 'AAQkFIX001' })).readStateRestored, true)
  assert.equal((await w.call('chrome.mail.search', { query: 'safety walk' })).items.length, 1)
  await assert.rejects(w.call('chrome.click', { selector: '[aria-label="Reply"]' }), { code: 'LOCAL_ACTION_LANE_REFUSED' })
})

test('R31 1.3 regression: a grant without options (mail / moderation / growth profiles) behaves exactly as 0.3.0', async () => {
  const w = await mailWorker({ options: undefined })
  await w.call('chrome.mail.open', { id: 'AAQkFIX001' })
  await w.call('chrome.click', { selector: '[aria-label="Reply"]' })
  await w.call('chrome.click', { selector: 'button[aria-label="Send"]' })
  assert.equal(w.page.owa.events.sent, 1, 'a granted cron click on Send is delivered, as in 0.3.0 (no word lists)')
  await w.call('chrome.keypress', { selector: '#topSearchInput', keys: 'Escape' })
  assert.ok(!w.types().includes('hermes-local-lane') && !w.types().includes('hermes-local-account'), 'no lane or account probe runs without options')
  for (const item of w.f.log.sent) assert.ok(!('__hermesExpectAccount' in (item.message.parameters || {})) && !('__hermesLaneNavOnly' in (item.message.parameters || {})))
  // Caller-supplied internal markers are stripped.
  await w.call('chrome.click', { selector: '[data-convid="AAQkFIX002"]', __hermesLaneNavOnly: true }).catch(() => {})
})

test('R31 1.3 a caller cannot smuggle the internal lane/account markers', async () => {
  const w = await mailWorker({ options: draftLane() })
  await w.call('chrome.mail.list', { __hermesExpectAccount: 'attacker@evil.example' })
  const sent = w.f.log.sent.filter(item => item.message.type === 'hermes-command').at(-1)
  assert.equal(sent.message.parameters.__hermesExpectAccount, ACCOUNT, 'the grant decides the expected account')
})

// ---------- Task 1.4: account binding ----------
test('R31 1.4 account binding: other account or no account control refuses every read and mail tool before any content command', async () => {
  for (const [owa, code] of [[{ account: 'someone.else@contoso.example' }, 'LOCAL_ACTION_ACCOUNT_MISMATCH'], [{ accountMenu: 'none' }, 'LOCAL_ACTION_ACCOUNT_UNKNOWN'], [{ accountMenu: 'lazy' }, 'LOCAL_ACTION_ACCOUNT_UNKNOWN']]) {
    const w = await mailWorker({ options: draftLane(), owa })
    for (const tool of ['chrome.mail.list', 'chrome.mail.open', 'chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.findElement', 'chrome.selection.get', 'chrome.mail.draftNew']) {
      const error = await w.call(tool, { id: 'AAQkFIX001', selector: 'body' }).catch(e => e)
      assert.equal(error.code, code, tool)
      for (const leak of ['Quarterly', 'Pat Example', 'someone.else', 'Jordan']) assert.ok(!JSON.stringify({ m: error.message }).includes(leak), leak)
    }
    assert.deepEqual(w.commands(), [], 'no content command reached the page')
    assert.deepEqual(w.page.owa.events.opened, [])
    assert.deepEqual(w.page.owa.events.clicks, [], 'a read or mail tool never opens the account menu (only chrome_mail_ready may)')
    await assert.rejects(w.call('chrome.screenshot', {}), { code })
    const ready = await w.call('chrome.mail.ready', {})
    if (owa.accountMenu !== 'lazy') { assert.equal(ready.ready, false, 'ready answers instead of refusing'); continue }
    // 0.4.1: the account control loads only when opened; chrome_mail_ready opens it once, reads it and closes it.
    assert.deepEqual([ready.ready, ready.signedIn], [true, 'match'])
    assert.deepEqual(w.page.owa.events.clicks, ['account-button', 'mectrl-trigger'])
    assert.equal((await w.call('chrome.mail.list', {})).items.length, 2, 'afterwards the account is confirmed without opening the menu again')
    assert.deepEqual(w.page.owa.events.clicks, ['account-button', 'mectrl-trigger'])
  }
})

// ---------- Task 3.1: model endpoints ----------
test('R31 3.1 localModelOnly: content only for a profile whose every route is allowed; unknown/cloud/auto refused naming the route', async () => {
  const w = await mailWorker({ options: draftLane({ localModelOnly: true, allowedModelEndpoints: [ENDPOINT] }) })
  assert.equal((await w.call('chrome.mail.list', {}, { modelRoutes: LOCAL_ROUTES })).items.length, 2)
  const cloud = await w.call('chrome.mail.list', {}, { modelRoutes: CLOUD_ROUTES }).catch(e => e)
  assert.deepEqual([cloud.code, cloud.routeKey], ['LOCAL_ACTION_MODEL_NOT_ALLOWED', 'model'])
  const auto = { complete: true, routes: [{ key: 'model', endpoint: ENDPOINT }, { key: 'auxiliary.review', endpoint: null }] }
  assert.equal((await w.call('chrome.mail.open', { id: 'AAQkFIX001' }, { modelRoutes: auto }).catch(e => e)).routeKey, 'auxiliary.review')
  await assert.rejects(w.call('chrome.mail.list', {}), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' }, 'no routes (a 0.3.0 plugin): refused')
  await assert.rejects(w.call('chrome.mail.list', {}, { modelRoutes: { complete: false, routes: LOCAL_ROUTES.routes } }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' }, 'incomplete list')
  await assert.rejects(w.call('chrome.dom.snapshot', {}, { modelRoutes: CLOUD_ROUTES }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  await assert.rejects(w.call('chrome.screenshot', {}, { modelRoutes: CLOUD_ROUTES }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  const opened = w.page.owa.events.opened.length
  await assert.rejects(w.call('chrome.mail.open', { id: 'AAQkFIX002' }, { modelRoutes: { complete: true, routes: [{ key: 'model', endpoint: 'http://127.0.0.1:18081/v1' }] } }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' }, 'another loopback port is not "local enough"')
  assert.equal(w.page.owa.events.opened.length, opened)
  const ready = await w.call('chrome.mail.ready', {}, { modelRoutes: CLOUD_ROUTES })
  assert.deepEqual([ready.ready, ready.reason, ready.modelEndpoints, ready.modelRouteKey, ready.lane, ready.localModelOnly], [false, 'model_not_allowed', 'not_allowed', 'model', 'draft', true])
  const good = await w.call('chrome.mail.ready', {}, { modelRoutes: LOCAL_ROUTES })
  assert.deepEqual([good.ready, good.modelEndpoints, good.signedIn], [true, 'allowed', 'match'])
  const { brokerError } = await load('src/broker-client.js')
  assert.equal(brokerError(cloud).routeKey, 'model')
})

// ---------- Task 3.2: private decision log ----------
test('R31 3.2 private log: mail entries on a localModelOnly grant keep op, origin, message-id hash and result only', async () => {
  const w = await mailWorker({ options: draftLane({ localModelOnly: true, allowedModelEndpoints: [ENDPOINT] }) })
  await w.call('chrome.mail.list', {}, { modelRoutes: LOCAL_ROUTES })
  await w.call('chrome.mail.open', { id: 'AAQkFIX001' }, { modelRoutes: LOCAL_ROUTES })
  const draft = await w.call('chrome.mail.draftReply', { id: 'AAQkFIX001', body: 'Secret reply body text' }, { modelRoutes: LOCAL_ROUTES })
  await w.call('chrome.mail.draftSave', { draftId: draft.draftId }, { modelRoutes: LOCAL_ROUTES })
  await w.call('chrome.mail.open', { id: 'AAQkFIX002' }, { modelRoutes: CLOUD_ROUTES }).catch(() => {})
  const entries = w.f.gate.view().log.filter(entry => entry.tool.startsWith('chrome.mail.'))
  assert.ok(entries.length >= 8, `${entries.length} mail entries`)
  const text = JSON.stringify(w.f.stored.hermesLocalControl.log) + JSON.stringify(entries)
  const fixture = MESSAGES.inbox.flatMap(m => [m.subject, m.from, m.address, m.preview, ...m.to, ...m.cc])
  for (const secret of [...fixture, 'Secret reply body', 'AAQkFIX001', 'AAQkFIX002', draft.draftId]) assert.ok(!text.includes(secret), secret)
  for (const entry of entries) {
    assert.equal(entry.private, true)
    // 0.4.6 (R37): a refused operation also keeps its fix id and sentence (built from the code, profile and site only).
    assert.deepEqual(Object.keys(entry).filter(key => !['time', 'tool', 'site', 'decision', 'private', 'op', 'msgIdHash', 'profile', 'caller', 'fixId', 'fix'].includes(key)), [])
    assert.equal(entry.site, OWA)
  }
  const results = entries.filter(entry => entry.decision.startsWith('mail result: ')).map(entry => [entry.op, entry.decision.slice(13)])
  assert.deepEqual(results, [['list', 'ok'], ['open', 'ok'], ['draftReply', 'ok'], ['draftSave', 'ok'], ['open', 'model_not_allowed']])
  const opens = entries.filter(entry => entry.op === 'open' && entry.msgIdHash)
  assert.equal(new Set(opens.map(entry => entry.msgIdHash)).size, 2, 'distinct messages hash differently')
  // The stored log is restored with the same restriction.
  const { createLocalActionGate } = await load('local-action-confirmation.mjs')
  const reloaded = createLocalActionGate(w.f.chrome)
  await reloaded.ready
  const restored = reloaded.view().log.filter(entry => entry.tool.startsWith('chrome.mail.'))
  assert.equal(restored.length, entries.length)
  assert.ok(restored.every(entry => entry.private === true && !('targets' in entry) && !('tabId' in entry)))
})
