// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Cron-mode addendum (docs/CONTRACT-cron-mode.md sections 2, 3, 4, 6) on the extension side:
// site-grant matching, always-ask exclusions, cron fast-fail, workspace scoping, agent window reuse,
// link flow and protocol-2 frames. Node-only fakes; no browser or broker is contacted.
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const { pathToFileURL } = require('node:url')
const readContentScript = require('./fixtures/content-script-source')
const backgroundImports = require('./fixtures/background-imports')
const p3 = require('./fixtures/protocol3')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const tick = () => new Promise(resolve => setImmediate(resolve))
const settle = async (n = 6) => { for (let i = 0; i < n; i++) await tick() }
const PANEL = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html' }
const UUID = n => `${String(n).padStart(8, '0')}-1111-4111-8111-111111111111`

// ---------- a small fake Chrome (promise AND callback style, like real MV3) ----------
function fakeChrome({ stored = {}, preflight = { risky: false, sensitive: false, destination: null } } = {}) {
  const windows = new Map(), tabs = new Map(), groups = new Map()
  const log = { windowsCreate: [], windowsUpdate: [], tabsCreate: [], tabsUpdate: [], tabsRemove: [], sent: [], notifications: [], captured: [], groupUpdates: [], tabsMove: [] }
  let nextWindow = 1, nextTab = 100, nextGroup = 500
  const chrome = { runtime: { id: 'fixture', lastError: null, getURL: p => `chrome-extension://fixture/${p}`, getContexts: async () => [],
    onConnect: { addListener() {} }, onMessage: { addListener() {} }, onStartup: { addListener() {} }, onInstalled: { addListener() {} } } }
  const dual = fn => (...args) => {
    const cb = typeof args.at(-1) === 'function' ? args.pop() : null
    let value, error
    try { value = fn(...args) } catch (e) { error = e }
    if (!cb) return error ? Promise.reject(error) : Promise.resolve(value)
    if (error) { chrome.runtime.lastError = { message: error.message }; cb(undefined); chrome.runtime.lastError = null } else cb(value)
  }
  const tabCopy = tab => ({ ...tab })
  function addWindow(props = {}) { const win = { id: nextWindow++, focused: false, type: 'normal', ...props }; windows.set(win.id, win); return win }
  function addTab(props) {
    const tab = { id: nextTab++, active: false, groupId: -1, index: [...tabs.values()].filter(t => t.windowId === props.windowId).length, url: 'chrome://newtab/', title: 'Tab', ...props }
    if (tab.active) for (const other of tabs.values()) if (other.windowId === tab.windowId) other.active = false
    tabs.set(tab.id, tab); return tab
  }
  const getTab = id => { const tab = tabs.get(Number(id)); if (!tab) throw new Error(`No tab with id: ${id}.`); return tab }
  chrome.windows = {
    get: dual(id => { const win = windows.get(id); if (!win) throw new Error(`No window with id: ${id}.`); return { ...win } }),
    create: dual(props => {
      log.windowsCreate.push(props)
      const win = addWindow({ focused: props.focused !== false })
      const tab = addTab({ windowId: win.id, url: props.url || 'chrome://newtab/', active: true })
      return { ...win, tabs: [tabCopy(tab)] }
    }),
    getLastFocused: dual(() => ({ ...windows.get(1) })),
    getAll: dual((options = {}) => [...windows.values()].map(win => ({ ...win, ...(options.populate ? { tabs: [...tabs.values()].filter(t => t.windowId === win.id).map(tabCopy) } : {}) }))),
    update: dual((id, props) => { log.windowsUpdate.push({ id, props }); return { ...windows.get(id), ...props } }),
    onRemoved: { addListener() {} }
  }
  chrome.tabs = {
    get: dual(id => tabCopy(getTab(id))),
    query: dual((q = {}) => [...tabs.values()].filter(t => (q.windowId === undefined || t.windowId === q.windowId) && (q.groupId === undefined || t.groupId === q.groupId) &&
      (q.active === undefined || t.active === q.active) && (!q.currentWindow || t.windowId === 1)).map(tabCopy)),
    create: dual(props => { log.tabsCreate.push(props); return tabCopy(addTab({ windowId: props.windowId ?? 1, url: props.url || 'chrome://newtab/', active: props.active !== false })) }),
    update: dual((id, props) => {
      log.tabsUpdate.push({ id, props }); const tab = getTab(id)
      if (props.active) for (const other of tabs.values()) if (other.windowId === tab.windowId) other.active = other.id === tab.id
      Object.assign(tab, props.url ? { url: props.url } : {}, typeof props.pinned === 'boolean' ? { pinned: props.pinned } : {}); return tabCopy(tab)
    }),
    move: dual((id, props) => {
      log.tabsMove.push({ id, props }); const tab = getTab(id), oldWindow = tab.windowId, oldIndex = tab.index
      for (const other of tabs.values()) if (other.id !== id && other.windowId === oldWindow && other.index > oldIndex) other.index--
      const rest = [...tabs.values()].filter(t => t.id !== id && t.windowId === props.windowId)
      const index = props.index < 0 ? rest.length : Math.min(props.index, rest.length)
      for (const other of rest) if (other.index >= index) other.index++
      tab.windowId = props.windowId; tab.index = index; tab.groupId = -1; return tabCopy(tab)
    }),
    remove: dual(ids => { for (const id of [].concat(ids)) { log.tabsRemove.push(id); tabs.delete(id) } }),
    group: dual(({ groupId, tabIds, createProperties }) => {
      const id = groupId ?? nextGroup++
      if (!groups.has(id)) groups.set(id, { id, windowId: createProperties?.windowId ?? getTab(tabIds[0]).windowId, title: '' })
      for (const tabId of tabIds) getTab(tabId).groupId = id
      return id
    }),
    sendMessage: (tabId, message, options, cb) => {
      log.sent.push({ tabId, message, options })
      const reply = message.type === 'hermes-local-risk' ? { success: true, result: preflight } : { success: true, result: { ok: true } }
      ;(cb || options)(reply)
    },
    captureVisibleTab: (windowId, options, cb) => { log.captured.push(windowId); cb('data:image/png;base64,AA') },
    onRemoved: { addListener() {} }
  }
  chrome.tabGroups = {
    get: dual(id => { const g = groups.get(id); if (!g) throw new Error(`No group with id: ${id}.`); return { ...g } }),
    update: dual((id, props) => { log.groupUpdates.push({ id, props }); Object.assign(groups.get(id), props); return { ...groups.get(id) } })
  }
  chrome.scripting = { executeScript: (details, cb) => cb((details.target.frameIds || [0]).map(frameId => ({ frameId, documentId: `doc-${details.target.tabId}`, result: details.target.allFrames ? { active: false, children: 0 } : getTab(details.target.tabId).url }))) }
  const session = {} // chrome.storage.session: one browser session per fake (B6 workspace marker)
  chrome.storage = { local: { get: async () => stored, set: async values => { Object.assign(stored, JSON.parse(JSON.stringify(values))) } },
    session: { get: async () => session, set: async values => { Object.assign(session, values) } }, onChanged: { addListener() {} } }
  chrome.notifications = { create: async (id, body) => { log.notifications.push({ id, body }); return id }, clear: async () => true, onClicked: { addListener() {} } }
  chrome.action = { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} }
  return { chrome, windows, tabs, groups, log, stored, addWindow, addTab, setPreflight: value => { preflight = value } }
}

// ---------- 1. grant matching ----------
test('grant normalization: scheme+host, optional *.subdomain, default ports removed, no paths/userinfo', async () => {
  const { normalizeGrant } = await load('src/site-grants.mjs')
  assert.equal(normalizeGrant('https://*.Reddit.com'), 'https://*.reddit.com')
  assert.equal(normalizeGrant(' https://www.reddit.com/ '), 'https://www.reddit.com')
  assert.equal(normalizeGrant('https://example.com:443'), 'https://example.com')
  assert.equal(normalizeGrant('http://localhost:80'), 'http://localhost')
  assert.equal(normalizeGrant('http://localhost:8080'), 'http://localhost:8080')
  assert.equal(normalizeGrant('https://bücher.example'), 'https://xn--bcher-kva.example')
  for (const bad of ['reddit.com', 'ftp://example.com', 'chrome://settings', 'file:///etc', 'https://example.com/path', 'https://example.com?q=1',
    'https://user@example.com', 'http://example.com', 'https://*.co.uk', 'https://*.github.io', 'https://*.com', 'https://*.1.2.3.4', 'https://ex*ample.com', 'https://*', '*.reddit.com', 'https://example.com:0', 'https://example.com:70000', 'https://-bad.com', ''])
    assert.throws(() => normalizeGrant(bad), { code: 'LOCAL_GRANT_INVALID' }, bad)
})

test('grant matching: wildcards cover apex and subdomains only; scheme and port must match exactly', async () => {
  const { urlMatchesGrant, isGrantedUrl } = await load('src/site-grants.mjs')
  const wild = 'https://*.reddit.com'
  for (const url of ['https://reddit.com/r/x', 'https://www.reddit.com/', 'https://old.reddit.com/r/mod?x=1', 'https://a.b.reddit.com', 'https://reddit.com:443/']) assert.equal(urlMatchesGrant(url, wild), true, url)
  for (const url of ['http://www.reddit.com/', 'https://evilreddit.com/', 'https://reddit.com.evil.example/', 'https://www.reddit.com:8443/', 'https://user:pw@www.reddit.com/', 'javascript:alert(1)', 'not a url'])
    assert.equal(urlMatchesGrant(url, wild), false, url)
  assert.equal(urlMatchesGrant('https://sub.example.com/', 'https://example.com'), false, 'exact host grant does not cover subdomains')
  assert.equal(urlMatchesGrant('https://example.com:8443/', 'https://example.com:8443'), true)
  assert.equal(urlMatchesGrant('https://example.com/', 'https://example.com:8443'), false)
  assert.equal(urlMatchesGrant('http://example.com/', 'https://example.com'), false)
  assert.equal(isGrantedUrl('https://www.reddit.com/', []), false)
  assert.equal(isGrantedUrl('https://www.reddit.com/', ['https://example.com', wild]), true)
})

// ---------- 2. always-ask exclusions ----------
test('always-ask list and navigation rules are never covered by a grant', async () => {
  const { grantCovers, ALWAYS_ASK_TOOLS } = await load('src/site-grants.mjs')
  const grants = ['https://*.reddit.com']
  const page = { url: 'https://www.reddit.com/r/mod', contentDetail: { risky: true, sensitive: false, destination: null } }
  assert.deepEqual([...ALWAYS_ASK_TOOLS].sort(), ['chrome.clipboard.readText', 'chrome.clipboard.writeText', 'chrome.downloads.open', 'chrome.mail.draftAttach', 'chrome.uploadFile'])
  for (const tool of ALWAYS_ASK_TOOLS) assert.equal(grantCovers(tool, {}, page, grants), false, tool)
  // Content: password/payment/OTP target (sensitive) or failed classification is never covered.
  assert.equal(grantCovers('chrome.type', {}, { ...page, contentDetail: { risky: true, sensitive: true, destination: null } }, grants), false)
  assert.equal(grantCovers('chrome.click', {}, { url: page.url }, grants), false, 'missing preflight')
  assert.equal(grantCovers('chrome.clipboard.pasteText', {}, { ...page, contentDetail: { risky: true, sensitive: true, destination: null } }, grants), false)
  assert.equal(grantCovers('chrome.click', {}, page, grants), true)
  assert.equal(grantCovers('chrome.click', {}, { ...page, contentDetail: { risky: true, sensitive: false, destination: 'https://attacker.example' } }, grants), false, 'cross-origin link to ungranted site')
  assert.equal(grantCovers('chrome.click', {}, { ...page, contentDetail: { risky: true, sensitive: false, destination: 'https://old.reddit.com' } }, grants), true)
  assert.equal(grantCovers('chrome.click', {}, { url: 'https://example.com/', contentDetail: page.contentDetail }, grants), false, 'page not granted')
  // Navigation: destination must be granted HTTP(S); navigating an existing tab also needs its page granted.
  assert.equal(grantCovers('chrome.navigate', { url: 'https://old.reddit.com/r/mod', tabId: 7 }, page, grants), true)
  assert.equal(grantCovers('chrome.navigate', { url: 'https://attacker.example/', tabId: 7 }, page, grants), false)
  assert.equal(grantCovers('chrome.navigate', { url: 'https://www.reddit.com/', tabId: 7 }, { url: 'https://bank.example/' }, grants), false)
  assert.equal(grantCovers('chrome.navigate', { url: 'javascript:alert(1)', tabId: 7 }, page, grants), false)
  assert.equal(grantCovers('chrome.navigate', { url: 'http://www.reddit.com/' }, page, grants), false, 'scheme mismatch')
  assert.equal(grantCovers('chrome.tabs.create', { url: 'https://www.reddit.com/' }, { url: 'https://unrelated.example/' }, grants), true, 'new tab: destination only')
  assert.equal(grantCovers('chrome.tabs.create', {}, page, grants), false)
  assert.equal(grantCovers('chrome.tabs.close', {}, { tabs: [{ url: 'https://www.reddit.com/' }, { url: 'https://mail.example/' }] }, grants), false)
  assert.equal(grantCovers('chrome.tabs.close', {}, { tabs: [{ url: 'https://www.reddit.com/' }] }, grants), true)
  assert.equal(grantCovers('chrome.click', {}, page, []), false, 'no grants')
})

test('content preflight reports sensitive targets and cross-origin destinations; grant recheck fails closed', () => {
  const context = vm.createContext({ console, location: { href: 'https://www.reddit.com/r/mod' }, URL })
  vm.runInContext(readContentScript(), context)
  let sensitive = false, hasSensitivePage = false, link = null
  const element = { tagName: 'BUTTON', type: 'button', form: null, getAttribute: () => null, closest: () => null }
  Object.assign(context, { resolveTarget: () => element, findElement: () => element, closestClickable: () => element, deepActiveElement: () => element,
    isInputValueSensitive: node => node === element ? sensitive : hasSensitivePage })
  context.document = { activeElement: element, querySelectorAll: () => hasSensitivePage ? [{ tagName: 'INPUT', type: 'text' }] : [], elementFromPoint: () => element }
  const detail = (tool, params = {}) => JSON.parse(JSON.stringify(context.localContentRiskDetail(tool, params)))
  assert.deepEqual(detail('chrome.click'), { risky: false, sensitive: false, destination: null })
  element.tagName = 'INPUT'; sensitive = true
  assert.deepEqual(detail('chrome.type'), { risky: true, sensitive: true, destination: null }, 'password field')
  assert.deepEqual(detail('chrome.clipboard.pasteText', { text: 'x' }), { risky: true, sensitive: true, destination: null })
  sensitive = false
  assert.deepEqual(detail('chrome.clipboard.pasteText', { text: 'x' }), { risky: true, sensitive: false, destination: null })
  // B1: paste without explicit text reads the clipboard: always sensitive, even into an ordinary field.
  assert.deepEqual(detail('chrome.clipboard.pasteText'), { risky: true, sensitive: true, destination: null, clipboardRead: true })
  element.tagName = 'A'; element.closest = selector => selector === 'a[href]' ? { href: link, getAttribute: () => link } : null
  link = 'https://attacker.example/path?secret=1'
  assert.deepEqual(detail('chrome.click'), { risky: true, sensitive: false, destination: 'https://attacker.example' })
  link = 'javascript:alert(1)'
  assert.deepEqual(detail('chrome.click'), { risky: true, sensitive: true, destination: null })
  link = 'https://www.reddit.com/r/other'
  assert.deepEqual(detail('chrome.click'), { risky: false, sensitive: false, destination: null })
  element.closest = () => null; element.tagName = 'BUTTON'; hasSensitivePage = true
  assert.deepEqual(detail('chrome.click'), { risky: true, sensitive: true, destination: null }, 'button on a password/payment page')
  // Unchanged boolean used by Ask-risky mode.
  assert.equal(context.localContentRisk('chrome.click', {}), true)
  assert.equal(context.localContentRisk('chrome.clipboard.pasteText', {}), false)
  // Grant recheck right before effects.
  assert.throws(() => context.assertSiteGrantRisk('chrome.click', { __hermesSiteGrant: true }), { code: 'LOCAL_ACTION_RISK_CHANGED' })
  hasSensitivePage = false; element.tagName = 'A'; link = 'https://old.reddit.com/'
  element.closest = selector => selector === 'a[href]' ? { href: link, getAttribute: () => link } : null
  context.assertSiteGrantRisk('chrome.click', { __hermesGrantDestination: 'https://old.reddit.com' })
  link = 'https://attacker.example/'
  assert.throws(() => context.assertSiteGrantRisk('chrome.click', { __hermesGrantDestination: 'https://old.reddit.com' }), { code: 'LOCAL_ACTION_RISK_CHANGED' })
})

// ---------- 3. gate: grants, Pause, YOLO, cron fast-fail ----------
async function gateFixture({ mode = 'risky', grants = ['https://*.reddit.com'], links = ['moderation'], paused = false, timeoutMs = 60000 } = {}) {
  const f = fakeChrome({ stored: {
    hermesLocalControl: { approvalVersion: 1, mode, previousMode: 'risky', yoloConfirmed: mode === 'yolo', paused, log: [] },
    sidecarAgentAccess: { version: 1, links, profiles: { 'moderation': { grants, mayUseMyTabs: false } }, tabPlacement: 'window' }
  } })
  const listeners = []
  f.chrome.runtime.onConnect = { addListener: fn => listeners.push(fn) }
  const { createLocalActionGate } = await load('local-action-confirmation.mjs')
  const gate = createLocalActionGate(f.chrome, { timeoutMs })
  await gate.ready; await gate.access.ready
  const port = (sender = PANEL) => {
    const messages = [], handlers = [], closers = []
    const p = { name: 'hermes-local-control', sender, postMessage: m => messages.push(m), disconnect() {}, onMessage: { addListener: fn => handlers.push(fn) }, onDisconnect: { addListener: fn => closers.push(fn) } }
    gate.attachPort(p)
    return { messages, send: m => handlers.forEach(fn => fn(m)), close: () => closers.forEach(fn => fn()) }
  }
  return { ...f, gate, port }
}
const reddit = { tabId: 7, url: 'https://www.reddit.com/r/mod/about/queue?secret=Q' }
const safeDetail = { risky: true, sensitive: false, destination: null }

test('site grant auto-approves that profile only, logs "auto-approved (site grant: <profile>)" and works in Ask-everything', async () => {
  for (const mode of ['risky', 'everything']) {
    const f = await gateFixture({ mode })
    const result = await f.gate.authorize('chrome.click', {}, { ...reddit, contentDetail: safeDetail }, 'r1', { profile: 'moderation', caller: 'cron' })
    assert.equal(result.siteGrant, true)
    const entry = f.gate.view().log.at(-1)
    assert.equal(entry.decision, 'auto-approved (site grant: moderation)')
    assert.equal(entry.profile, 'moderation'); assert.equal(entry.caller, 'cron')
    assert.equal(entry.site, 'https://www.reddit.com', 'origin only, no path/query')
    // Another profile (not linked, no grants) is not covered even for the same site.
    const other = f.gate.authorize('chrome.click', {}, { ...reddit, contentDetail: safeDetail }, 'r2', { profile: 'main', caller: 'chat' }); other.catch(() => {})
    await tick(); assert.equal(f.gate.view().pending.length, 1, mode)
    f.gate.cancelAll(); await assert.rejects(other, { code: 'LOCAL_ACTION_CANCELLED' })
  }
})

test('restored decision log keeps site-grant and cron entries; forged decisions are dropped', async () => {
  const f = await gateFixture()
  await f.gate.authorize('chrome.click', {}, { ...reddit, contentDetail: safeDetail }, 'r1', { profile: 'moderation', caller: 'cron' })
  await assert.rejects(f.gate.authorize('chrome.uploadFile', {}, reddit, 'r2', { profile: 'moderation', caller: 'cron' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  f.stored.hermesLocalControl.log.push({ time: 'x', tool: 'chrome.click', decision: 'auto-approved (site grant: <img src=x>)' })
  const { createLocalActionGate } = await load('local-action-confirmation.mjs')
  const again = createLocalActionGate(f.chrome); await again.ready
  assert.deepEqual(again.view().log.map(e => e.decision), ['auto-approved (site grant: moderation)', 'needs approval (cron)'])
})

test('cron fails fast with needs_approval (no 60 s wait) and a content-free Chrome notification; chat still prompts', async () => {
  const f = await gateFixture({ grants: [] })
  const started = Date.now()
  await assert.rejects(f.gate.authorize('chrome.click', { selector: '#secret-selector' }, { ...reddit, contentDetail: safeDetail }, 'r1', { profile: 'moderation', caller: 'cron' }),
    error => error.code === 'LOCAL_ACTION_NEEDS_APPROVAL' && /chrome\.click on https:\/\/www\.reddit\.com/.test(error.message) && !/secret/i.test(error.message))
  assert.ok(Date.now() - started < 1000, 'no approval wait')
  const fast = await f.gate.authorize('chrome.click', {}, { ...reddit, contentDetail: safeDetail }, 'r1b', { profile: 'moderation', caller: 'cron' }).catch(e => e)
  assert.equal(fast.action, 'chrome.click'); assert.equal(fast.origin, 'https://www.reddit.com')
  assert.equal(f.gate.view().pending.length, 0)
  assert.equal(f.log.notifications.length, 1)
  assert.equal(f.log.notifications[0].body.message, "moderation's cron needed approval for chrome.click on https://www.reddit.com")
  assert.doesNotMatch(JSON.stringify(f.log.notifications), /secret|queue|selector/i)
  // Navigation is named by its destination origin.
  await assert.rejects(f.gate.authorize('chrome.navigate', { url: 'https://mail.example/inbox?x=1', tabId: 7 }, reddit, 'r2', { profile: 'moderation', caller: 'cron' }), /chrome\.navigate on https:\/\/mail\.example\./)
  // Always-ask items fail fast even on a granted site.
  const g = await gateFixture()
  for (const tool of ['chrome.clipboard.readText', 'chrome.uploadFile', 'chrome.clipboard.writeText']) await assert.rejects(g.gate.authorize(tool, {}, reddit, 'r', { profile: 'moderation', caller: 'cron' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' }, tool)
  await assert.rejects(g.gate.authorize('chrome.type', {}, { ...reddit, contentDetail: { risky: true, sensitive: true, destination: null } }, 'r', { profile: 'moderation', caller: 'cron' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' }, 'password field')
  // A chat caller on the same action gets the normal prompt.
  const chat = f.gate.authorize('chrome.click', {}, { ...reddit, contentDetail: safeDetail }, 'r3', { profile: 'moderation', caller: 'chat' }); chat.catch(() => {})
  await tick(); assert.equal(f.gate.view().pending.length, 1)
  assert.equal(f.gate.view().pending[0].profile, 'moderation')
  f.gate.cancelAll()
})

test('Pause blocks granted cron actions; YOLO is unchanged and separate', async () => {
  const f = await gateFixture({ paused: true })
  await assert.rejects(f.gate.authorize('chrome.click', {}, { ...reddit, contentDetail: safeDetail }, 'r', { profile: 'moderation', caller: 'cron' }), { code: 'AGENT_CONTROL_PAUSED' })
  // YOLO still auto-approves always-ask tools, but only on granted sites (SECURITY-DECISIONS-R1 B4 sandbox).
  const y = await gateFixture({ mode: 'yolo' })
  await y.gate.authorize('chrome.uploadFile', {}, reddit, 'r', { profile: 'moderation', caller: 'cron' })
  assert.equal(y.gate.view().log.at(-1).decision, 'auto-approved (YOLO)')
})

test('closing the profile\'s own workspace tabs is routine; other tabs still ask', async () => {
  const f = await gateFixture({ grants: [] })
  await f.gate.authorize('chrome.tabs.close', { tabIds: [101] }, { tabs: [{ id: 101, url: 'https://mail.example/' }], workspaceOwned: true }, 'r', { profile: 'moderation', caller: 'cron' })
  assert.equal(f.gate.view().log.at(-1).decision, 'auto-approved (policy)')
  await assert.rejects(f.gate.authorize('chrome.tabs.close', { tabIds: [5] }, { tabs: [{ id: 5, url: 'https://mail.example/' }], workspaceOwned: false }, 'r', { profile: 'moderation', caller: 'cron' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
})

// ---------- 4. trusted panel controls and link flow ----------
test('grants, links, my-tabs and placement change only from the trusted side panel port', async () => {
  const f = await gateFixture({ grants: [] })
  const tabPanel = f.port({ ...PANEL, tab: { id: 9 } })
  tabPanel.send({ type: 'access', action: 'grant-add', profile: 'moderation', origin: 'https://*.reddit.com' }); await settle()
  assert.deepEqual(f.gate.access.grantsFor('moderation'), [], 'panel opened as a tab cannot grant')
  // Direct calls with a forged sender are refused too.
  await assert.rejects(f.gate.changeAccess({ action: 'grant-add', profile: 'moderation', origin: 'https://x.example' }, { id: 'other', url: PANEL.url }), { code: 'LOCAL_CONTROL_FORBIDDEN' })
  const panel = f.port()
  await settle()
  panel.send({ type: 'access', action: 'grant-add', profile: 'moderation', origin: 'https://*.Reddit.com/' }); await settle()
  assert.deepEqual(f.gate.access.grantsFor('moderation'), ['https://*.reddit.com'])
  assert.deepEqual(f.stored.sidecarAgentAccess.profiles['moderation'].grants, ['https://*.reddit.com'])
  panel.send({ type: 'access', action: 'grant-add', profile: 'moderation', origin: 'https://example.com/path' }); await settle()
  assert.equal(panel.messages.at(-1).type, 'local-control-error'); assert.equal(panel.messages.at(-1).code, 'LOCAL_GRANT_INVALID')
  panel.send({ type: 'access', action: 'grant-add', profile: 'not-linked', origin: 'https://example.com' }); await settle()
  assert.equal(panel.messages.at(-1).code, 'LOCAL_ACCESS_INVALID')
  panel.send({ type: 'access', action: 'my-tabs', profile: 'moderation', value: true }); await settle()
  assert.equal(f.gate.access.mayUseMyTabs('moderation'), true)
  panel.send({ type: 'access', action: 'tab-placement', value: 'group' }); await settle()
  assert.equal(f.gate.access.tabPlacement(), 'group')
  const audit = f.gate.view().log.map(e => e.decision)
  assert.deepEqual(audit, ['site grant added', 'my tabs: on', 'agent tabs: group'])
  panel.send({ type: 'access', action: 'link-remove', profile: 'moderation' }); await settle()
  assert.deepEqual(f.gate.access.links(), []); assert.deepEqual(f.gate.access.grantsFor('moderation'), [], 'removing a link drops its grants')
  assert.equal(f.gate.view().access.links.length, 0)
})

test('link request: panel Allow/Deny via trusted port; already linked answers yes; 120 s timeout = not linked', async () => {
  const f = await gateFixture({ links: ['main'] })
  const replies = []
  f.gate.access.requestLink({ id: 'a', profile: 'main' }, allowed => replies.push(['a', allowed]))
  assert.deepEqual(replies, [['a', true]])
  // Panel closed: Chrome notification, which never approves.
  f.gate.access.requestLink({ id: 'b', profile: 'moderation' }, allowed => replies.push(['b', allowed]))
  assert.equal(f.log.notifications.at(-1).id, 'sidecar-link-b')
  assert.match(f.log.notifications.at(-1).body.message, /Hermes profile moderation wants to use this Chrome/)
  assert.deepEqual(f.gate.view().access.linkRequests.map(r => r.profile), ['moderation'])
  const forged = f.port({ ...PANEL, url: PANEL.url + '?x' })
  forged.send({ type: 'access', action: 'link-decision', id: 'b', allowed: true }); await settle()
  assert.deepEqual(f.gate.access.links(), ['main'])
  const panel = f.port(); await settle()
  panel.send({ type: 'access', action: 'link-decision', id: 'b', allowed: true }); await settle()
  assert.deepEqual(replies.at(-1), ['b', true]); assert.deepEqual(f.gate.access.links(), ['main', 'moderation'])
  assert.equal(f.gate.view().log.at(-1).decision, 'link allowed')
  f.gate.access.requestLink({ id: 'c', profile: 'other' }, allowed => replies.push(['c', allowed]))
  panel.send({ type: 'access', action: 'link-decision', id: 'c', allowed: false }); await settle()
  assert.deepEqual(replies.at(-1), ['c', false]); assert.ok(!f.gate.access.links().includes('other'))
  // Timeout.
  const { createAccessControls, LINK_TIMEOUT_MS } = await load('src/access-controls.mjs')
  assert.equal(LINK_TIMEOUT_MS, 120000)
  const quick = createAccessControls(fakeChrome().chrome, { linkTimeoutMs: 20 }); await quick.ready
  const answer = await new Promise(resolve => quick.requestLink({ id: 'd', profile: 'late' }, resolve))
  assert.equal(answer, false); assert.deepEqual(quick.links(), [])
  // Invalid names never prompt.
  const bad = []; quick.requestLink({ id: 'e', profile: '../evil' }, allowed => bad.push(allowed)); assert.deepEqual(bad, [false])
})

test('pairing links its creating profile once; removing it sticks; unpair clears links and grants', async () => {
  const { createAccessControls } = await load('src/access-controls.mjs')
  const f = fakeChrome(); const access = createAccessControls(f.chrome); await access.ready
  assert.equal(await access.ensureInitialLink('main', 'main|1'), true)
  assert.deepEqual(access.links(), ['main'])
  await access.handle({ action: 'link-remove', profile: 'main' })
  assert.equal(await access.ensureInitialLink('main', 'main|1'), false); assert.deepEqual(access.links(), [])
  await access.ensureInitialLink('main', 'main|2')
  await access.handle({ action: 'grant-add', profile: 'main', origin: 'https://example.com' })
  await access.clearLinks(); assert.deepEqual(access.links(), []); assert.deepEqual(f.stored.sidecarAgentAccess.profiles, {})
})

// ---------- 5. protocol 3 frames (link set after a proven ready) ----------
function socketFixture(stored) {
  const sockets = []
  class Socket {
    constructor(url) { this.url = url; this.readyState = 0; this.sent = []; sockets.push(this) }
    open() { this.readyState = 1; this.onopen?.() }
    receive(message) { this.onmessage?.({ data: JSON.stringify(message) }) }
    send(text) { this.sent.push(JSON.parse(text)) }
    close(code = 1000) { this.readyState = 3; this.onclose?.({ code }) }
  }
  const timers = { setTimeout: () => 1, clearTimeout() {}, setInterval: () => 2, clearInterval() {} }
  return { Socket, timers, sockets, chrome: { storage: { local: { get: async () => stored, set: async () => {} } }, alarms: { create: async () => {} } } }
}

test('protocol 3: hello carries no label or secret, ready/3 carries the broker link set, links after ready and on change, link_request -> link_result', async () => {
  const { createBrokerClient } = await load('src/broker-client.js')
  const stored = { sidecarPairing: p3.pairingRecord({ label: '  Mod account\u0007 ', profile: 'main' }) }
  const f = socketFixture(stored)
  let links = ['main'], requests = []
  const client = createBrokerClient({ chrome: f.chrome, WebSocket: f.Socket, timers: f.timers, dispatch: async () => ({}),
    getLinks: () => links, onLinkRequest: (request, reply) => requests.push({ request, reply }) })
  await client.start()
  const socket = f.sockets[0]
  await p3.handshake(socket, { ready: { type: 'ready', protocol: 3, plugin: '0.1.0', profile: 'main', label: 'Mod account', links: ['main', 'moderation', '../bad'] } })
  assert.deepEqual(Object.keys(socket.sent[0]).sort(), ['nc', 'pairing', 'protocol', 'type'])
  assert.deepEqual(socket.sent[2], { type: 'links', profiles: ['main'], features: ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'] })
  assert.deepEqual(client.status().brokerLinks, ['main', 'moderation'])
  assert.equal(client.status().label, 'Mod account')
  socket.receive({ type: 'link_request', id: UUID(1), profile: 'moderation' })
  assert.deepEqual(requests[0].request, { id: UUID(1), profile: 'moderation' })
  links = ['main', 'moderation']
  requests[0].reply(true); client.sendLinks()
  requests[0].reply(false) // a second answer is ignored
  assert.deepEqual(socket.sent.slice(3), [{ type: 'link_result', id: UUID(1), profile: 'moderation', allowed: true }, { type: 'links', profiles: ['main', 'moderation'], features: ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'] }])
  socket.receive({ type: 'link_request', id: UUID(2), profile: 'bad name' })
  assert.deepEqual(socket.sent.at(-1), { type: 'link_result', id: UUID(2), profile: 'bad name', allowed: false })
  socket.receive({ type: 'link_request', id: 'not-a-uuid', profile: 'x' })
  assert.equal(requests.length, 1)
  client.stop()
  // Default label "Chrome"; a proven broker that answers an older protocol is a version mismatch.
  const g = socketFixture({ sidecarPairing: (({ label, ...rest }) => rest)(p3.pairingRecord()) })
  const second = createBrokerClient({ chrome: g.chrome, WebSocket: g.Socket, timers: g.timers, dispatch: async () => ({}) })
  await second.start()
  await p3.handshake(g.sockets[0], { ready: { type: 'ready', protocol: 2, links: [] } })
  assert.equal(second.status().state, 'offline')
  assert.match(second.status().lastError, /version mismatch/)
  second.stop()
})

test('new result error codes map exactly', async () => {
  const { brokerError } = await load('src/broker-client.js')
  assert.equal(brokerError({ code: 'LOCAL_ACTION_NEEDS_APPROVAL', message: 'm' }).code, 'needs_approval')
  assert.deepEqual(brokerError({ code: 'LOCAL_ACTION_NEEDS_APPROVAL', message: 'm', action: 'chrome.click', origin: 'https://www.reddit.com' }), { code: 'needs_approval', message: 'm', action: 'chrome.click', origin: 'https://www.reddit.com' })
  assert.deepEqual(brokerError({ code: 'LOCAL_ACTION_NEEDS_APPROVAL', message: 'm', action: 'x y', origin: 'https://a.example/path?q' }), { code: 'needs_approval', message: 'm' })
  assert.equal(brokerError({ code: 'LOCAL_ACTION_DENIED', message: 'm', origin: 'https://a.example' }).origin, undefined)
  assert.equal(brokerError({ code: 'NOT_LINKED', message: 'm' }).code, 'not_linked')
  assert.equal(brokerError({ code: 'OUTSIDE_WORKSPACE', message: 'm' }).code, 'outside_workspace')
  assert.equal(brokerError({ code: 'NO_TAB', message: 'm' }).code, 'no_tab')
})

// ---------- 6. agent workspace: window reuse, groups, cap ----------
async function workspaceFixture(placement = 'window') {
  const f = fakeChrome()
  f.addWindow({ focused: true }) // user window 1
  f.addTab({ windowId: 1, url: 'https://mail.example/inbox', active: true })
  const { createAgentWorkspace, groupTitle } = await load('src/agent-workspace.mjs')
  let mode = placement
  const ws = createAgentWorkspace({ chrome: f.chrome, placement: () => mode })
  return { ...f, ws, groupTitle, setMode: value => { mode = value } }
}

test('one unfocused agent window is created once, reused across runs and recreated only when closed', async () => {
  const f = await workspaceFixture()
  const first = await f.ws.openTab('moderation', 'https://www.reddit.com/')
  assert.equal(f.log.windowsCreate.length, 1)
  assert.equal(f.log.windowsCreate[0].focused, false)
  assert.equal(f.log.windowsUpdate.length, 0, 'never focuses')
  const agentWindow = first.tab.windowId
  assert.notEqual(agentWindow, 1)
  assert.equal(f.stored.sidecarAgentWorkspace.profiles.moderation.windowId, agentWindow, 'per-profile window id persisted')
  assert.equal(f.groups.get(first.tab.groupId).title, 'Sidecar · moderation')
  // A new worker (new run) reads the persisted id and reuses the window.
  const { createAgentWorkspace } = await load('src/agent-workspace.mjs')
  const nextRun = createAgentWorkspace({ chrome: f.chrome, placement: () => 'window' })
  const second = await nextRun.openTab('moderation', 'https://old.reddit.com/')
  assert.equal(second.tab.windowId, agentWindow); assert.equal(f.log.windowsCreate.length, 1)
  assert.equal(f.log.tabsCreate.at(-1).active, false)
  assert.equal(second.tab.groupId, first.tab.groupId)
  // Another profile gets its own unfocused window and group.
  const main = await nextRun.openTab('main', 'https://example.com/')
  assert.notEqual(main.tab.windowId, agentWindow); assert.notEqual(main.tab.groupId, first.tab.groupId)
  assert.equal(f.groups.get(main.tab.groupId).title, 'Sidecar · main')
  // User closes the agent window: next use recreates it (still unfocused).
  for (const tab of [...f.tabs.values()]) if (tab.windowId === agentWindow) f.tabs.delete(tab.id)
  f.windows.delete(agentWindow)
  const third = await nextRun.openTab('moderation', 'https://www.reddit.com/r/mod')
  assert.equal(f.log.windowsCreate.length, 3); assert.equal(f.log.windowsCreate[2].focused, false)
  assert.notEqual(third.tab.windowId, agentWindow)
  assert.equal(f.windows.get(1).focused, true, 'user window keeps focus')
  // Concurrent first use never creates two windows.
  const g = await workspaceFixture()
  await Promise.all([g.ws.openTab('a', 'https://a.example/'), g.ws.openTab('a', 'https://b.example/'), g.ws.openTab('b', 'https://c.example/')])
  assert.equal(g.log.windowsCreate.length, 2)
  assert.ok(g.log.windowsCreate.every(win => win.focused === false))
})

test('tab group in my current window: background tabs in the user window, never the agent window', async () => {
  const f = await workspaceFixture('group')
  const { tab } = await f.ws.openTab('moderation', 'https://www.reddit.com/')
  assert.equal(tab.windowId, 1); assert.equal(tab.active, false)
  assert.equal(f.log.windowsCreate.length, 0)
  assert.equal(f.groups.get(tab.groupId).title, 'Sidecar · moderation')
  assert.equal([...f.tabs.values()].find(t => t.url === 'https://mail.example/inbox').active, true, 'user tab stays active')
  const again = await f.ws.openTab('moderation', 'https://old.reddit.com/')
  assert.equal(again.tab.groupId, tab.groupId)
  assert.equal(await f.ws.inAgentWindow(tab), false)
})

test('workspace keeps at most 5 agent tabs, closing the oldest background ones first; membership excludes user tabs', async () => {
  const f = await workspaceFixture()
  const opened = []
  for (let i = 0; i < 7; i++) opened.push((await f.ws.openTab('moderation', `https://www.reddit.com/${i}`)).tab.id)
  // R4 X1: the first agent tab is the visible one in the agent window, so it is never evicted; the next oldest go.
  assert.equal(f.tabs.get(opened[0]).active, true)
  assert.deepEqual(f.log.tabsRemove, opened.slice(1, 3))
  const members = (await f.ws.memberTabs('moderation')).map(t => t.id).sort()
  assert.deepEqual(members, [opened[0], ...opened.slice(3)].sort())
  assert.equal(await f.ws.contains('moderation', opened[6]), true)
  const userTab = [...f.tabs.values()].find(t => t.windowId === 1).id
  assert.equal(await f.ws.contains('moderation', userTab), false)
  assert.equal(await f.ws.contains('main', opened[6]), false, 'other profile workspace')
})

for (const external of [null, 'reorder', 'activate']) test(`R8 legacy two background moves with Chrome index shifts, external=${external}`, async () => {
  const f = await workspaceFixture(); await f.ws.load(); const old = f.addWindow()
  const visible = f.addTab({ windowId: old.id, active: true, url: 'https://www.reddit.com/visible' })
  const a = f.addTab({ windowId: old.id, url: 'https://www.reddit.com/a' })
  const b = f.addTab({ windowId: old.id, url: 'https://www.reddit.com/b' })
  f.stored.sidecarAgentWorkspace = { session: f.ws.state().session, windowId: old.id, profiles: { moderation: { tabIds: [a.id, b.id, visible.id] } } }
  const { createAgentWorkspace } = await load('src/agent-workspace.mjs')
  const ws = createAgentWorkspace({ chrome: f.chrome }), move = f.chrome.tabs.move
  f.chrome.tabs.move = async (...args) => { const result = await move(...args); if (external === 'reorder') { b.index=0; visible.index=1 } else if (external === 'activate') { b.active=true; visible.active=false }; return result }
  if (external) {
    await assert.rejects(ws.openTab('moderation', 'https://www.reddit.com/new'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
    assert.deepEqual(f.log.tabsMove.map(x=>x.id), [a.id]); assert.equal(b.windowId, old.id)
  } else {
    const opened = await ws.openTab('moderation', 'https://www.reddit.com/new')
    assert.deepEqual(f.log.tabsMove.map(x=>x.id), [a.id,b.id]); assert.equal(a.windowId, opened.tab.windowId); assert.equal(b.windowId, opened.tab.windowId)
    assert.equal(visible.windowId,old.id);assert.equal(visible.active,true);assert.equal(visible.index,0)
  }
})

test('R5: lazy legacy migration moves only background members, never changes shared visibility or another profile', async () => {
  const f = await workspaceFixture()
  await f.ws.load()
  const old = f.addWindow()
  const a = f.addTab({ windowId: old.id, active: false, url: 'https://www.reddit.com/a' })
  const visible = f.addTab({ windowId: old.id, active: true, url: 'https://example.com/b' })
  const gid = await f.chrome.tabs.group({ tabIds: [a.id], createProperties: { windowId: old.id } })
  f.stored.sidecarAgentWorkspace = { session: f.ws.state().session, windowId: old.id,
    profiles: { moderation: { groupId: gid, tabIds: [a.id] }, main: { groupId: null, tabIds: [visible.id] } } }
  const { createAgentWorkspace } = await load('src/agent-workspace.mjs')
  const ws = createAgentWorkspace({ chrome: f.chrome })
  const before = { ...f.tabs.get(visible.id), index: undefined }
  const opened = await ws.openTab('moderation', 'https://www.reddit.com/new')
  assert.notEqual(opened.tab.windowId, old.id)
  assert.equal(f.tabs.get(a.id).windowId, opened.tab.windowId)
  assert.deepEqual({ ...f.tabs.get(visible.id), index: undefined }, before)
  assert.equal(f.log.tabsRemove.length, 0)
  assert.equal(f.log.windowsUpdate.length, 0)
  assert.equal(f.log.tabsUpdate.filter(x => x.props.active).length, 0)
  // An old visible tab is not moved: that would hide/reveal pages in a shared window.
  const main = await ws.openTab('main', 'https://example.com/new')
  assert.equal(f.tabs.get(visible.id).windowId, old.id)
  assert.notEqual(main.tab.windowId, opened.tab.windowId)
  assert.equal(await ws.inAgentWindow(f.tabs.get(visible.id), 'main'), false)
  // Once it is background, the next use migrates it without affecting the visible tab.
  f.tabs.get(visible.id).active = false
  await ws.openTab('main', 'https://example.com/again')
  assert.equal(f.tabs.get(visible.id).windowId, main.tab.windowId)
})

test('R5: cap is local to the profile window and revoked creation has zero browser side effects', async () => {
  const f = await workspaceFixture()
  const other = await f.ws.openTab('main', 'https://example.com/')
  const before = JSON.stringify(f.tabs.get(other.tab.id))
  for (let i = 0; i < 8; i++) await f.ws.openTab('moderation', `https://www.reddit.com/${i}`)
  assert.equal((await f.ws.memberTabs('moderation')).length, 5)
  assert.equal(JSON.stringify(f.tabs.get(other.tab.id)), before)
  assert.ok(!f.log.tabsRemove.includes(other.tab.id))
  const log = JSON.stringify(f.log)
  await assert.rejects(f.ws.openTab('new', 'https://new.example/', { assert: () => { throw new Error('revoked') } }), /revoked/)
  assert.equal(JSON.stringify(f.log), log)
})

test('R5: screenshots share the Chrome-wide capture budget across profile windows; expiry while queued mutates nothing', async () => {
  const f = await workerFixture({ links: ['moderation', 'main'], profiles: {
    moderation: { grants: ['https://*.reddit.com'], mayUseMyTabs: false },
    main: { grants: ['https://example.com'], mayUseMyTabs: false }
  } })
  const a = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/a' })
  const inactive = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/inactive' })
  const b = await f.run('chrome.tabs.create', { url: 'https://example.com/b' }, { profile: 'main' })
  const captures = []
  f.chrome.tabs.captureVisibleTab = (windowId, options, cb) => {
    const now = Date.now(), tooFast = captures.length && now - captures.at(-1).at < 500
    captures.push({ windowId, at: now })
    if (tooFast) f.chrome.runtime.lastError = { message: 'MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND quota' }
    cb(tooFast ? undefined : 'data:image/png;base64,AA')
    f.chrome.runtime.lastError = null
  }
  await Promise.all([
    f.run('chrome.screenshot', { tabId: a.tab.id }),
    f.run('chrome.screenshot', { tabId: b.tab.id }, { profile: 'main' })
  ])
  await f.run('chrome.screenshot', { tabId: a.tab.id })
  assert.equal(captures.length, 3)
  assert.ok(captures.slice(1).every((item, i) => item.at - captures[i].at >= 500))
  const updates = f.log.tabsUpdate.length
  await assert.rejects(f.run('chrome.screenshot', { tabId: inactive.tab.id }, { deadlineMs: Date.now() + 400 }), { code: 'DEADLINE_EXCEEDED' })
  await new Promise(resolve => setTimeout(resolve, 600))
  assert.equal(f.log.tabsUpdate.length, updates, 'expired capture never activates its target')
  assert.equal(captures.length, 3, 'expired capture never calls Chrome')
  assert.equal(f.log.windowsUpdate.length, 0)
})

test('R5: interleaved profiles create, activate and screenshot without cross-profile visibility writes or mutations', async () => {
  const f = await workerFixture({ links: ['moderation', 'main'], profiles: {
    moderation: { grants: ['https://*.reddit.com'], mayUseMyTabs: false },
    main: { grants: ['https://example.com'], mayUseMyTabs: false }
  } })
  const a = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/a' })
  const b = await f.run('chrome.tabs.create', { url: 'https://example.com/b' }, { profile: 'main' })
  assert.notEqual(a.tab.windowId, b.tab.windowId)
  const a2 = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/a2' })
  const b2 = await f.run('chrome.tabs.create', { url: 'https://example.com/b2' }, { profile: 'main' })
  for (const [profile, own, other] of [['moderation', a2, b], ['main', b2, a2]]) {
    const otherBefore = JSON.stringify([...f.tabs.values()].filter(t => t.windowId === other.tab.windowId))
    const writesBefore = f.log.tabsUpdate.length
    const planned = await f.context.visibilityChange('chrome.tabs.activate', {}, f.tabs.get(own.tab.id), [])
    assert.equal(planned.tabs.length, 2)
    assert.ok(planned.tabs.every(t => t.windowId === own.tab.windowId))
    await f.run('chrome.tabs.activate', { tabId: own.tab.id }, { profile })
    await f.run('chrome.screenshot', { tabId: own.tab.id }, { profile })
    assert.equal(JSON.stringify([...f.tabs.values()].filter(t => t.windowId === other.tab.windowId)), otherBefore)
    assert.ok(f.log.tabsUpdate.slice(writesBefore).every(x => f.tabs.get(x.id).windowId === own.tab.windowId))
    const change = await f.context.visibilityChange('chrome.tabs.activate', {}, f.tabs.get(own.tab.id), [])
    assert.ok(change.tabs.every(t => t.windowId === own.tab.windowId))
  }
  assert.equal(f.gate.view().pending.length, 0)
  assert.equal(f.log.notifications.length, 0)
  assert.equal(f.log.windowsUpdate.length, 0)
  assert.ok(f.log.windowsCreate.every(w => w.focused === false))
  assert.equal(f.tabs.get(f.userTab.id).active, true)
})

// ---------- 7. real worker: not_linked, scoping, fast fail, screenshot ----------
async function workerFixture({ preflight, before, ...access } = {}) {
  const stored = {
    hermesLocalControl: { approvalVersion: 1, mode: 'risky', previousMode: 'risky', paused: false, log: [] },
    // Default: the README example grant, so cron can open its reddit tabs at all.
    // moderation is the pairing's creator (initialLink), so it is attended unless a test says otherwise (R2 G5).
    sidecarAgentAccess: { version: 1, links: ['moderation'], profiles: { 'moderation': { grants: ['https://*.reddit.com'], mayUseMyTabs: false } }, tabPlacement: 'window', initialLink: 'moderation|fixture', ...access }
  }
  const f = fakeChrome({ stored, preflight })
  f.addWindow({ focused: true })
  const userTab = f.addTab({ windowId: 1, url: 'https://mail.example/inbox', active: true })
  before?.(f)
  const context = vm.createContext({ ...(await backgroundImports()), chrome: f.chrome, crypto: globalThis.crypto, atob, URL, console, setTimeout, clearTimeout, setInterval, clearInterval,
    createBrokerClient: () => ({ start: async () => {}, refresh: async () => {}, stop() {}, sendLinks() {}, status: () => ({ state: 'offline', lastError: null }) }), __HERMES_SKIP_AUTO_INITIALIZE__: true })
  vm.runInContext(fs.readFileSync(path.join(ext, 'background.js'), 'utf8').replace(/^import .*$/mg, ''), context)
  await context.getLocalActionGate().ready
  let n = 0
  const run = (tool, args = {}, extra = {}) => context.dispatchBrokerCommand({ id: UUID(++n), tool, args, deadlineMs: Date.now() + 30000, profile: 'moderation', caller: 'cron', ...extra })
  return { ...f, context, userTab, run, gate: context.getLocalActionGate() }
}

test('worker: unlinked or missing profile → not_linked before any browser access', async () => {
  const f = await workerFixture()
  await assert.rejects(f.run('chrome.tabs.list', {}, { profile: 'main' }), { code: 'NOT_LINKED' })
  await assert.rejects(f.run('chrome.tabs.list', {}, { profile: undefined }), { code: 'NOT_LINKED' })
  await assert.rejects(f.run('chrome.tabs.list', {}, { profile: '../x' }), { code: 'NOT_LINKED' })
})

test('worker: cron sees and touches only its workspace tabs unless "may use my tabs" is on', async () => {
  const f = await workerFixture()
  assert.deepEqual((await f.run('chrome.tabs.list')).tabs, [], 'user tabs hidden from cron')
  await assert.rejects(f.run('chrome.dom.snapshot'), { code: 'NO_TAB' })
  const created = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/', active: true, windowId: 1 })
  assert.equal(created.workspace, true); assert.notEqual(created.tab.windowId, 1, 'cron cannot place tabs in the user window')
  assert.equal(f.log.windowsCreate[0].focused, false)
  const listed = (await f.run('chrome.tabs.list')).tabs.map(t => t.id)
  assert.deepEqual(listed, [created.tab.id])
  const windows = (await f.run('chrome.windows.list', { populate: true })).windows
  assert.deepEqual(Array.from(windows, w => w.id), [created.tab.windowId]); assert.deepEqual(Array.from(windows[0].tabs, t => t.id), [created.tab.id])
  for (const [tool, args] of [['chrome.dom.snapshot', { tabId: f.userTab.id }], ['chrome.tabs.reload', { tabId: f.userTab.id }], ['chrome.tabs.close', { tabIds: [f.userTab.id] }],
    ['chrome.navigate', { tabId: f.userTab.id, url: 'https://www.reddit.com/' }], ['chrome.screenshot', { tabId: f.userTab.id }], ['chrome.windows.focus', { windowId: 1 }]])
    await assert.rejects(f.run(tool, args), { code: 'OUTSIDE_WORKSPACE' }, tool)
  // Default target is the workspace tab, not the user's active tab.
  await f.run('chrome.dom.snapshot')
  assert.equal(f.log.sent.at(-1).tabId, created.tab.id)
  // R8: closing the only agent tab explicitly closes its own workspace window.
  await f.run('chrome.tabs.close', { tabIds: [created.tab.id] })
  assert.equal(f.tabs.has(created.tab.id), false)
  assert.deepEqual(f.log.tabsRemove, [created.tab.id])
  assert.equal(f.gate.view().pending.length, 0)
  // Local permission: may use my tabs.
  // Its user tabs still need a granted origin (SECURITY-DECISIONS-R1 B4).
  const g = await workerFixture({ profiles: { 'moderation': { grants: ['https://*.reddit.com', 'https://mail.example'], mayUseMyTabs: true } } })
  assert.ok((await g.run('chrome.tabs.list')).tabs.some(t => t.id === g.userTab.id))
  await g.run('chrome.dom.snapshot', { tabId: g.userTab.id })
  assert.equal(g.log.sent.at(-1).tabId, g.userTab.id)
})

// Fake chrome.downloads (callback style). DownloadItem has no tab id, like real Chrome.
function installDownloads(f) {
  const items = [], listeners = []
  const reply = (cb, value) => { cb(value) }
  f.chrome.downloads = {
    search: (q, cb) => reply(cb, items.filter(d => (q.id === undefined || d.id === q.id) && (q.state === undefined || d.state === q.state)).slice(0, q.limit || 1000).map(d => ({ ...d }))),
    cancel: (id, cb) => { f.log.cancelled = [...(f.log.cancelled || []), id]; reply(cb) },
    open: (id, cb) => { f.log.opened = [...(f.log.opened || []), id]; reply(cb) },
    onCreated: { addListener: fn => listeners.push(fn) }
  }
  f.download = async item => {
    const full = { state: 'complete', url: `${item.referrer}file.bin`, finalUrl: `${item.referrer}file.bin`, filename: `/tmp/${item.id}.bin`, exists: true, ...item }
    items.unshift(full); for (const fn of listeners) fn({ ...full }); await settle(12)
  }
}

// R15 supersedes B5 for reads: only this profile’s Sidecar-started downloads.
test('worker: cron without "may use my tabs" gets needs_approval for every download tool; attended callers keep the list', async () => {
  const f = await workerFixture({ before: installDownloads })
  await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/r/mod/queue' })
  await f.download({ id: 1, referrer: 'https://mail.example/inbox' })
  await f.download({ id: 2, referrer: 'https://www.reddit.com/r/mod/queue' })
  assert.equal((await f.run('chrome.downloads.list')).downloads.length, 0)
  await assert.rejects(f.run('chrome.downloads.wait', { timeoutMs: 500, pollMs: 100 }), /Timeout waiting/)
  for (const [tool, args] of [['chrome.downloads.cancel', { id: 2 }], ['chrome.downloads.open', { id: 2 }]])
    await assert.rejects(f.run(tool, args), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' }, tool)
  assert.equal(f.log.cancelled, undefined); assert.equal(f.log.opened, undefined)
  await f.chrome.storage.session.set({ 'sidecarOwnDownloads:moderation:1': true, 'sidecarOwnDownloads:moderation:2': true })
  assert.deepEqual((await f.run('chrome.downloads.list', {}, { caller: 'chat' })).downloads.map(d => d.id), [2, 1])
  const g = await workerFixture({ before: installDownloads, profiles: { 'moderation': { grants: ['https://*.reddit.com'], mayUseMyTabs: true } } })
  await g.download({ id: 7, referrer: 'https://mail.example/inbox' })
  assert.equal((await g.run('chrome.downloads.list')).downloads.length, 0)
})

test('worker: cron needs_approval fails fast end-to-end; a site grant lets the same action run', async () => {
  const f = await workerFixture({ preflight: { risky: true, sensitive: false, destination: null }, profiles: { 'moderation': { grants: [], mayUseMyTabs: false } } })
  // Without a grant even opening a cross-origin tab would need approval, so seed the workspace locally.
  await assert.rejects(f.run('chrome.tabs.create', { url: 'https://www.reddit.com/r/mod' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  const { tab } = await f.context.getAgentWorkspace().openTab('moderation', 'https://www.reddit.com/r/mod')
  const started = Date.now()
  await assert.rejects(f.run('chrome.click', { selector: '#approve', tabId: tab.id }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.ok(Date.now() - started < 1000)
  assert.equal(f.log.notifications.at(-1).body.message, "moderation's cron needed approval for chrome.click on https://www.reddit.com")
  assert.ok(!f.log.sent.some(s => s.message.type === 'hermes-command' && s.message.commandId === 'chrome.click'), 'no dispatch')
  const g = await workerFixture({ preflight: { risky: true, sensitive: false, destination: null }, profiles: { 'moderation': { grants: ['https://*.reddit.com'], mayUseMyTabs: false } } })
  const opened = await g.run('chrome.tabs.create', { url: 'https://www.reddit.com/r/mod' })
  await g.run('chrome.click', { selector: '#approve', tabId: opened.tab.id })
  const command = g.log.sent.find(s => s.message.type === 'hermes-command' && s.message.commandId === 'chrome.click')
  assert.equal(command.message.parameters.__hermesSiteGrant, true, 'content script rechecks before effects')
  assert.equal(command.options.documentId, `doc-${opened.tab.id}`)
  assert.equal(g.gate.view().log.at(-1).decision, 'auto-approved (site grant: moderation)')
  // Password field on the granted site still needs approval → fails fast.
  g.setPreflight({ risky: true, sensitive: true, destination: null })
  await assert.rejects(g.run('chrome.type', { selector: '#password', text: 'x', tabId: opened.tab.id }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  // Cross-origin navigation only to a granted destination.
  await g.run('chrome.navigate', { tabId: opened.tab.id, url: 'https://old.reddit.com/r/mod' })
  await assert.rejects(g.run('chrome.navigate', { tabId: opened.tab.id, url: 'https://attacker.example/' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  await assert.rejects(g.run('chrome.navigate', { tabId: opened.tab.id, url: 'file:///etc/passwd' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  // Pause still blocks everything, including reads.
  await g.gate.setPaused(true, PANEL)
  await assert.rejects(g.run('chrome.tabs.list'), { code: 'AGENT_CONTROL_PAUSED' })
})

test('worker: screenshot of a background agent tab activates it inside the unfocused agent window only', async () => {
  const f = await workerFixture()
  const a = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/a' })
  const b = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/b' })
  assert.equal(f.tabs.get(a.tab.id).active, true); assert.equal(f.tabs.get(b.tab.id).active, false)
  const shot = await f.run('chrome.screenshot', { tabId: b.tab.id })
  assert.equal(shot.windowId, b.tab.windowId)
  assert.equal(JSON.stringify(f.log.tabsUpdate.at(-1)), JSON.stringify({ id: b.tab.id, props: { active: true } }))
  assert.equal(f.log.windowsUpdate.length, 0, 'no window focus')
  assert.equal(f.windows.get(1).focused, true)
  assert.equal(f.tabs.get(f.userTab.id).active, true, 'user tab untouched')
  // Group placement: a background agent tab lives in the user's window, so cron refuses to switch it.
  const g = await workerFixture({ tabPlacement: 'group' })
  g.addTab({ windowId: 1, url: 'https://news.example/', active: false })
  const c = await g.run('chrome.tabs.create', { url: 'https://www.reddit.com/c' })
  assert.equal(c.tab.windowId, 1)
  await assert.rejects(g.run('chrome.screenshot', { tabId: c.tab.id }), { code: 'OUTSIDE_WORKSPACE' })
  assert.equal(g.tabs.get(g.userTab.id).active, true)
})

test('worker: chat-created tabs go to the workspace in the background unless chat asks for a window or active tab', async () => {
  const f = await workerFixture()
  const quiet = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/' }, { caller: 'chat' })
  assert.equal(quiet.workspace, true); assert.notEqual(quiet.tab.windowId, 1); assert.equal(f.tabs.get(quiet.tab.id).active, true, 'first tab of the new unfocused agent window')
  assert.equal(f.tabs.get(f.userTab.id).active, true)
  const explicit = await f.run('chrome.tabs.create', { url: 'https://mail.example/compose', active: true }, { caller: 'chat' })
  // Same-origin as the user's tab in Ask-risky: routine, legacy creation in the user's window.
  assert.equal(explicit.workspace, undefined); assert.equal(explicit.tab.windowId, 1)
})
