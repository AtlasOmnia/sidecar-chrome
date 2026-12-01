// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// The cron-mode worker fixture (a copy of cron-mode.test.js's fake Chrome and workerFixture) for the
// 0.2.0 script-client and unattended-upload tests. Node-only fakes; no browser or broker is contacted.
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const backgroundImports = require('./background-imports')
const ext = path.resolve(__dirname, '..', '..')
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
  const context = vm.createContext({ ...(await backgroundImports()), chrome: f.chrome, crypto: globalThis.crypto, atob, URL, TextEncoder, console, setTimeout, clearTimeout, setInterval, clearInterval,
    createBrokerClient: () => ({ start: async () => {}, refresh: async () => {}, stop() {}, sendLinks() {}, status: () => ({ state: 'offline', lastError: null }) }), __HERMES_SKIP_AUTO_INITIALIZE__: true })
  vm.runInContext(fs.readFileSync(path.join(ext, 'background.js'), 'utf8').replace(/^import .*$/mg, ''), context)
  await context.getLocalActionGate().ready
  let n = 0
  const run = (tool, args = {}, extra = {}) => context.dispatchBrokerCommand({ id: UUID(++n), tool, args, deadlineMs: Date.now() + 30000, profile: 'moderation', caller: 'cron', ...extra })
  return { ...f, context, userTab, run, gate: context.getLocalActionGate() }
}


module.exports = { fakeChrome, workerFixture, UUID }
