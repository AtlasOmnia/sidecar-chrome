// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Small fake Chrome for the security round 1 (S4) worker tests: promise AND callback style like MV3,
// storage.local + storage.session, tabs/windows/groups, downloads, scripting, notifications.
// Every Chrome call with an effect is logged so tests can assert "no side effects".
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const backgroundImports = require('./background-imports')
const ext = path.resolve(__dirname, '../..')

function fakeChrome({ stored = {}, session = {}, preflight = { risky: false, sensitive: false, destination: null }, setAccessLevel } = {}) {
  const windows = new Map(), tabs = new Map(), groups = new Map(), downloads = []
  const log = { windowsCreate: [], windowsUpdate: [], tabsCreate: [], tabsUpdate: [], tabsRemove: [], sent: [], notifications: [], captured: [], executeScript: [], downloadsSearch: [], downloadsCancel: [], downloadsOpen: [] }
  const removedListeners = [], runtimeListeners = []
  const hooks = { beforeCapture: null, afterCapture: null, removed: (id, info) => { for (const listener of removedListeners) listener(id, info) } }
  let nextWindow = 1, nextTab = 100, nextGroup = 500
  const chrome = { runtime: { id: 'fixture', lastError: null, getURL: p => `chrome-extension://fixture/${p}`, getContexts: async () => [],
    onConnect: { addListener() {} }, onMessage: { addListener(listener) { runtimeListeners.push(listener) } }, onStartup: { addListener() {} }, onInstalled: { addListener() {} } } }
  const dual = fn => (...args) => {
    const cb = typeof args.at(-1) === 'function' ? args.pop() : null
    let value, error
    try { value = fn(...args) } catch (e) { error = e }
    if (!cb) return error ? Promise.reject(error) : Promise.resolve(value)
    if (error) { chrome.runtime.lastError = { message: error.message }; cb(undefined); chrome.runtime.lastError = null } else cb(value)
  }
  hooks.message = (message, sender) => new Promise((resolve, reject) => {
    try { const keep = runtimeListeners.at(-1)?.(message, sender, resolve); if (keep !== true) resolve(undefined) } catch (error) { reject(error) }
  })
  const copy = tab => ({ ...tab })
  function addWindow(props = {}) { const win = { id: nextWindow++, focused: false, type: 'normal', ...props }; windows.set(win.id, win); return win }
  function addTab(props) {
    const tab = { id: nextTab++, active: false, groupId: -1, index: 0, url: 'chrome://newtab/', title: 'Tab', ...props }
    if (tab.active) for (const other of tabs.values()) if (other.windowId === tab.windowId) other.active = false
    tabs.set(tab.id, tab); return tab
  }
  const getTab = id => { const tab = tabs.get(Number(id)); if (!tab) throw new Error(`No tab with id: ${id}.`); return tab }
  const activate = tab => { for (const other of tabs.values()) if (other.windowId === tab.windowId) other.active = other.id === tab.id }
  chrome.windows = {
    get: dual(id => { const win = windows.get(id); if (!win) throw new Error(`No window with id: ${id}.`); return { ...win } }),
    create: dual(props => {
      log.windowsCreate.push(props)
      const win = addWindow({ focused: props.focused !== false })
      const tab = addTab({ windowId: win.id, url: props.url || 'chrome://newtab/', active: true })
      return { ...win, tabs: [copy(tab)] }
    }),
    getLastFocused: dual(() => ({ ...([...windows.values()].find(win => win.focused) || windows.get(1)) })),
    getAll: dual((options = {}) => [...windows.values()].filter(win => !options.windowTypes || options.windowTypes.includes(win.type)).map(win => ({ ...win, ...(options.populate ? { tabs: [...tabs.values()].filter(t => t.windowId === win.id).map(copy) } : {}) }))),
    update: dual((id, props) => {
      log.windowsUpdate.push({ id, props })
      if (props.focused === true) for (const win of windows.values()) win.focused = win.id === id
      return { ...windows.get(id), ...props }
    }),
    onRemoved: { addListener() {} }
  }
  chrome.tabs = {
    get: dual(id => copy(getTab(id))),
    query: dual((q = {}) => [...tabs.values()].filter(t => (q.windowId === undefined || t.windowId === q.windowId) && (q.groupId === undefined || t.groupId === q.groupId) &&
      (q.active === undefined || t.active === q.active) && (!q.currentWindow || t.windowId === 1)).map(copy)),
    create: dual(props => { log.tabsCreate.push(props); const tab = addTab({ windowId: props.windowId ?? 1, url: props.url || 'chrome://newtab/', active: props.active !== false }); return copy(tab) }),
    update: dual((id, props) => {
      log.tabsUpdate.push({ id, props }); const tab = getTab(id)
      if (props.active) activate(tab)
      Object.assign(tab, props.url ? { url: props.url } : {}, typeof props.pinned === 'boolean' ? { pinned: props.pinned } : {}); return copy(tab)
    }),
    // Like Chrome: closing the active tab shows its right neighbour, else its left one.
    remove: dual(ids => {
      for (const id of [].concat(ids)) {
        log.tabsRemove.push(id); const gone = tabs.get(id); tabs.delete(id)
        if (!gone) continue
        for (const tab of tabs.values()) if (tab.openerTabId === id) {
          if (gone.openerTabId === undefined) delete tab.openerTabId
          else tab.openerTabId = gone.openerTabId
        }
        const rest = [...tabs.values()].filter(t => t.windowId === gone.windowId).sort((a, b) => a.index - b.index)
        for (const tab of rest) if (tab.index > gone.index) tab.index--
        if (!rest.length) {
          const focused = windows.get(gone.windowId)?.focused
          windows.delete(gone.windowId)
          if (focused && windows.size) windows.values().next().value.focused = true
        }
        if (gone.active) { const next = rest.find(t => t.index >= gone.index) || rest.at(-1); if (next) activate(next) }
        hooks.removed(id, { windowId: gone.windowId, isWindowClosing: !rest.length })
      }
    }),
    reload: dual(id => { log.tabsUpdate.push({ id, props: { reload: true } }) }),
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
    captureVisibleTab: (windowId, options, cb) => {
      hooks.beforeCapture?.(windowId)
      log.captured.push(windowId)
      const active = [...tabs.values()].find(t => t.windowId === windowId && t.active)
      cb(`data:image/png;base64,${Buffer.from(String(active?.url)).toString('base64')}`)
      hooks.afterCapture?.(windowId)
    },
    onRemoved: { addListener(listener) { removedListeners.push(listener) } }
  }
  chrome.tabGroups = {
    get: dual(id => { const g = groups.get(id); if (!g) throw new Error(`No group with id: ${id}.`); return { ...g } }),
    update: dual((id, props) => { Object.assign(groups.get(id), props); return { ...groups.get(id) } })
  }
  chrome.scripting = { executeScript: (details, cb) => {
    log.executeScript.push(details)
    if (details.target.allFrames) { cb([{ frameId: 0, documentId: `doc-${details.target.tabId}`, result: { active: false, children: 0, ...(details.args ? { url: getTab(details.target.tabId).url, title: getTab(details.target.tabId).title, depth: 0 } : {}) } }]); return }
    cb((details.target.frameIds || [0]).map(frameId => ({ frameId, documentId: `doc-${details.target.tabId}-${getTab(details.target.tabId).url}`, result: getTab(details.target.tabId).url })))
  } }
  // Like Chrome, storage reads return copies whose object keys need not keep insertion order
  // (R17e: real session storage reordered frame-identity keys). Keys are reversed recursively.
  const reorder = v => Array.isArray(v) ? v.map(reorder) : v && typeof v === 'object'
    ? Object.fromEntries(Object.keys(v).reverse().map(k => [k, reorder(v[k])])) : v
  const area = (data, extra = {}) => ({ get: async () => reorder(JSON.parse(JSON.stringify(data))), set: async values => { Object.assign(data, JSON.parse(JSON.stringify(values))) }, remove: async key => { for (const k of [].concat(key)) delete data[k] }, ...extra })
  chrome.storage = { local: area(stored, setAccessLevel ? { setAccessLevel } : {}), session: area(session), onChanged: { addListener() {} } }
  chrome.notifications = { create: async (id, body) => { log.notifications.push({ id, body }); return id }, clear: async () => true, onClicked: { addListener() {} } }
  chrome.action = { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} }
  chrome.downloads = {
    search: (q, cb) => { log.downloadsSearch.push(q); cb(downloads.filter(d => q.id === undefined || d.id === q.id).map(d => ({ ...d }))) },
    cancel: (id, cb) => { log.downloadsCancel.push(id); cb() },
    open: (id, cb) => { log.downloadsOpen.push(id); cb() },
    onCreated: { addListener() {} }
  }
  chrome.alarms = { onAlarm: { addListener() {} }, create: async () => {} }
  return { chrome, windows, tabs, groups, downloads, log, stored, session, hooks, addWindow, addTab, activate, setPreflight: value => { preflight = value } }
}

const PANEL = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html' }
const UUID = n => `${String(n).padStart(8, '0')}-2222-4222-8222-222222222222`

// The real background.js in a vm, with a stub broker client that records its use.
// Every linked profile is attended (unattendedOnly: false) unless the test sets `unattendedOnly`
// (null = no stored setting, so the default applies: the first link is the creator).
async function workerFixture({ mode = 'risky', grants = ['https://*.reddit.com'], mayUseMyTabs = false, unattendedOnly = false, tabPlacement = 'window', links = ['moderation'], before, chromeOptions = {}, extraStored = {} } = {}) {
  const stored = {
    hermesLocalControl: { approvalVersion: 1, mode, previousMode: 'risky', yoloConfirmed: mode === 'yolo', paused: false, log: [] },
    sidecarAgentAccess: { version: 1, links, profiles: Object.fromEntries(links.map(name => [name, { grants, mayUseMyTabs, ...(typeof unattendedOnly === 'boolean' ? { unattendedOnly } : {}) }])), tabPlacement, initialLink: `${links[0]}|fixture` },
    ...extraStored
  }
  const f = fakeChrome({ stored, ...chromeOptions })
  f.addWindow({ focused: true })
  const userTab = f.userTab = f.addTab({ windowId: 1, url: 'https://mail.example/inbox', active: true })
  before?.(f)
  return restartWorker(f)
}

async function restartWorker(f) {
  const userTab = f.userTab
  const broker = { created: 0, started: 0, refreshed: 0, alarms: 0 }
  const context = vm.createContext({ ...(await backgroundImports()), chrome: f.chrome, URL, console, setTimeout, clearTimeout, setInterval, clearInterval, crypto: globalThis.crypto, atob,
    createBrokerClient: () => { broker.created++; return { start: async () => { broker.started++ }, refresh: async () => { broker.refreshed++ }, handleAlarm: () => { broker.alarms++ }, stop() {}, sendLinks() {}, status: () => ({ state: 'offline', lastError: null }) } },
    __HERMES_SKIP_AUTO_INITIALIZE__: true })
  vm.runInContext(fs.readFileSync(path.join(ext, 'background.js'), 'utf8').replace(/^import .*$/mg, ''), context)
  await context.getLocalActionGate().ready
  let n = 0
  const run = (tool, args = {}, extra = {}) => context.dispatchBrokerCommand({ id: UUID(++n), tool, args, deadlineMs: Date.now() + 30000, profile: 'moderation', caller: 'cron', session: 's1', ...extra })
  return { ...f, context, userTab, run, broker, gate: context.getLocalActionGate() }
}

module.exports = { fakeChrome, workerFixture, restartWorker, PANEL, UUID }
