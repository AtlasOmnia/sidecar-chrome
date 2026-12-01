// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
// Agent workspace per (this pairing, Hermes profile) — docs/CONTRACT-cron-mode.md section 3.
// Default: one dedicated window per Hermes profile in this paired Chrome profile, created unfocused
// on first use and reused across runs (session-bound id; recreated only when closed), with a
// "Sidecar · <profile>" tab group inside it. Alternative (panel Settings): a tab group in the user's
// current window. Agent tabs are always created with active:false and no window is ever focused.
// Window, tab and group ids are unique only within one browser session (SECURITY-DECISIONS-R1 B6), so the
// saved state is stamped with a marker kept in chrome.storage.session (survives worker restarts, cleared
// when the browser restarts). A missing or different marker discards the saved ids.
export const WORKSPACE_KEY = 'sidecarAgentWorkspace'
export const BROWSER_SESSION_KEY = 'sidecarBrowserSession'
export const WORKSPACE_TAB_CAP = 5
// Physical own-tab limit, independent of unverifiable/stranded working-set exclusions.
export const HARD_TAB_CEILING = 2 * WORKSPACE_TAB_CAP
export const groupTitle = profile => `Sidecar · ${profile}`
const isId = value => Number.isInteger(value) && value >= 0
const membershipUnverifiable = () => Object.assign(new Error('Workspace membership cannot be verified.'), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' })

// R13: isolated-world sticky activation, including cross-origin subframes. Counting
// each frame's immediate children detects omitted/restricted frames without a new
// webNavigation permission. Missing/malformed results are unknown, never inactive.
// Session-only provenance. Individual keys avoid read/modify/write races between tabs.
export const TAB_EPOCH_KEY = 'sidecarTabEpoch'
const tabKey = tab => `sidecarTab:${tab.id}:${tab.windowId}`
const pendingTabKey = id => `sidecarPendingTabUse:${id}`
const aliasTabKey = id => `sidecarTabAlias:${id}`
const protectedTabKey = id => `sidecarReadProtected:${id}`
const tabQueues = new WeakMap()
const tabWorkers = new WeakMap()
export function beginTabWorker(chrome) {
  tabWorkers.set(chrome, { latches: new Map(), aliases: new Map(), trustedUnused: new Set(), verifiedDocuments: new Map(), persistedDocuments: new Map(), initialTabs: new Set(), owned: new Map(), members: new Map(), groups: new Map() })
  tabQueues.delete(chrome)
}
function tabWorker(chrome) {
  if (!tabWorkers.has(chrome)) beginTabWorker(chrome)
  return tabWorkers.get(chrome)
}
function workspaceStamp(chrome, tab, profile = null) {
  const worker = tabWorker(chrome)
  profile ||= worker.members.get(tab.id) || worker.groups.get(tab.groupId)
  if (!profile) return {}
  worker.members.set(tab.id, profile)
  return { workspace: true, profile }
}
// Commit membership on the per-tab provenance BEFORE the separate journal/history.
// Never manufacture unused evidence: absent provenance remains unknown.
async function protectWorkspaceTab(chrome, tab, profile) {
  const stamp = workspaceStamp(chrome, tab, profile)
  try {
    const key = tabKey(tab), saved = await boundedStorage(chrome.storage.session.get([key]))
    if (saved[key]?.workspace === true && saved[key]?.profile === profile) return
    await boundedStorage(chrome.storage.session.set({ [key]: { ...saved[key], ...stamp } }))
  } catch { tabWorker(chrome).latches.set(tab.id, 'failed'); throw membershipUnverifiable() }
}
function tabSerial(chrome, fn) {
  const next = (tabQueues.get(chrome) || Promise.resolve()).then(fn, fn)
  tabQueues.set(chrome, next.catch(() => {}))
  return next
}
// Bound individual awaits, not just the queue owner: a late storage answer must
// never resume the abandoned operation and overwrite a later safety decision.
async function boundedStorage(operation) {
  let timer
  try { return await Promise.race([operation, new Promise((_, reject) => { timer = setTimeout(() => reject(membershipUnverifiable()), 500) })]) }
  finally { clearTimeout(timer) }
}
// `shadow` counts child frames inside (open or closed) shadow trees: window.frames
// lists document-tree child frames only (R22: reddit's devvit webview iframe).
const shadowCount = r => r.result.shadow ?? 0
function inactiveFrames(results) {
  return Array.isArray(results) && results.length > 0 && results.some(r => r.frameId === 0) &&
    new Set(results.map(r => r.frameId)).size === results.length &&
    results.every(r => Number.isInteger(r.frameId) && typeof r.documentId === 'string' && !r.error && r.result?.active === false && Number.isInteger(r.result.children) && r.result.children >= 0 && Number.isInteger(shadowCount(r)) && shadowCount(r) >= 0) &&
    results.length === 1 + results.reduce((n, r) => n + r.result.children + shadowCount(r), 0)
}
// WindowProxy parent/frames/indexed access is cross-origin safe. Collect a structural
// path in each isolated world; join paths to Chrome's frame/document IDs below.
// No webNavigation permission is requested. Missing/restricted frames fail closed.
// Path index -1: this frame is absent from parent.frames (a shadow-tree frame); the
// parent's own shadow-tree count must account for every such child exactly.
// Self-contained: executeScript serializes only this function.
export function probeFrame() {
  const path = []
  let current = window
  while (current !== current.parent) {
    const parent = current.parent
    let index = -1
    for (let i = 0; i < parent.frames.length; i++) if (parent.frames[i] === current) { index = i; break }
    if (path.length >= 128) throw new Error('Frame ancestry unavailable')
    path.unshift(index); current = parent
  }
  let shadow = 0
  if (typeof document !== 'undefined' && typeof document?.querySelectorAll === 'function') {
    const listed = new Set()
    for (let i = 0; i < window.frames.length; i++) listed.add(window.frames[i])
    const rootOf = element => {
      if (globalThis.chrome?.dom?.openOrClosedShadowRoot && typeof HTMLElement === 'function' && element instanceof HTMLElement) {
        try { return chrome.dom.openOrClosedShadowRoot(element) } catch { /* fall back to open roots */ }
      }
      return element.shadowRoot || null
    }
    const roots = [document]
    for (let r = 0; r < roots.length; r++) {
      if (roots.length > 10000) throw new Error('Too many shadow roots')
      for (const element of roots[r].querySelectorAll('*')) {
        const root = rootOf(element)
        if (root) roots.push(root)
        if (r === 0) continue // Document-tree frames are window.frames.
        const tag = String(element.tagName).toUpperCase()
        // An embed's nested browsing context has no WindowProxy to count: unknown.
        if (tag === 'EMBED') throw new Error('Shadow-tree embed')
        if ((tag === 'IFRAME' || tag === 'FRAME' || tag === 'OBJECT') && element.contentWindow && !listed.has(element.contentWindow)) shadow++
      }
    }
  }
  return { active: globalThis.sidecarUserUsed === true || navigator.userActivation?.hasBeenActive, children: window.frames.length, shadow, path }
}
function frameDocuments(results) {
  if (!inactiveFrames(results)) return null
  const groups = new Map(), keyOf = path => JSON.stringify(path)
  for (const r of results) {
    // A sole root needs no ancestry lookup (also supports old inert fixtures).
    const path = r.result.path ?? (results.length === 1 && r.frameId === 0 ? [] : null)
    if (!Array.isArray(path) || !path.every(n => Number.isInteger(n) && n >= -1) || (r.frameId === 0) !== (path.length === 0)) return null
    if (!groups.has(keyOf(path))) groups.set(keyOf(path), [])
    groups.get(keyOf(path)).push({ r, path })
  }
  const frames = [], kids = new Map()
  for (const [key, members] of groups) {
    // Only shadow-tree siblings (terminal -1) can share a path; never an ancestor.
    if (members.length > 1 && JSON.parse(key).at(-1) !== -1) return null
    for (const { r, path } of members) {
      for (let n = 0; n < path.length; n++) if (groups.get(keyOf(path.slice(0, n)))?.length !== 1) return null
      const parent = path.length ? groups.get(keyOf(path.slice(0, -1)))[0].r : null
      if (parent) {
        const count = kids.get(parent) || { tree: 0, shadow: 0 }
        if (path.at(-1) === -1) count.shadow++
        else if (path.at(-1) >= parent.result.children) return null
        else count.tree++
        kids.set(parent, count)
      }
      frames.push({ frameId: r.frameId, documentId: r.documentId, parentFrameId: parent ? parent.frameId : -1 })
    }
  }
  // Exact per-parent accounting: no omitted, extra or misattributed child frame.
  if (!results.every(r => (kids.get(r)?.tree || 0) === r.result.children && (kids.get(r)?.shadow || 0) === shadowCount(r))) return null
  return frames.sort((a, b) => a.frameId - b.frameId)
}
// chrome.storage can reorder dictionary keys. Compare the canonical frame set's
// identity fields, never object serialization order; malformed/missing sets still
// fail closed. frameDocuments sorts by frameId before persistence/comparison.
const sameFrames = (a, b) => Array.isArray(a) && Array.isArray(b) && a.length > 0 && a.length === b.length &&
  a.every((frame, i) => frame && b[i] && Number.isInteger(frame.frameId) && typeof frame.documentId === 'string' &&
    Number.isInteger(frame.parentFrameId) && frame.frameId === b[i].frameId &&
    frame.documentId === b[i].documentId && frame.parentFrameId === b[i].parentFrameId)
async function unusedDocument(chrome, tabId) {
  try {
    const results = await boundedStorage(new Promise((resolve, reject) => {
      chrome.scripting.executeScript({ target: { tabId, allFrames: true }, injectImmediately: true,
        func: probeFrame
      }, results => chrome.runtime.lastError ? reject(membershipUnverifiable()) : resolve(results))
    }))
    return frameDocuments(results)
  } catch { return null }
}
export async function tabUseState(chrome, tab, { created = false, used = false, verifiedFrames = null, profile = null } = {}) {
  const worker = tabWorker(chrome), seen = new Set()
  while (worker.aliases.has(tab.id) && !seen.has(tab.id)) { seen.add(tab.id); tab = { ...tab, id: worker.aliases.get(tab.id) } }
  workspaceStamp(chrome, tab, profile)
  if (used) worker.latches.set(tab.id, 'pending')
  else if (worker.latches.has(tab.id)) return worker.latches.get(tab.id) === 'used' ? 'used' : 'unknown'
  // Independent durability paths: a failed first latch must not suppress the used record.
  const writeAhead = used ? (async () => {
    const local = await boundedStorage(chrome.storage.local.get([pendingTabKey(tab.id), WORKSPACE_KEY]))
    const prior = local?.[pendingTabKey(tab.id)]
    if (prior?.workspace && prior.profile) workspaceStamp(chrome, tab, prior.profile)
    for (const [owner, entry] of Object.entries(local?.[WORKSPACE_KEY]?.profiles || {})) if (entry.tabIds?.includes(tab.id) || (isId(entry.groupId) && entry.groupId === tab.groupId)) workspaceStamp(chrome, tab, owner)
    await boundedStorage(chrome.storage.local.set({ [pendingTabKey(tab.id)]: { used: true, ...workspaceStamp(chrome, tab) } }))
    return true
  })().catch(() => { worker.latches.set(tab.id, 'failed'); return false }) : Promise.resolve(false)
  return tabSerial(chrome, async () => {
    await writeAhead // bounded; failure does not end the independent session path
    const area = chrome.storage.session, saved = await boundedStorage(area.get(null))
    const aliases = new Set()
    while (Number.isInteger(saved[aliasTabKey(tab.id)]) && !aliases.has(tab.id)) { aliases.add(tab.id); worker.aliases.set(tab.id, saved[aliasTabKey(tab.id)]); tab = { ...tab, id: saved[aliasTabKey(tab.id)] } }
    const key = tabKey(tab)
    let epoch = saved[TAB_EPOCH_KEY]
    if (typeof epoch !== 'string') { epoch = randomMarker(); await boundedStorage(area.set({ [TAB_EPOCH_KEY]: epoch })) }
    const record = saved[key]
    const inherited = Object.entries(saved).find(([name, value]) => name.startsWith(`sidecarTab:${tab.id}:`) && value?.workspace === true)?.[1]
    if (inherited?.profile) workspaceStamp(chrome, tab, inherited.profile)
    used ||= Object.entries(saved).some(([name, value]) => name.startsWith(`sidecarTab:${tab.id}:`) && value?.epoch === epoch && value.used === true)
    if (used) {
      if (record?.epoch !== epoch || record.used !== true || (workspaceStamp(chrome, tab).workspace && !record.workspace)) await boundedStorage(area.set({ [key]: { epoch, used: true, ...workspaceStamp(chrome, tab) } }))
      worker.latches.set(tab.id, 'used'); return 'used'
    }
    const local = await boundedStorage(chrome.storage.local.get([pendingTabKey(tab.id)]))
    if (local?.[pendingTabKey(tab.id)]) { worker.latches.set(tab.id, 'failed'); return 'unknown' }
    if (record?.epoch === epoch && record.used === false) {
      if (verifiedFrames && (worker.trustedUnused.has(tab.id) || worker.initialTabs.has(tab.id))) worker.trustedUnused.add(tab.id)
      worker.persistedDocuments.set(tab.id, record.frames)
      if (!worker.trustedUnused.has(tab.id)) {
        const frames = await unusedDocument(chrome, tab.id)
        // Exact full-set equality is mandatory across worker lifetimes. Legacy
        // top-only records cannot prove that no child document was replaced.
        if (!frames || record.documentId !== frames.find(r => r.frameId === 0)?.documentId || !sameFrames(frames, record.frames) || worker.latches.has(tab.id)) return 'unknown'
        worker.trustedUnused.add(tab.id); worker.verifiedDocuments.set(tab.id, frames)
      }
      if (verifiedFrames && !sameFrames(record.frames, verifiedFrames)) {
        await boundedStorage(area.set({ [key]: { epoch, used: false, documentId: verifiedFrames.find(r => r.frameId === 0).documentId, frames: verifiedFrames, ...workspaceStamp(chrome, tab) } }))
        worker.persistedDocuments.set(tab.id, verifiedFrames); worker.verifiedDocuments.set(tab.id, verifiedFrames)
      }
      return 'unused'
    }
    if (created) {
      const frames = await unusedDocument(chrome, tab.id)
      if (worker.latches.has(tab.id)) return 'unknown'
      const documentId = frames?.find(r => r.frameId === 0).documentId ?? null
      await boundedStorage(area.set({ [key]: { epoch, used: false, documentId, frames, ...workspaceStamp(chrome, tab) } }))
      worker.persistedDocuments.set(tab.id, frames)
      if (frames) { worker.trustedUnused.add(tab.id); worker.verifiedDocuments.set(tab.id, frames) }
      return frames ? 'unused' : 'unknown'
    }
    return 'unknown'
  }).catch(error => { worker.latches.set(tab.id, 'failed'); throw error })
}
export async function forgetTabUse(chrome, tabId) {
  tabWorker(chrome).latches.delete(tabId)
  tabWorker(chrome).members.delete(tabId); tabWorker(chrome).owned.delete(tabId); tabWorker(chrome).trustedUnused.delete(tabId); tabWorker(chrome).verifiedDocuments.delete(tabId)
  return tabSerial(chrome, async () => {
    const saved = await boundedStorage(chrome.storage.session.get(null))
    await boundedStorage(chrome.storage.session.remove([...Object.keys(saved).filter(key => key.startsWith(`sidecarTab:${tabId}:`)), protectedTabKey(tabId)]))
    await boundedStorage(chrome.storage.local.remove(pendingTabKey(tabId)))
    await boundedStorage(chrome.storage.session.remove(Object.keys(saved).filter(key => key.startsWith('sidecarTabAlias:') && saved[key] === tabId)))
    for (const [old, next] of tabWorker(chrome).aliases) if (next === tabId) tabWorker(chrome).aliases.delete(old)
  })
}
export async function cleanupMissingPendingTabUses(chrome) {
  const saved = await boundedStorage(chrome.storage.local.get(null))
  for (const key of Object.keys(saved)) {
    const match = /^sidecarPendingTabUse:(\d+)$/.exec(key)
    if (!match) continue
    const id = Number(match[1])
    try { await boundedStorage(chrome.tabs.get(id)) }
    catch (error) {
      if (new RegExp('^No tab with id: ' + id + '\\.?$').test(error?.message || '')) await boundedStorage(chrome.storage.local.remove(key))
    }
  }
}
export async function replaceTabUse(chrome, addedId, removedId) {
  const worker = tabWorker(chrome)
  worker.aliases.set(removedId, addedId)
  if (!worker.latches.has(addedId)) worker.latches.set(addedId, 'replacing') // Refuse reads while identity transfer is incomplete.
  return tabSerial(chrome, async () => {
    const oldLatch = worker.latches.get(removedId)
    const area = chrome.storage.session, saved = await boundedStorage(area.get(null)), epoch = saved[TAB_EPOCH_KEY]
    const keys = Object.keys(saved).filter(key => key.startsWith(`sidecarTab:${removedId}:`))
    const records = keys.map(key => saved[key]).filter(record => record?.epoch === epoch && typeof epoch === 'string')
    const local = await boundedStorage(chrome.storage.local.get([pendingTabKey(removedId)]))
    const pending = !!local?.[pendingTabKey(removedId)] || (oldLatch && oldLatch !== 'used')
    const used = oldLatch === 'used' || records.some(record => record.used === true)
    const inherited = keys.map(key => saved[key]).find(record => record?.workspace === true) || local?.[pendingTabKey(removedId)]
    const stamp = inherited?.workspace === true ? workspaceStamp(chrome, { id: addedId }, inherited.profile) : {}
    if (records.length || used || inherited?.workspace === true) {
      const tab = await boundedStorage(chrome.tabs.get(addedId))
      // The successor remains unknown while transferring. A failed local latch
      // must not suppress the independent session record; pending use is never
      // converted back into unused provenance by a replacement.
      if (pending || used) await boundedStorage(chrome.storage.local.set({ [pendingTabKey(addedId)]: { used: true, ...stamp } })).catch(() => {})
      await boundedStorage(area.set({ [aliasTabKey(removedId)]: addedId, [tabKey(tab)]: { epoch, used: !!used || !!pending, documentId: records.find(record => !record.used)?.documentId ?? null, frames: records.find(record => !record.used)?.frames ?? null, ...stamp } }))
      if (worker.trustedUnused.has(removedId)) { worker.trustedUnused.add(addedId); worker.verifiedDocuments.set(addedId, worker.verifiedDocuments.get(removedId)) }
      if (worker.latches.get(addedId) === 'replacing') {
        if (used) worker.latches.set(addedId, 'used')
        else if (!pending) worker.latches.delete(addedId)
      }
    } else await boundedStorage(area.set({ [aliasTabKey(removedId)]: addedId }))
    await boundedStorage(area.remove(keys))
    worker.latches.delete(removedId)
    await boundedStorage(chrome.storage.local.remove(pendingTabKey(removedId)))
  }).catch(error => { worker.latches.set(addedId, 'failed'); throw error })
}
export async function activationState(chrome, tabId, timeoutMs = 500, pristineBlank = () => false, requireKnown = false, allowDiscarded = false) {
  let timer, verifiedTab
  try {
    const operation = Promise.resolve().then(async () => {
      const latch = tabWorker(chrome).latches.get(tabId)
      if (latch) return latch === 'used' ? 'used' : null
      const tab = await chrome.tabs.get(tabId)
      if (!tab) return null
      verifiedTab = tab
      const state = await tabUseState(chrome, tab)
      if (state === 'used') return 'used'
      if (tabWorker(chrome).latches.has(tabId) || ((typeof requireKnown === 'function' ? requireKnown(tab) : requireKnown) && state === 'unknown' && !(tab.url === 'about:blank' && !tab.pendingUrl && tab.status !== 'loading' && pristineBlank(tabId)))) return null
      if (tab.discarded) return allowDiscarded && state === 'unused' ? 'unused' : null
      // Narrow departure/eviction exception: agent-created, never-navigated blank.
      // Reads never supply this provenance predicate. Arbitrary about:blank stays unknown.
      if (tab.url === 'about:blank' && !tab.pendingUrl && tab.status !== 'loading' && pristineBlank(tabId)) {
        return [{ frameId: 0, documentId: 'agent-pristine-blank', result: { active: false, children: 0 } }]
      }
      const results = await new Promise((resolve, reject) => {
      chrome.scripting.executeScript({ target: { tabId, allFrames: true }, injectImmediately: true,
        func: probeFrame
      }, results => chrome.runtime.lastError ? reject(new Error('Activation unavailable')) : resolve(results))
      })
      if (results?.some(r => r.result?.active === true)) {
        await tabUseState(chrome, tab, { used: true })
        return 'used'
      }
      return results
    })
    const results = await Promise.race([operation, new Promise(resolve => { timer = setTimeout(() => resolve(null), timeoutMs) })])
    if (results === 'used' || results === 'unused') return results
    const frames = frameDocuments(results), inactive = !!frames
    if (inactive && results[0]?.documentId !== 'agent-pristine-blank') {
      const worker = tabWorker(chrome)
      worker.verifiedDocuments.set(tabId, frames)
      if (worker.trustedUnused.has(tabId) && !sameFrames(worker.persistedDocuments.get(tabId), frames)) {
        // No storage await or microtask between the final probe and the effect.
        const timer = setTimeout(() => tabUseState(chrome, verifiedTab, { verifiedFrames: frames }).catch(() => {}), 0)
        timer?.unref?.()
      }
    }
    if (tabWorker(chrome).latches.has(tabId)) return tabWorker(chrome).latches.get(tabId) === 'used' ? 'used' : 'unknown'
    return inactive ? 'unused' : 'unknown'
  } catch { return 'unknown' } finally { clearTimeout(timer) }
}
export async function verifiedInactive(chrome, tabId, timeoutMs = 500, pristineBlank = () => false, requireKnown = false) {
  return await activationState(chrome, tabId, timeoutMs, pristineBlank, requireKnown) === 'unused'
}
export const userUsedTabsError = () => Object.assign(new Error('Sidecar cannot close or navigate a user-activated agent tab, or a tab whose activation cannot be checked. Close those tabs yourself, or use attended chat for explicit approval.'), { code: 'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS' })

function randomMarker() {
  const bytes = new Uint8Array(16)
  globalThis.crypto.getRandomValues(bytes)
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('')
}

function sanitize(saved) {
  const state = { session: null, legacyWindowId: null, profiles: {}, unknownTabIds: [], unknownGroupIds: [], readProtectedTabIds: [] }
  if (!saved || typeof saved !== 'object') return state
  if (typeof saved.session === 'string') state.session = saved.session
  state.unknownTabIds = Array.isArray(saved.unknownTabIds) ? saved.unknownTabIds.filter(isId) : []
  state.unknownGroupIds = Array.isArray(saved.unknownGroupIds) ? saved.unknownGroupIds.filter(isId) : []
  state.readProtectedTabIds = Array.isArray(saved.readProtectedTabIds) ? saved.readProtectedTabIds.filter(isId) : []
  if (isId(saved.windowId ?? saved.legacyWindowId)) state.legacyWindowId = saved.windowId ?? saved.legacyWindowId
  for (const [name, entry] of Object.entries(saved.profiles && typeof saved.profiles === 'object' ? saved.profiles : {})) {
    if (!entry || typeof entry !== 'object') continue
    state.profiles[name] = { mailWindowIds: Array.isArray(entry.mailWindowIds) ? entry.mailWindowIds.filter(isId).slice(-10) : [], windowId: isId(entry.windowId) ? entry.windowId : null, groupId: isId(entry.groupId) ? entry.groupId : null, tabIds: Array.isArray(entry.tabIds) ? entry.tabIds.filter(isId).slice(-50) : [] }
  }
  return state
}

export function createAgentWorkspace({ chrome, placement = () => 'window', cap = WORKSPACE_TAB_CAP, unresolved = () => false, assertWindow = async () => {} }) {
  let state = null, loading = null, chain = Promise.resolve(), historyDirty = false, saveChain = Promise.resolve(), revision = 0
  const journaledIds = new Set()
  const serial = fn => { const next = chain.then(fn, fn); chain = next.catch(() => {}); return next }
  // Marker of this browser session; null when session storage is unusable (then nothing saved is trusted).
  async function browserSession() {
    const area = chrome.storage?.session
    if (!area?.get || !area?.set) return null
    try {
      const saved = (await area.get([BROWSER_SESSION_KEY]))?.[BROWSER_SESSION_KEY]
      if (typeof saved === 'string' && /^[0-9a-f]{32}$/.test(saved)) return saved
      const marker = randomMarker()
      await area.set({ [BROWSER_SESSION_KEY]: marker })
      return marker
    } catch { return null }
  }
  function load() {
    if (state) return Promise.resolve(state)
    loading ||= (async () => {
      const marker = await browserSession()
      const saved = (await chrome.storage.local.get([WORKSPACE_KEY]))?.[WORKSPACE_KEY]
      const current = !!marker && saved?.session === marker
      const next = current ? sanitize(saved) : sanitize(null)
      if (!current && saved) {
        const previous = sanitize(saved)
        next.unknownTabIds = [...new Set([...previous.unknownTabIds, ...previous.readProtectedTabIds, ...Object.values(previous.profiles).flatMap(entry => entry.tabIds)])]
        next.unknownGroupIds = [...new Set([...previous.unknownGroupIds, ...Object.values(previous.profiles).map(entry => entry.groupId).filter(isId)])]
      }
      // Session-only monotonic protection journal survives a failed local history
      // save and worker termination before retry, without adopting ordinary tabs.
      let journal, localRecords
      try { journal = await boundedStorage(chrome.storage.session.get(null)); localRecords = await boundedStorage(chrome.storage.local.get(null)) } catch { throw membershipUnverifiable() }
      const pendingIds = Object.keys(journal).filter(key => /^sidecarReadProtected:\d+$/.test(key) && journal[key] === true).map(key => Number(key.split(':')[1]))
      for (const id of pendingIds) journaledIds.add(id)
      for (const [key, value] of [...Object.entries(journal), ...Object.entries(localRecords)]) {
        const match = /^(?:sidecarTab|sidecarPendingTabUse):(\d+)(?::\d+)?$/.exec(key)
        if (match && value?.workspace === true) {
          const id = Number(match[1]); next.readProtectedTabIds.push(id)
          if (value.profile) tabWorker(chrome).members.set(id, value.profile)
        }
      }
      for (const [profile, entry] of Object.entries(next.profiles)) {
        for (const id of entry.tabIds) { tabWorker(chrome).members.set(id, profile); tabWorker(chrome).owned.set(id, profile) }
        if (isId(entry.groupId)) tabWorker(chrome).groups.set(entry.groupId, profile)
      }
      historyDirty = pendingIds.some(id => !next.readProtectedTabIds.includes(id))
      next.readProtectedTabIds = [...new Set([...next.readProtectedTabIds, ...pendingIds])]
      next.session = marker
      state = next
      // Ids from another browser session may now name the user's own window, tabs or groups: drop them.
      if (saved && !current) await safe(chrome.storage.local.set({ [WORKSPACE_KEY]: state }))
      return state
    })().finally(() => { loading = null })
    return loading
  }
  const save = () => {
    historyDirty = true
    const version = ++revision
    const write = async () => {
      const pending = state.readProtectedTabIds.filter(id => !journaledIds.has(id))
      let journalOK = !pending.length, localOK = false
      try {
        if (pending.length) await boundedStorage(chrome.storage.session.set(Object.fromEntries(pending.map(id => [protectedTabKey(id), true]))))
        journalOK = true
        for (const id of pending) journaledIds.add(id)
      } catch {
        for (const id of pending) if (!tabWorker(chrome).latches.has(id)) tabWorker(chrome).latches.set(id, 'history-failed')
        // The independent local history write must still be attempted.
      }
      try { await boundedStorage(chrome.storage.local.set({ [WORKSPACE_KEY]: state })); localOK = true } catch { /* Either durable source is honoured. */ }
      if (journalOK || localOK) { if (revision === version) historyDirty = false }
      else {
        for (const id of pending) {
          if (!tabWorker(chrome).latches.has(id)) tabWorker(chrome).latches.set(id, 'history-failed')
        }
        throw membershipUnverifiable()
      }
      for (const id of state.readProtectedTabIds) if (tabWorker(chrome).latches.get(id) === 'history-failed') {
        tabWorker(chrome).latches.delete(id); tabWorker(chrome).trustedUnused.delete(id)
      }
    }
    const next = saveChain.then(write, write)
    saveChain = next.catch(() => {})
    return next
  }
  const ensureHistorySaved = async () => { if (historyDirty) await save() }
  const pristineBlankTabs = new Set(), blankLoads = new Map() // Never restored across worker restart.
  const entryFor = profile => (state.profiles[profile] ||= { windowId: null, groupId: null, tabIds: [] })
  async function departureState(tabId, allowDiscarded = false) {
    await load()
    return activationState(chrome, tabId, 500, id => pristineBlankTabs.has(id), tab => state.unknownTabIds.includes(tab.id) || state.readProtectedTabIds.includes(tab.id) || state.unknownGroupIds.includes(tab.groupId) || Object.values(state.profiles).some(entry => entry.tabIds.includes(tab.id) || (entry.groupId !== null && entry.groupId === tab.groupId)), allowDiscarded)
  }
  async function inactiveForDeparture(tabId) { return await departureState(tabId) === 'unused' }
  async function observeTab(tab) {
    await load()
    const profile = tabWorker(chrome).members.get(tab.id) || tabWorker(chrome).groups.get(tab.groupId)
    if (profile) {
      if (!state.readProtectedTabIds.includes(tab.id)) state.readProtectedTabIds.push(tab.id)
      workspaceStamp(chrome, tab, profile)
      let error
      try { await protectWorkspaceTab(chrome, tab, profile) } catch (failure) { error = failure }
      await save().catch(failure => { error ||= failure })
      if (error) throw error
    }
  }
  async function documentLoaded(tabId) {
    await load()
    const worker = tabWorker(chrome)
    if (!worker.members.has(tabId) || (!worker.trustedUnused.has(tabId) && !worker.initialTabs.has(tabId)) || worker.latches.has(tabId)) return
    const tab = await liveTab(tabId)
    if (!tab || tab.discarded || tab.status === 'loading') return
    const documentId = await unusedDocument(chrome, tabId)
    if (!documentId || worker.latches.has(tabId)) return
    await tabUseState(chrome, tab, { verifiedFrames: documentId })
    worker.initialTabs.delete(tabId)
  }
  function navigated(tabId, change) {
    if (!change?.url && change?.status !== 'loading') return
    pristineBlankTabs.delete(tabId)
    const previous = blankLoads.get(tabId) || { loads: 0, otherUrl: false }
    blankLoads.set(tabId, { loads: Math.min(2, previous.loads + (change.status === 'loading' ? 1 : 0)), otherUrl: previous.otherUrl || (!!change.url && change.url !== 'about:blank') })
  }
  const safe = async promise => { try { return await promise } catch { return null } }
  async function liveWindow(id) {
    if (!isId(id)) return null
    const win = await safe(chrome.windows.get(id))
    return win && (win.type === undefined || win.type === 'normal') ? win : null
  }
  const liveGroup = async id => (isId(id) && chrome.tabGroups?.get ? safe(chrome.tabGroups.get(id)) : null)
  const liveTab = id => safe(chrome.tabs.get(id))

  // Tracked agent-created tabs (oldest first), pruned of closed ones.
  async function trackedTabs(profile) {
    const entry = entryFor(profile), tabs = []
    // Only recorded agent-created tabs are migrated or evicted. A user may have dragged
    // another tab into a legacy group; group membership alone is not ownership.
    for (const id of [...entry.tabIds]) {
      try { const tab = await chrome.tabs.get(id); if (tab) tabs.push(tab) }
      catch (error) {
        // A discard replacement may disappear before onReplaced is delivered.
        // Prune confirmed-absent ownership IDs, retaining read-protection history.
        // Same-worker owned memory can restore a successor onReplaced; after restart
        // that ownership may be lost, but successor protection still fails closed.
        if (!new RegExp('^No tab with id: ' + id + '\\.?$').test(error?.message || '')) throw membershipUnverifiable()
        entry.tabIds = entry.tabIds.filter(value => value !== id)
        await save()
      }
    }
    return tabs
  }
  // Workspace = agent-created tabs plus anything inside this profile's group.
  async function memberTabs(profile) {
    await load()
    await ensureHistorySaved()
    const byId = new Map((await trackedTabs(profile)).map(tab => [tab.id, tab]))
    const groupId = entryFor(profile).groupId
    if (isId(groupId)) {
      let members
      try { members = await chrome.tabs.query({ groupId }) } catch { throw membershipUnverifiable() }
      for (const tab of members) byId.set(tab.id, tab)
    }
    const newlyProtected = [...byId.keys()].filter(id => !state.readProtectedTabIds.includes(id))
    state.readProtectedTabIds.push(...newlyProtected)
    for (const tab of byId.values()) workspaceStamp(chrome, tab, profile)
    for (const tab of byId.values()) await protectWorkspaceTab(chrome, tab, profile).catch(() => {})
    if (newlyProtected.length) {
      await save() // Before any read may rely on this discovery. Ownership is unchanged.
    }
    return [...byId.values()]
  }
  async function allMemberTabs() {
    await load()
    await ensureHistorySaved()
    const tabs = await Promise.all(Object.keys(state.profiles).map(memberTabs))
    const protectedIds = [...new Set([...state.unknownTabIds, ...state.readProtectedTabIds, ...tabWorker(chrome).members.keys()])]
    const unknown = await Promise.all(protectedIds.map(async id => {
      try { return await chrome.tabs.get(id) || { id } } catch { return { id } }
    }))
    // Lost-session groups are quarantine candidates only, never ownership. Do not
    // swallow query failure: inability to enumerate these candidates fails closed.
    for (const groupId of state.unknownGroupIds) {
      try { unknown.push(...await chrome.tabs.query({ groupId })) } catch { throw membershipUnverifiable() }
    }
    return [...new Map([...tabs.flat(), ...unknown].map(tab => [tab.id, tab])).values()]
  }
  async function unknownProvenance(tabId) {
    await load()
    if (state.unknownTabIds.includes(Number(tabId))) return true
    if (!state.unknownGroupIds.length) return false
    let tab
    try { tab = await chrome.tabs.get(Number(tabId)) } catch { throw membershipUnverifiable() }
    return state.unknownGroupIds.includes(tab.groupId)
  }
  async function contains(profile, tabId) {
    return (await memberTabs(profile)).some(tab => tab.id === Number(tabId))
  }
  async function agentWindowId(profile) { await load(); return (await liveWindow(entryFor(profile).windowId))?.id ?? null }
  async function isMailTab(tab, profile) { await load(); return !!tab && entryFor(profile).tabIds.includes(tab.id) && (entryFor(profile).mailWindowIds || []).includes(tab.windowId) }
  async function inAgentWindow(tab, profile) { return !!tab && isId(tab.windowId) && (tab.windowId === await agentWindowId(profile) || await isMailTab(tab, profile)) }
  // Default target for cron commands without tabId: the workspace's active tab, else the newest agent tab.
  async function defaultTab(profile) {
    const tabs = await memberTabs(profile)
    if (!tabs.length) return null
    const tracked = entryFor(profile).tabIds
    return tabs.find(tab => tab.active) || tabs.find(tab => tab.id === tracked.at(-1)) || tabs[0]
  }

  async function userWindowId() {
    const agentIds = new Set([state.legacyWindowId, ...Object.values(state.profiles).flatMap(entry => [entry.windowId, ...(entry.mailWindowIds || [])])].filter(isId))
    const last = await safe(chrome.windows.getLastFocused({ windowTypes: ['normal'] }))
    if (last && !agentIds.has(last.id)) return last.id
    const all = await safe(chrome.windows.getAll({ windowTypes: ['normal'] })) || []
    return all.find(win => !agentIds.has(win.id))?.id ?? null
  }

  async function addToGroup(profile, tab, group, check, call = invoke => invoke()) {
    check?.()
    const entry = entryFor(profile)
    if (group && group.windowId === tab.windowId) { await call(() => safe(chrome.tabs.group({ groupId: group.id, tabIds: [tab.id] }))); return }
    if (!chrome.tabs.group) return
    const groupId = await call(() => safe(chrome.tabs.group({ tabIds: [tab.id], createProperties: { windowId: tab.windowId } })))
    if (!isId(groupId)) return
    entry.groupId = groupId
    tabWorker(chrome).groups.set(groupId, profile)
    check?.()
    await call(() => safe(chrome.tabGroups?.update?.(groupId, { title: groupTitle(profile), color: 'cyan' })))
  }

  // SECURITY-DECISIONS-R4 X1: the agent tabs one more opened tab would push out, oldest first. A tab that is visible
  // in its window (its active tab) is never a candidate: closing it would show another page (R3 E2). With only
  // visible candidates nothing is planned; the working-set overflow limit remains cap + 1.
  // The independent physical HARD_TAB_CEILING also counts unknown/stranded own tabs.
  const evictionEntry = tab => ({ id: tab.id, url: tab.url, windowId: tab.windowId, index: tab.index, active: tab.active === true })
  async function workingTabs(profile) {
    const output = []
    for (const tab of await trackedTabs(profile)) if (pristineBlankTabs.has(tab.id) || await departureState(tab.id, true) !== 'unknown') output.push(tab)
    return output
  }
  async function planEviction(profile) {
    await load()
    // Count ALL open own tabs before filtering by placement or activation/provenance.
    // This also runs inside openTab's serial queue, before any create/eviction effect.
    if ((await trackedTabs(profile)).length >= HARD_TAB_CEILING) {
      throw Object.assign(new Error('The agent workspace has reached its 10-tab ceiling. Close agent tabs yourself before opening another; unknown tabs are never automatically closed.'), { code: 'LOCAL_ACTION_AGENT_TABS_FULL' })
    }
    const mode = (await placement()) === 'group' ? 'group' : 'window'
    const windowId = await agentWindowId(profile)
    const tabs = (await workingTabs(profile)).filter(tab => mode === 'group' || tab.windowId === windowId || (tab.windowId === state.legacyWindowId && !tab.active))
    const excess = tabs.length + 1 - cap
    if (excess <= 0) return []
    const candidates = []
    for (const tab of tabs) {
      if (!tab.active && !tab.discarded && !unresolved(tab.id) && await inactiveForDeparture(tab.id)) candidates.push(evictionEntry(tab))
      if (candidates.length === excess) break
    }
    if (candidates.length < excess) throw userUsedTabsError()
    return candidates
  }
  const sameEvictions = (a, b) => JSON.stringify(a) === JSON.stringify(b)
  const targetChanged = () => Object.assign(new Error('The agent tabs to close changed while awaiting approval; request fresh local approval'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })

  // check: called inside the queue right before any effect, so a command whose authorization was revoked
  // while it waited (SECURITY-DECISIONS-R1 B7) never creates a window or tab.
  // evictions: the plan the command was authorized with (X1). It is recomputed right before the first Chrome call;
  // any difference refuses with LOCAL_ACTION_TARGET_CHANGED and nothing created or closed. Without a plan (direct
  // use) the current plan applies, which also never names a visible tab.
  function openTab(profile, url, { pinned, mailWindow = false, assert: check, evictions, call = invoke => invoke() } = {}) {
    return serial(async () => {
      await load()
      check?.()
      const mode = (await placement()) === 'group' ? 'group' : 'window'
      const entry = entryFor(profile)
      let group = await liveGroup(entry.groupId), tab, createdWindow = false
      url = typeof url === 'string' ? url : 'about:blank'
      const properties = { active: false, url, ...(typeof pinned === 'boolean' ? { pinned } : {}) }
      let plan = await planEviction(profile)
      const members = await workingTabs(profile)
      const destination = mailWindow ? null : mode === 'window' ? entry.windowId : group?.windowId ?? await userWindowId()
      if (isId(destination)) await assertWindow(destination)
      for (const item of plan) await assertWindow(item.windowId)
      if (Array.isArray(evictions) && !sameEvictions(plan, evictions)) throw targetChanged()
      if (members.length >= cap + 1) {
        if (members.length - plan.length >= cap + 1) throw Object.assign(new Error('The agent workspace is at its hard tab ceiling; close a tab before opening another.'), { code: 'LOCAL_ACTION_WORKSPACE_FULL' })
        // At the ceiling, make room BEFORE creating: never transiently open cap + 2.
        const closed = await evict(plan, check, call)
        entry.tabIds = entry.tabIds.filter(id => !closed.includes(id))
        await save()
        plan = []
      }
      if (mailWindow) {
        // Mail needs an active tab, not a background tab behind the generic workspace. Never focus/minimize.
        check?.()
        // >= 1024: narrower windows get Outlook's compact layout (no folder tree or search box), which the mail adapter does not recognise
        const win = await call(() => chrome.windows.create({ url, type: 'normal', focused: false, width: 1280, height: 800 }))
        entry.mailWindowIds = [...(entry.mailWindowIds || []), win.id]
        tab = win.tabs?.[0] || (await chrome.tabs.query({ windowId: win.id }))[0]
        createdWindow = true
      } else if (mode === 'window') {
        let win = await liveWindow(entry.windowId)
        if (group && (!win || group.windowId !== win.id)) group = null
        if (!win) {
          // First use (or the agent window was closed): one new window, never focused.
          check?.()
          win = await call(() => chrome.windows.create({ focused: false, type: 'normal', ...(typeof url === 'string' ? { url } : {}) }))
          entry.windowId = win.id
          tab = win.tabs?.[0] || (await chrome.tabs.query({ windowId: win.id }))[0]
          createdWindow = true
        } else { check?.(); tab = await call(() => chrome.tabs.create({ ...properties, windowId: win.id })) }
      } else {
        if (group && Object.values(state.profiles).some(item => item.windowId === group.windowId)) group = null
        const windowId = group?.windowId ?? await userWindowId()
        check?.()
        tab = await call(() => chrome.tabs.create({ ...properties, ...(isId(windowId) ? { windowId } : {}) }))
      }
      // Persist provenance before grouping, eviction or any later command can use it.
      // If provenance cannot be saved, this new tab remains unknown (never silently unused).
      entry.tabIds = [...entry.tabIds.filter(id => id !== tab.id), tab.id]
      if (!state.readProtectedTabIds.includes(tab.id)) state.readProtectedTabIds.push(tab.id)
      workspaceStamp(chrome, tab, profile); tabWorker(chrome).owned.set(tab.id, profile); tabWorker(chrome).initialTabs.add(tab.id)
      try { await protectWorkspaceTab(chrome, tab, profile) } catch (error) {
        // Try both independent membership histories even when the first-ever
        // provenance write failed; creation still refuses and never groups it.
        await save().catch(() => {})
        throw error
      }
      await safe(tabUseState(chrome, tab, { created: true, profile }))
      // Preserve ownership even if a later authorization boundary aborts.
      entry.tabIds = [...entry.tabIds.filter(id => id !== tab.id), tab.id]
      await save()
      if (createdWindow && typeof pinned === 'boolean') { check?.(); tab = (await call(() => safe(chrome.tabs.update(tab.id, { pinned })))) || tab }
      // Lazy upgrade from the old shared window. Only move background tabs: moving its active tab
      // would hide it and reveal another profile's page without that profile's authorization (E2/X2).
      // Visible legacy tabs remain members but are not trusted as dedicated-window targets; the next
      // open retries after the user has made them background. Never touch another profile's tabs.
      if (!mailWindow && mode === 'window' && isId(state.legacyWindowId) && state.legacyWindowId !== entry.windowId) {
        const legacy = await trackedTabs(profile), movedTabs = []
        for (const old of legacy) {
          if (old.windowId !== state.legacyWindowId || old.active) continue
          check?.()
          const current = await liveTab(old.id)
          if (!current || current.active || current.windowId !== old.windowId || current.url !== old.url || current.index !== old.index - movedTabs.filter(item => item.index < old.index).length) throw targetChanged()
          check?.()
          await assertWindow(current.windowId)
          await assertWindow(entry.windowId)
          check?.()
          const moved = await call(() => chrome.tabs.move(current.id, { windowId: entry.windowId, index: -1 }))
          movedTabs.push(old)
          await addToGroup(profile, moved, group, check, call)
          group = await liveGroup(entry.groupId)
        }
      }
      if (!mailWindow) await addToGroup(profile, tab, group, check, call)
      entry.tabIds = [...entry.tabIds.filter(id => id !== tab.id), tab.id]
      let closed = [], note
      try { closed = await evict(plan, check, call) } catch (error) {
        if (error.code === 'LOCAL_ACTION_NOT_DISPATCHED') note = 'The new tab was created, but an old tab was not closed because its safety record could not be saved. No close was dispatched for that old tab.'
        else if (error.code === 'LOCAL_ACTION_CLOSE_NOT_COMPLETED') note = 'The new tab was created, but an old tab did not close yet. This window is settling; further browser visibility changes are blocked until Chrome confirms settlement.'
        else throw error
      }
      entry.tabIds = entry.tabIds.filter(id => !closed.includes(id))
      await save()
      const finalTab = (await liveTab(tab.id)) || tab
      const loads = blankLoads.get(tab.id)
      // Initial about:blank loading events can arrive after tabs/windows.create.
      // Certify only after that initial load completes; a reload/other URL is not pristine.
      if (url === 'about:blank' && finalTab.url === 'about:blank' && finalTab.status !== 'loading' && !finalTab.pendingUrl && !loads?.otherUrl && (loads?.loads || 0) <= 1) pristineBlankTabs.add(tab.id)
      return { tab: finalTab, closed, ...(note ? { note } : {}) }
    })
  }
  // Closes only planned tabs that are still the same background page; a tab that became visible (or navigated) since
  // the check is kept, never closed.
  async function evict(plan, check, call) {
    const closed = []
    for (const planned of plan) {
      // Check every remaining member before each individual removal. A user or
      // another extension can still mutate Chrome outside the worker's mutex.
      const verify = async () => {
      await assertWindow(planned.windowId)
      for (const pending of plan.filter(item => !closed.includes(item.id))) {
        const current = await liveTab(pending.id)
        const shifted = plan.filter(item => closed.includes(item.id) && item.windowId === pending.windowId && item.index < pending.index).length
        if (!current || current.active === true || current.url !== pending.url || current.windowId !== pending.windowId || current.index !== pending.index - shifted) throw targetChanged()
      }
      if (!await inactiveForDeparture(planned.id)) throw userUsedTabsError()
      check?.()
      }
      if (unresolved(planned.id)) throw Object.assign(new Error('This tab is still closing'), { code: 'LOCAL_ACTION_WINDOW_SETTLING' })
      await verify()
      await call(() => chrome.tabs.remove(planned.id), planned.id, verify); closed.push(planned.id)
    }
    return closed
  }

  async function replaced(addedId, removedId) {
    await load()
    const wasProtected = state.readProtectedTabIds.includes(removedId) || state.unknownTabIds.includes(removedId) || Object.values(state.profiles).some(entry => entry.tabIds.includes(removedId))
    const swap = ids => [...new Set(ids.map(id => id === removedId ? addedId : id))]
    state.unknownTabIds = swap(state.unknownTabIds)
    state.readProtectedTabIds = swap(state.readProtectedTabIds)
    if (wasProtected && !state.readProtectedTabIds.includes(addedId)) state.readProtectedTabIds.push(addedId)
    for (const entry of Object.values(state.profiles)) entry.tabIds = swap(entry.tabIds)
    const owner = tabWorker(chrome).owned.get(removedId)
    if (owner) { const entry = entryFor(owner); if (!entry.tabIds.includes(addedId)) entry.tabIds.push(addedId); tabWorker(chrome).owned.set(addedId, owner); workspaceStamp(chrome, { id: addedId }, owner) }
    pristineBlankTabs.delete(removedId); blankLoads.delete(removedId)
    await save()
  }
  async function forget(tabId) {
    await load()
    journaledIds.delete(tabId)
    pristineBlankTabs.delete(tabId); blankLoads.delete(tabId)
    tabWorker(chrome).members.delete(tabId); tabWorker(chrome).owned.delete(tabId)
    state.unknownTabIds = state.unknownTabIds.filter(id => id !== tabId)
    state.readProtectedTabIds = state.readProtectedTabIds.filter(id => id !== tabId)
    for (const entry of Object.values(state.profiles)) entry.tabIds = entry.tabIds.filter(id => id !== tabId)
    await save()
  }
  function forgetWindow(windowId) {
    if (!state) return
    for (const entry of Object.values(state.profiles)) {
      if (entry.windowId === windowId) entry.windowId = null
      entry.mailWindowIds = (entry.mailWindowIds || []).filter(id => id !== windowId)
    }
    if (state.legacyWindowId === windowId) state.legacyWindowId = null
  }

  return { load, openTab, planEviction, contains, unknownProvenance, memberTabs, allMemberTabs, inactiveForDeparture, departureState, navigated, observeTab, documentLoaded, defaultTab, agentWindowId, inAgentWindow, isMailTab, replaced, forget, forgetWindow, state: () => state }
}
