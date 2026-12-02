// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import { ACTION_POLICY, CONTENT_RISK_TOOLS, MAIL_TOOLS, MAIL_TAB_TOOLS, MAIL_SITE_HOMES, laneDecision, LANE_HINTS } from './action-policy.mjs'
import { createLocalActionGate, DOWNLOAD_TOOLS } from './local-action-confirmation.mjs'
import { toolFlow, flowOrigin, isFlowOrigin, FLOW_CLIPBOARD, FLOW_UNKNOWN } from './src/tool-classes.mjs'
import { createBrokerClient, pairingRecord, brokerError } from './src/broker-client.js'
import { validateToolArgs } from './src/validate-tool-args.js'
import { createAgentWorkspace, verifiedInactive, activationState, beginTabWorker, tabUseState, forgetTabUse, replaceTabUse, cleanupMissingPendingTabUses, userUsedTabsError } from './src/agent-workspace.mjs'
import { isProfileName, ATTENDED_CALLERS } from './src/access-controls.mjs'
import { GRANT_PREFLIGHT_TOOLS, isGrantedUrl, mergeGrantOptions, modelRoutesVerdict, modelRoutesFailing, normalizeModelEndpoint, ROUTE_FAIL_REASONS } from './src/site-grants.mjs'
import { fixIdFor } from './src/refusal-fixes.mjs'
beginTabWorker(chrome) // Fresh in-memory latches; intact session records survive worker restarts.
// The pairing key and the safety state live in chrome.storage.local. Content scripts never use extension
// storage, so close it to untrusted contexts first thing at every worker start (Chrome >= 140, the
// manifest minimum). SECURITY-DECISIONS-R1 B8: if that fails, fail closed: no broker connection at all,
// and the panel's sidecar:status reply carries storageProtection:'failed' with the reason.
let storageAccessLevel = 'pending'
const STORAGE_PROTECTION_ERROR = 'Chrome could not protect Sidecar\'s storage from web pages (needs Chrome 140 or newer). Browser control stays off.'
const storageRestricted = (async () => {
  try {
    if (typeof chrome.storage?.local?.setAccessLevel !== 'function') { storageAccessLevel = 'failed'; return false }
    await chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })
    storageAccessLevel = 'trusted'; return true
  } catch { storageAccessLevel = 'failed'; return false }
})()
// Every broker use goes through here: nothing connects unless storage protection succeeded.
async function withBroker(fn) {
  if (!(await storageRestricted)) return null
  return fn(getBrokerClient())
}
function statusReply() {
  if (storageAccessLevel === 'failed') return { type: 'sidecar:status', state: 'blocked', storageProtection: 'failed', lastError: STORAGE_PROTECTION_ERROR }
  return { type: 'sidecar:status', ...getBrokerClient().status(), storageProtection: storageAccessLevel }
}
let localActionGate = null
const localApprovedDocuments = new WeakMap()
// R19: command parameters -> the random id of the content script's isolated-world element binding.
const typingTargetBindings = new WeakMap()
const localAuthorizationEpochs = new WeakMap()
function getLocalActionGate() {
  if (!localActionGate) {
    localActionGate = createLocalActionGate(chrome)
    // Links are local truth: every change is pushed to the broker as a `links` frame.
    localActionGate.access?.onChange?.(kind => { if (kind === 'links') brokerClient?.sendLinks?.() })
  }
  return localActionGate
}
// Cron-mode addendum section 3: per (pairing, profile) agent workspace.
let agentWorkspace = null
function getAgentWorkspace() {
  if (!agentWorkspace) agentWorkspace = createAgentWorkspace({ chrome, unresolved: tabId => unresolvedVisibility.has(tabId), assertWindow: assertWindowSettled, placement: async () => { const access = getLocalActionGate().access; await access.ready; return access.tabPlacement() } })
  return agentWorkspace
}
// An unresolved Chrome mutation can outlive its command. Never timer-clear this fence.
const unresolvedVisibility = new Map()
const UNRESOLVED_KEY = 'sidecarUnresolvedVisibility'
const SESSION_KEY = 'sidecarBrowserSession'
let unresolvedSession, unresolvedLoading, unresolvedWrites = Promise.resolve()
const unresolvedStorageError = () => Object.assign(new Error('Chrome could not save or restore the browser action safety record; no action was dispatched.'), { code: 'LOCAL_ACTION_TARGET_UNAVAILABLE' })
function restoreUnresolved() {
  return unresolvedLoading ||= (async () => {
    try {
      const saved = await chrome.storage.session.get(null)
      let session = saved[SESSION_KEY]
      if (typeof session !== 'string' || !/^[0-9a-f]{32}$/.test(session)) {
        session = [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, '0')).join('')
        await chrome.storage.session.set({ [SESSION_KEY]: session })
      }
      unresolvedSession = session
      const record = saved[UNRESOLVED_KEY]
      if (record?.session === session) for (const item of record.effects || []) {
        if (!Number.isSafeInteger(item.tabId) || !Array.isArray(item.windowIds) || !item.windowIds.every(Number.isSafeInteger) || !['remove', 'activate'].includes(item.kind)) throw unresolvedStorageError()
        unresolvedVisibility.set(item.tabId, { tabId: item.tabId, kind: item.kind, windowIds: new Set(item.windowIds), timedOut: true })
      }
    } catch { throw unresolvedStorageError() }
  })()
}
function saveUnresolved() {
  const write = unresolvedWrites.catch(() => {}).then(() => chrome.storage.session.set({ [UNRESOLVED_KEY]: { session: unresolvedSession,
    effects: [...unresolvedVisibility.values()].map(item => ({ tabId: item.tabId, kind: item.kind, windowIds: [...item.windowIds] })) } }))
  unresolvedWrites = write
  return write.catch(() => { throw unresolvedStorageError() })
}
async function clearUnresolved(tabId, effect = unresolvedVisibility.get(tabId)) {
  if (!effect || unresolvedVisibility.get(tabId) !== effect) return
  unresolvedVisibility.delete(tabId)
  await saveUnresolved()
}
const createdWithPendingEviction = new WeakSet()
chrome.tabs?.onRemoved?.addListener?.(tabId => { forgetTabUse(chrome, tabId).catch(() => {}); restoreUnresolved().then(() => clearUnresolved(tabId)).catch(() => {}); getAgentWorkspace().forget(tabId).catch(() => {}) })
const windowSettling = () => Object.assign(new Error('A tab in this window has not finished closing or activating. Wait for it to settle; you can close that tab yourself, or answer Leave in its page prompt.'), { code: 'LOCAL_ACTION_WINDOW_SETTLING' })
async function assertWindowSettled(windowId) {
  await restoreUnresolved()
  const pending = [...unresolvedVisibility.values()].filter(item => item.timedOut)
  if (!pending.length) return
  // Only a completed Chrome read proving absence clears a record. Read errors or a
  // still-present tab are not proof, and a hung read must not hold the owner.
  let timer
  try {
    const tabs = await Promise.race([Promise.all(pending.map(item => getTabById(item.tabId).catch(error => /No tab with id/.test(error?.message || '') ? null : undefined))), new Promise(resolve => { timer = setTimeout(() => resolve(null), 100) })])
    if (tabs) for (const [index, item] of pending.entries()) {
      if (unresolvedVisibility.get(item.tabId) !== item) continue
      const current = tabs[index]
      if (current === null) await clearUnresolved(item.tabId, item)
      else if (current && !item.windowIds.has(current.windowId)) { item.windowIds.add(current.windowId); await saveUnresolved() } // Moving is not absence.
    }
  } finally { clearTimeout(timer) }
  if ([...unresolvedVisibility.values()].some(item => item.windowIds.has(windowId) && item.timedOut)) throw windowSettling()
}
chrome.tabs?.onReplaced?.addListener?.((addedId, removedId) => Promise.all([
  getAgentWorkspace().replaced(addedId, removedId), replaceTabUse(chrome, addedId, removedId)
]).then(() => getAgentWorkspace().documentLoaded(addedId)).catch(() => {}))
chrome.windows?.onRemoved?.addListener?.(windowId => agentWorkspace?.forgetWindow(windowId))
chrome.tabs?.onUpdated?.addListener?.((tabId, change, tab) => {
  getAgentWorkspace().navigated(tabId, change)
  if (tab && Object.hasOwn(change, 'groupId')) getAgentWorkspace().observeTab(tab).catch(() => {})
  if (change.status === 'complete') return getAgentWorkspace().documentLoaded(tabId).catch(() => {})
})
// Command scope (profile/caller from the authenticated broker frame), keyed by the per-command parameters object.
const commandScopes = new WeakMap()
const scopeError = (code, message) => Object.assign(new Error(message), { code })
async function scopeTabs(parameters, tabs) {
  const scope = commandScopes.get(parameters)
  if (!scope?.restricted) return tabs
  const ids = new Set((await getAgentWorkspace().memberTabs(scope.profile)).map(tab => tab.id))
  return tabs.filter(tab => ids.has(tab.id))
}
// R4 X1: the cap evictions this command was authorized with (flow destinations, shown on the card). The workspace
// recomputes them right before its first Chrome call and refuses on any difference.
const plannedEvictions = new WeakMap()
// Only locally inspected agent tabs, never caller-supplied flags. Approval is
// bound to these IDs and the ordinary document/topology authorization below.
const activationTargets = new WeakMap(), approvedActivationTargets = new WeakMap()
const workspaceReadTargets = new WeakMap(), approvedReadTargets = new WeakMap()
const userUsedTabError = () => Object.assign(new Error("The user has used this tab. Unattended access is quarantined until it closes; approve once in attended chat to share it."), { code: 'LOCAL_ACTION_USER_USED_TAB' })
const tabUnverifiableError = () => Object.assign(new Error('Sidecar cannot verify whether this tab is safe. No unattended access is allowed; use attended chat for explicit approval.'), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
async function readState(tabId) { return activationState(chrome, tabId, 500, () => false, true) }
// R22: an unattended read of a tab that is still loading (its own create/navigate,
// a redirect, a document replacement) waits, bounded, for the load to complete and
// for this worker's own completion certification, then checks again. Waiting reads
// no page content, and it changes no provenance: only documentLoaded may refresh an
// already-trusted own document. Unknown provenance stays unknown and still refuses.
const READ_LOAD_WAIT_MS = 8000, READ_LOAD_POLL_MS = 200
async function settledReadState(tabId, parameters, check = readState) {
  let state = await check(tabId)
  if (state !== 'unknown') return state
  const deadlineAt = Number.isFinite(parameters?.deadlineAt) ? parameters.deadlineAt : Infinity
  const until = Math.min(Date.now() + READ_LOAD_WAIT_MS, Date.now() + (deadlineAt - Date.now() - MIN_COMMAND_TIMEOUT_MS) / 2)
  for (;;) {
    const tab = await getTabById(tabId).catch(() => null)
    if (!tab || tab.discarded) return state
    if (tab.status !== 'loading') break
    if (Date.now() + READ_LOAD_POLL_MS > until) return state
    await new Promise(resolve => setTimeout(resolve, READ_LOAD_POLL_MS))
  }
  assertCommandDeadline(parameters)
  await getAgentWorkspace().documentLoaded(tabId).catch(() => {})
  return check(tabId)
}
async function assertReadSafe(parameters, tabId) {
  if (!workspaceReadTargets.get(parameters)?.has(tabId) || approvedReadTargets.get(parameters)?.has(tabId)) return
  const state = await readState(tabId)
  if (state !== 'unused') throw state === 'used' ? userUsedTabError() : tabUnverifiableError()
  assertCommandDeadline(parameters)
}
async function assertActivationSafe(parameters, tabId) {
  if (!activationTargets.get(parameters)?.has(tabId)) return
  if (approvedActivationTargets.get(parameters)?.has(tabId)) return
  const state = await getAgentWorkspace().departureState(tabId, ['chrome.tabs.activate', 'chrome.tabs.reload'].includes(authorizedVisibility.get(parameters)?.commandId))
  if (state !== 'unused') throw state === 'used' ? userUsedTabError() : tabUnverifiableError()
  assertCommandDeadline(parameters)
}
async function openWorkspaceTab(scope, url, parameters = {}) {
  assertCommandDeadline(parameters)
  const { tab, note } = await getAgentWorkspace().openTab(scope.profile, isNonEmptyString(url) ? url : undefined, { mailWindow: mailWindowParameters.has(parameters), pinned: typeof parameters.pinned === 'boolean' ? parameters.pinned : undefined, assert: () => assertCommandDeadline(parameters),
    evictions: plannedEvictions.get(parameters) ?? [], call: (invoke, closingTabId, finalCheck) => boundedChromeCall(parameters, invoke, closingTabId, null, finalCheck) })
  if (note) createdWithPendingEviction.add(parameters)
  return { tab: normalizeTab(tab), action: 'created', workspace: true, ...(note ? { note } : {}) }
}
chrome.runtime.onConnect?.addListener(port => {
  if (port.name === 'hermes-local-control') getLocalActionGate().attachPort(port)
})
chrome.notifications?.onClicked?.addListener(async id => {
  if (!id.startsWith('local-action-') && !id.startsWith('sidecar-')) return
  try { const tab = await getActiveTab(); await chrome.sidePanel.open({ windowId: tab.windowId }) } catch {}
})
let activeConnectionGeneration = 0
const MIN_COMMAND_TIMEOUT_MS = 250
const pendingCommandWaiters = new Map()
const cancelledRequestIds = new Set()
const COMMAND_IDS = Object.freeze({
  SYSTEM_HELLO: 'system.hello',
  SYSTEM_AUTH: 'system.auth',
  SYSTEM_CAPABILITIES: 'system.capabilities',
  CHROME_TABS_LIST: 'chrome.tabs.list',
  CHROME_TABS_ACTIVATE: 'chrome.tabs.activate',
  CHROME_TABS_QUERY: 'chrome.tabs.query',
  CHROME_TABS_CREATE: 'chrome.tabs.create',
  CHROME_TABS_CLOSE: 'chrome.tabs.close',
  CHROME_TABS_RELOAD: 'chrome.tabs.reload',
  CHROME_WINDOWS_LIST: 'chrome.windows.list',
  CHROME_WINDOWS_FOCUS: 'chrome.windows.focus',
  CHROME_NAVIGATE: 'chrome.navigate',
  CHROME_SCREENSHOT: 'chrome.screenshot',
  CHROME_DOM_SNAPSHOT: 'chrome.dom.snapshot',
  CHROME_ACCESSIBILITY_SNAPSHOT: 'chrome.accessibility.snapshot',
  CHROME_FIND_ELEMENT: 'chrome.findElement',
  CHROME_CLICK_BY_TEXT: 'chrome.clickByText',
  CHROME_TYPE_INTO_FIELD: 'chrome.typeIntoField',
  CHROME_CLICK: 'chrome.click',
  CHROME_CLICK_AT: 'chrome.clickAt',
  CHROME_TYPE: 'chrome.type',
  CHROME_KEYPRESS: 'chrome.keypress',
  CHROME_WAIT_FOR_SELECTOR: 'chrome.waitForSelector',
  CHROME_SELECTION_GET: 'chrome.selection.get',
  CHROME_SELECTION_SET: 'chrome.selection.set',
  CHROME_CLIPBOARD_READ_TEXT: 'chrome.clipboard.readText',
  CHROME_CLIPBOARD_WRITE_TEXT: 'chrome.clipboard.writeText',
  CHROME_CLIPBOARD_PASTE_TEXT: 'chrome.clipboard.pasteText',
  CHROME_UPLOAD_FILE: 'chrome.uploadFile',
  CHROME_VISUAL_CURSOR_MOVE: 'chrome.visual.cursor.move',
  CHROME_VISUAL_HIGHLIGHT_ELEMENT: 'chrome.visual.highlightElement',
  CHROME_VISUAL_HIGHLIGHT_RECT: 'chrome.visual.highlightRect',
  CHROME_VISUAL_CLEAR: 'chrome.visual.clear',
  CHROME_DOWNLOADS_LIST: 'chrome.downloads.list',
  CHROME_DOWNLOADS_WAIT: 'chrome.downloads.wait',
  CHROME_DOWNLOADS_CANCEL: 'chrome.downloads.cancel',
  CHROME_DOWNLOADS_OPEN: 'chrome.downloads.open',
  CHROME_FRAMES_LIST: 'chrome.frames.list'
})
const ERROR_CODES = Object.freeze({
  INVALID_MESSAGE: 'INVALID_MESSAGE',
  INVALID_COMMAND: 'INVALID_COMMAND',
  UNKNOWN_COMMAND: 'UNKNOWN_COMMAND',
  VALIDATION_ERROR: 'VALIDATION_ERROR',
  COMMAND_TARGET_UNSUPPORTED: 'COMMAND_TARGET_UNSUPPORTED',
  DEADLINE_EXCEEDED: 'DEADLINE_EXCEEDED'
})
function isString(value) {
  return typeof value === 'string'
}

function isNonEmptyString(value) {
  return isString(value) && value.trim().length > 0
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value))
}

function nowIso() {
  return new Date().toISOString()
}

function now() {
  return Date.now()
}

function getActiveTab() {
  return new Promise((resolve, reject) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      if (!tabs || !tabs[0]) {
        reject(new Error('No active tab found'))
        return
      }
      resolve(tabs[0])
    })
  })
}

// SECURITY-DECISIONS-R2 G2: tab results carry the origin only. Title and full URL only for list calls
// with includeDetails: true (a read of every returned origin; for cron only on granted origins).
function tabOrigin(url) {
  return isString(url) ? flowOrigin(url) : '[unavailable]'
}
function normalizeTab(tab, details = false) {
  return {
    id: tab.id,
    windowId: tab.windowId,
    origin: tabOrigin(tab.url),
    ...(details ? { url: tab.url, title: tab.title } : {}),
    active: tab.active,
    index: tab.index,
    pinned: tab.pinned,
    status: tab.status,
    ...(Number.isInteger(tab.groupId) && tab.groupId >= 0 ? { groupId: tab.groupId } : {})
  }
}

function createDeadlineExceededError(deadlineAt) {
  return Object.assign(new Error('Command deadline exceeded'), {
    code: ERROR_CODES.DEADLINE_EXCEEDED,
    details: { deadlineAt }
  })
}

function assertCommandDeadline(parameters = {}) {
  localActionGate?.assertActive()
  if (localAuthorizationEpochs.has(parameters)) localActionGate.assertAuthorization(localAuthorizationEpochs.get(parameters))
  const deadlineAt = parameters?.deadlineAt
  if (expiredVisibility.has(parameters)) throw createDeadlineExceededError(deadlineAt)
  if (Number.isFinite(deadlineAt) && deadlineAt - Date.now() < MIN_COMMAND_TIMEOUT_MS) {
    throw createDeadlineExceededError(deadlineAt)
  }
}

function resolveCommandTimeoutMs(parameters = {}) {
  assertCommandDeadline(parameters)
  const timeoutMs = clamp(
    Number.isFinite(parameters?.timeoutMs) ? Number(parameters.timeoutMs) : 5000,
    500,
    60000
  )
  if (!Number.isFinite(parameters?.deadlineAt)) {
    return timeoutMs
  }
  const remainingMs = Math.floor(parameters.deadlineAt - Date.now())
  if (remainingMs < MIN_COMMAND_TIMEOUT_MS) {
    throw createDeadlineExceededError(parameters.deadlineAt)
  }
  return Math.min(timeoutMs, remainingMs)
}

async function sendCommandToContentScript(tabId, commandId, parameters = {}, requestId = null) {
  await assertActivationSafe(parameters, tabId)
  await assertReadSafe(parameters, tabId)
  const effectiveTimeoutMs = resolveCommandTimeoutMs(parameters)
  const result = await runWithTimeout(
    resolveFrameId(tabId, parameters).then((frameId) => new Promise((resolve, reject) => {
      const waiter = {
        active: true,
        resolve,
        reject
      }
      if (isNonEmptyString(requestId)) {
        waiter.cancel = (error) => {
          if (!waiter.active) return
          waiter.active = false
          pendingCommandWaiters.delete(requestId)
          reject(error)
        }
        waiter.resolve = (result) => {
          if (!waiter.active) return
          waiter.active = false
          pendingCommandWaiters.delete(requestId)
          resolve(result)
        }
        waiter.reject = (error) => {
          if (!waiter.active) return
          waiter.active = false
          pendingCommandWaiters.delete(requestId)
          reject(error)
        }
        pendingCommandWaiters.set(requestId, waiter)
      }

      resolveCommandTimeoutMs(parameters)
      sendTabMessage(tabId, frameId, {
        type: 'hermes-command',
        commandId,
        parameters
      }, (response) => {
        const lastError = chrome.runtime.lastError
        if (lastError) {
          if (lastError.message?.includes('Receiving end does not exist')) {
            resolveCommandTimeoutMs(parameters)
            injectContentScript(tabId, frameId, parameters).then(() => {
              resolveCommandTimeoutMs(parameters)
              sendTabMessage(tabId, frameId, {
                type: 'hermes-command',
                commandId,
                parameters
              }, (secondResponse) => {
                const secondError = chrome.runtime.lastError
                if (secondError) {
                  waiter.reject(new Error(secondError.message))
                  return
                }
                noteDeliveredClick(commandId, parameters, secondResponse)
                try {
                  resolveCommandTimeoutMs(parameters)
                  handleContentResponse(secondResponse, waiter.resolve, waiter.reject)
                } catch (error) {
                  waiter.reject(error)
                }
              })
            }).catch((error) => {
              waiter.reject(error)
            })
            return
          }
          waiter.reject(new Error(lastError.message))
          return
        }
        noteDeliveredClick(commandId, parameters, response)
        try {
          resolveCommandTimeoutMs(parameters)
          handleContentResponse(response, waiter.resolve, waiter.reject)
        } catch (error) {
          waiter.reject(error)
        }
      })
    })),
    effectiveTimeoutMs,
    parameters?.deadlineAt
  ).finally(() => {
    if (!isNonEmptyString(requestId)) return
    const waiter = pendingCommandWaiters.get(requestId)
    if (waiter) waiter.active = false
    pendingCommandWaiters.delete(requestId)
  })
  await assertReadSafe(parameters, tabId)
  return result
}

const deliveredActions = new WeakSet()
// R29: a click the content script answered as done (or as delivered) has happened. Any refusal raised
// after that answer (deadline, Pause, cancellation, quarantine re-check) withholds the result but must
// say action_delivered, never denied/paused/target_changed: a retry would click a second time.
const deliveredClicks = new WeakSet()
function noteDeliveredClick(commandId, parameters, response) {
  if (CLICK_TOOLS.has(commandId) && (response?.success === true || response?.error?.code === 'LOCAL_ACTION_ACTION_DELIVERED')) deliveredClicks.add(parameters)
}
function sendTabMessage(tabId, frameId, message, callback) {
  if (message.type === 'hermes-command' && toolFlow(message.commandId, message.parameters).writes.includes('document')) deliveredActions.add(message.parameters)
  const approved = localApprovedDocuments.get(message.parameters)
  const binding = message.type === 'hermes-command' ? typingTargetBindings.get(message.parameters) : undefined
  const original = message.parameters
  assertCommandDeadline(message.parameters)
  const guarded = workspaceReadTargets.get(message.parameters)?.has(tabId) === true
  if (guarded) message = { ...message, parameters: { ...message.parameters, __hermesQuarantineRead: true, __hermesReadApproved: approvedReadTargets.get(message.parameters)?.has(tabId) === true } }
  // Typing executes only on the element bound when its lookup was authorized (absent -> refused there).
  if (message.type === 'hermes-command' && TYPING_TOOLS.includes(message.commandId)) message = { ...message, parameters: { ...message.parameters, __hermesTargetBinding: binding ?? null } }
  // 0.4.0 Mail Lane: the grant's expected account (rechecked in the isolated world) and the lane navigation recheck.
  const constraints = message.type === 'hermes-command' ? grantConstraints.get(original) : null
  if (constraints?.accounts.length === 1 || laneNavOnly.has(original)) {
    message = { ...message, parameters: { ...message.parameters, ...(constraints?.accounts.length === 1 ? { __hermesExpectAccount: constraints.accounts[0] } : {}),
      ...(laneNavOnly.has(original) ? { __hermesLaneNavOnly: true } : {}) } }
  }
  if (approved) {
    const parameters = { ...message.parameters, __hermesApprovedDocumentUrl: approved.url, __hermesPolicyAuto: approved.autoPolicy === true, __hermesPolicyTool: message.commandId,
      ...(approved.siteGrant === true ? { __hermesSiteGrant: true, __hermesGrantDestination: approved.grantDestination ?? null } : {}) }
    // Chrome delivers only to the approved document, not a replacement in the same frame.
    chrome.tabs.sendMessage(tabId, { ...message, parameters }, { documentId: approved.documentId }, callback)
    return
  }
  if (Number.isFinite(frameId)) {
    chrome.tabs.sendMessage(tabId, message, { frameId }, callback)
    return
  }
  chrome.tabs.sendMessage(tabId, message, callback)
}

function resolveFrameId(tabId, parameters = {}) {
  if (Number.isFinite(Number(parameters.frameId))) {
    return Promise.resolve(Number(parameters.frameId))
  }
  const frame = parameters.frame
  if (!frame || typeof frame !== 'object') {
    return Promise.resolve(undefined)
  }
  if (Number.isFinite(Number(frame.frameId))) {
    return Promise.resolve(Number(frame.frameId))
  }
  return listFrames(tabId, parameters).then(({ frames }) => {
    const match = frames.find((candidate) => {
      if (Number.isFinite(Number(frame.frameIndex)) && candidate.index === Number(frame.frameIndex)) return true
      if (isNonEmptyString(frame.frameName) && candidate.name === frame.frameName) return true
      if (isNonEmptyString(frame.frameUrlEquals) && candidate.url === frame.frameUrlEquals) return true
      if (isNonEmptyString(frame.frameUrlContains) && candidate.url.includes(frame.frameUrlContains)) return true
      return false
    })
    if (!match) {
      throw new Error('Could not resolve requested frame')
    }
    return match.frameId
  })
}

function handleContentResponse(response, resolve, reject) {
  if (!response) {
    reject(new Error('No response from content script'))
    return
  }
  if (response.success !== true) {
    const error = new Error(response.error?.message || 'Content script command failed')
    error.code = response.error?.code || 'VALIDATION_ERROR'
    if (error.code === 'MAIL_OP_FAILED') { error.stage = response.error?.stage; error.pageVisible = response.error?.pageVisible === true }
    // 0.4.1: a mail draft left in Drafts after a failed draft operation (validated shapes, no page text).
    if (response.error?.draftLeftBehind === true) error.draftLeftBehind = true
    if (typeof response.error?.draftId === 'string' && /^d-[0-9a-f]{24}$/.test(response.error.draftId)) error.draftId = response.error.draftId
    reject(error)
    return
  }
  resolve(response.result)
}

function runWithTimeout(promise, timeoutMs, deadlineAt = null) {
  let timeoutHandle
  return new Promise((resolve, reject) => {
    timeoutHandle = setTimeout(() => {
      const error = Number.isFinite(deadlineAt) && deadlineAt <= Date.now()
        ? createDeadlineExceededError(deadlineAt)
        : new Error('Command timeout')
      reject(error)
    }, timeoutMs)
    promise.then(
      (value) => {
        clearTimeout(timeoutHandle)
        resolve(value)
      },
      (error) => {
        clearTimeout(timeoutHandle)
        reject(error)
      }
    )
  })
}

const CONTENT_SCRIPT_TARGET_PROTOCOLS = new Set(['http:', 'https:'])

function commandTargetUnsupportedError() {
  return Object.assign(new Error('Command target does not support content scripts'), {
    code: ERROR_CODES.COMMAND_TARGET_UNSUPPORTED
  })
}

function isContentScriptTargetTab(tab) {
  if (!tab || !Number.isFinite(Number(tab.id)) || !isNonEmptyString(tab.url)) return false
  try {
    return CONTENT_SCRIPT_TARGET_PROTOCOLS.has(new URL(tab.url).protocol)
  } catch (_error) {
    return false
  }
}

function queryTabs(query) {
  return new Promise((resolve, reject) => {
    chrome.tabs.query(query, (tabs) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve(Array.isArray(tabs) ? tabs : [])
    })
  })
}

function pickContentScriptTargetTab(tabs) {
  const candidates = Array.isArray(tabs) ? tabs : []
  return candidates.find((tab) => tab.active === true && isContentScriptTargetTab(tab))
    || candidates.find((tab) => isContentScriptTargetTab(tab))
    || null
}

function resolveContentScriptTargetTabId(parameters = {}) {
  if (isFinite(parameters?.tabId)) {
    const tabId = Number(parameters.tabId)
    return getTabById(tabId).then((tab) => {
      if (!isContentScriptTargetTab(tab)) throw commandTargetUnsupportedError()
      return tabId
    })
  }
  return queryTabs({ currentWindow: true }).then((tabs) => {
    const currentWindowTarget = pickContentScriptTargetTab(tabs)
    if (currentWindowTarget) return currentWindowTarget.id
    return queryTabs({}).then((allTabs) => {
      const fallbackTarget = pickContentScriptTargetTab(allTabs)
      if (!fallbackTarget) throw commandTargetUnsupportedError()
      return fallbackTarget.id
    })
  })
}

function resolveTargetTabId(parameters) {
  if (isFinite(parameters?.tabId)) {
    return Promise.resolve(Number(parameters.tabId))
  }
  return getActiveTab().then((tab) => tab.id)
}

function injectContentScript(tabId, frameId, parameters = {}) {
  return new Promise((resolve, reject) => {
    assertCommandDeadline(parameters)
    const target = Number.isFinite(frameId) ? { tabId, frameIds: [frameId] } : { tabId, allFrames: true }
    chrome.scripting.executeScript(
      {
        target,
        files: ['redaction-policy.js', 'content-script.js']
      },
      () => {
        const error = chrome.runtime.lastError
        if (error) {
          reject(new Error(error.message))
          return
        }
        try {
          assertCommandDeadline(parameters)
        } catch (deadlineError) {
          reject(deadlineError)
          return
        }
        resolve()
      }
    )
  })
}

// R2 G2/G3: reads a handler discovers in its result (tab details, frames, downloads), recorded by
// dispatchBrokerCommand before the result is returned.
const commandReadNotes = new WeakMap()
function noteReads(parameters, urls) {
  const notes = commandReadNotes.get(parameters)
  if (notes) for (const url of urls) if (isString(url)) notes.push(url)
}
const isWebUrl = url => { try { return ['http:', 'https:'].includes(new URL(url).protocol) } catch { return false } }
// Which tabs may be shown with details: all of them for attended callers that ask; for cron only tabs on
// granted origins (whatever "May use my tabs" says).
function detailsAllowed(parameters) {
  if (parameters?.includeDetails !== true) return () => false
  const scope = commandScopes.get(parameters)
  if (scope?.caller !== 'cron') return () => true
  const grants = getLocalActionGate().access.grantsFor(scope.profile)
  return tab => isWebUrl(tab?.url) && isGrantedUrl(tab.url, grants)
}
const listDocuments = new WeakMap()
function metadataQuery(parameters) {
  const query = { ...parameters }
  for (const key of ['title', 'url', 'includeDetails', 'deadlineAt', 'timeoutMs', 'populate', 'windowTypes']) delete query[key]
  return query
}
const metadataGlob = (value, pattern) => new RegExp('^' + pattern.split('*').map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$').test(value || '')
function urlMatchesPattern(value, pattern) {
  let url
  try { url = new URL(value) } catch { return false }
  if (pattern === '<all_urls>') return ['http:', 'https:', 'file:', 'ftp:'].includes(url.protocol)
  const parts = /^(\*|https?|file|ftp):\/\/([^/]*)(\/.*)$/.exec(pattern)
  if (!parts) throw new Error('Invalid URL match pattern')
  const [, scheme, rawHost, path] = parts, host = rawHost.toLowerCase()
  if (scheme === '*' ? !['http:', 'https:'].includes(url.protocol) : url.protocol !== scheme + ':') return false
  if (!(host === '*' || host === url.hostname || (host.startsWith('*.') && (url.hostname === host.slice(2) || url.hostname.endsWith('.' + host.slice(2)))))) return false
  return metadataGlob(url.pathname + url.search, path)
}
function metadataMatches(tab, parameters) {
  return (parameters.title === undefined || metadataGlob(tab.title, parameters.title)) &&
    (parameters.url === undefined || [].concat(parameters.url).some(pattern => urlMatchesPattern(tab.url, pattern)))
}
const listNotes = new WeakMap()
async function listTabs(parameters, tabs) {
  const allowed = detailsAllowed(parameters), output = tabs.slice(0, 0)
  const members = new Set((await getAgentWorkspace().allMemberTabs()).map(tab => tab.id))
  const scope = commandScopes.get(parameters)
  const filtered = parameters.title !== undefined || parameters.url !== undefined
  for (const original of tabs) {
    let tab = original
    if (allowed(tab) && members.has(tab.id)) {
      if (approvedReadTargets.has(parameters) && listDocuments.has(parameters) && !listDocuments.get(parameters).has(tab.id)) throw visibilityTargetChanged()
      // Bind the actual serialization candidates, including members added during authorization.
      const approved = approvedReadTargets.get(parameters)?.has(tab.id)
      if (approved) {
        const bound = listDocuments.get(parameters)?.get(tab.id)
        const now = await readApprovalDocument(tab.id, 0, parameters)
        if (!bound || now.documentId !== bound.documentId || now.url !== bound.url) throw visibilityTargetChanged()
      }
      workspaceReadTargets.get(parameters)?.add(tab.id)
      try {
        await assertReadSafe(parameters, tab.id)
        const { frames } = await listFrames(tab.id, parameters)
        await assertReadSafe(parameters, tab.id)
        const top = frames.find(frame => frame.frameId === 0)
        if (!top) throw tabUnverifiableError()
        tab = { ...tab, title: top.title, url: top.url }
      } catch (error) {
        if (scope?.caller === 'cron' && error.code === 'LOCAL_ACTION_TAB_UNVERIFIABLE') {
          if (!filtered) { const notes = listNotes.get(parameters) || []; if (!notes.some(n => n.tabId === tab.id)) notes.push({ tabId: tab.id, code: 'tab_unverifiable', hint: 'ignored: open a fresh agent tab with chrome_navigate {url} (no tabId)' }); listNotes.set(parameters, notes) }
          continue
        }
        if (scope?.caller === 'cron' && filtered && error.code === 'LOCAL_ACTION_USER_USED_TAB') continue
        throw error
      }
    }
    const details = allowed(tab)
    if (details) noteReads(parameters, [tab.url])
    if (filtered && (!details || !metadataMatches(tab, parameters))) continue
    output.push(normalizeTab(tab, details))
  }
  return output
}

async function handleTabsList(parameters = {}) {
  const tabs = await scopeTabs(parameters, await queryTabs({}))
  const result = { tabs: await listTabs(parameters, tabs) }; if (listNotes.has(parameters)) result.notes = listNotes.get(parameters); return result
}

async function handleTabsQuery(parameters = {}) {
  // Local command bookkeeping is not a Chrome query property.
  const query = { ...(parameters || {}) }
  delete query.deadlineAt
  delete query.timeoutMs
  delete query.includeDetails
  // A title or URL filter answers questions about every tab it looked at, so it needs includeDetails
  // and counts as reading every tab it could see (for cron: granted tabs only).
  const filtered = Object.hasOwn(query, 'title') || Object.hasOwn(query, 'url')
  if (filtered && parameters?.includeDetails !== true) {
    throw Object.assign(new Error('Filtering tabs by title or URL needs includeDetails: true (it counts as reading those tabs).'), { code: 'invalid_args' })
  }
  const tabs = await scopeTabs(parameters, await queryTabs(metadataQuery(parameters)))
  const result = { tabs: await listTabs(parameters, tabs) }; if (listNotes.has(parameters)) result.notes = listNotes.get(parameters); return result
}

// One FIFO for this browser worker, shared by all profiles and internal workspace work.
// Waiters and owners are deadline-bounded. Chrome cannot cancel an already-dispatched
// mutation (notably beforeunload); timeout abandons its answer, not the browser effect.
// Fence every later effect in an abandoned continuation before admitting the next owner.
const visibilityQueue = []
let visibilityBusy = false
const expiredVisibility = new WeakSet()
const visibilityDeadlines = new WeakMap()
function serializeVisibility(parameters, task) {
  return new Promise((resolve, reject) => {
    const deadline = Math.min(parameters.deadlineAt ?? Date.now() + 30000, Date.now() + 60000)
    const item = { parameters, task, resolve, reject, deadline }
    item.timer = setTimeout(() => {
      const index = visibilityQueue.indexOf(item)
      if (index >= 0) { visibilityQueue.splice(index, 1); reject(createDeadlineExceededError(deadline)) }
    }, Math.max(0, deadline - Date.now() - MIN_COMMAND_TIMEOUT_MS))
    visibilityQueue.push(item)
    pumpVisibility()
  })
}
async function pumpVisibility() {
  if (visibilityBusy) return
  visibilityBusy = true
  try {
    while (visibilityQueue.length) {
      const item = visibilityQueue.shift(); clearTimeout(item.timer)
      try {
        if (Date.now() + MIN_COMMAND_TIMEOUT_MS >= item.deadline) throw createDeadlineExceededError(item.deadline)
        assertCommandDeadline(item.parameters)
        visibilityDeadlines.set(item.parameters, item.deadline)
        let timer
        try {
          item.resolve(await Promise.race([Promise.resolve().then(item.task), new Promise((_, reject) => {
            timer = setTimeout(() => {
              expiredVisibility.add(item.parameters)
              reject(createDeadlineExceededError(item.deadline))
            }, Math.max(0, item.deadline - Date.now() - 25))
          })]))
        } finally { clearTimeout(timer) }
      } catch (error) { item.reject(error) }
    }
  } finally { visibilityBusy = false }
}
function mutatesVisibility(tool, parameters) {
  return ['chrome.tabs.activate', 'chrome.tabs.create', 'chrome.tabs.close', 'chrome.windows.focus', 'chrome.navigate', 'chrome.tabs.reload'].includes(tool)
}

// Leave a small response budget for a bounded read-back and the broker reply.
async function boundedChromeCall(parameters, invoke, closingTabId = null, activatingTabId = null, finalCheck = null) {
  assertCommandDeadline(parameters)
  const deadline = Math.min(parameters.deadlineAt ?? Date.now() + 30000, visibilityDeadlines.get(parameters) ?? Infinity, Date.now() + 60000)
  const timeout = createDeadlineExceededError(deadline)
  const tabId = closingTabId ?? activatingTabId
  const target = tabId === null ? null : await getTabById(tabId)
  if (target) await assertWindowSettled(target.windowId)
  assertCommandDeadline(parameters)
  const effect = target ? { parameters, tabId, windowId: target.windowId, windowIds: new Set([target.windowId]), kind: closingTabId !== null ? 'remove' : 'activate' } : null
  let timer, dispatched = false, markerSaved = false
  try {
    const operation = Promise.resolve().then(async () => {
      assertCommandDeadline(parameters)
      if (effect) {
        if (unresolvedVisibility.has(tabId)) throw windowSettling()
        unresolvedVisibility.set(tabId, effect)
        await saveUnresolved() // Durable before dispatch, including worker termination during the call.
        markerSaved = true
      }
      if (finalCheck) await finalCheck()
      assertCommandDeadline(parameters)
      dispatched = true
      return invoke()
    })
    const settled = operation.finally(() => clearUnresolved(tabId, effect))
    return await Promise.race([settled, new Promise((_, reject) => {
      timer = setTimeout(() => reject(timeout), Math.max(0, deadline - Date.now() - MIN_COMMAND_TIMEOUT_MS))
    })])
  } catch (error) {
    if (!dispatched && !markerSaved && closingTabId !== null && (error === timeout || error.code === 'LOCAL_ACTION_TARGET_UNAVAILABLE')) {
      expiredVisibility.add(parameters)
      throw Object.assign(new Error('The close was not dispatched because its safety record could not be saved in time; nothing was closed by this attempt.'), { code: 'LOCAL_ACTION_NOT_DISPATCHED' })
    }
    if (error !== timeout) throw error
    expiredVisibility.add(parameters)
    if (effect && unresolvedVisibility.get(tabId) === effect) effect.timedOut = true
    if (closingTabId !== null) {
      let readTimer
      try {
        const tab = await Promise.race([queryTabs({}).then(tabs => tabs.find(tab => tab.id === closingTabId) ?? null).catch(() => undefined), new Promise(resolve => { readTimer = setTimeout(() => resolve(undefined), 100) })])
        if (tab) throw Object.assign(new Error('The page asked to stay open; closing did not complete. The browser action lock has been released.'), { code: 'LOCAL_ACTION_CLOSE_NOT_COMPLETED' })
        if (tab === null) { await clearUnresolved(tabId, effect); return } // Observed gone.
      } finally { clearTimeout(readTimer) }
    }
    throw error
  } finally { clearTimeout(timer) }
}

async function handleTabsActivate(parameters) {
  const tabId = Number(parameters?.tabId)
  if (!Number.isFinite(tabId)) {
    throw new Error('tabs.activate requires a numeric tabId')
  }
  const verify = async () => {
    const current = await getTabById(tabId)
    if (current.discarded) {
      activationTargets.get(parameters)?.add(tabId)
      await assertActivationSafe(parameters, tabId)
    }
    await recheckVisibility(parameters)
  }
  await verify()
  const tab = await boundedChromeCall(parameters, () => chrome.tabs.update(tabId, { active: true }), null, tabId, verify)
  return { tab: normalizeTab(tab) }
}

// New agent tabs go to the profile's workspace, in the background. Only an attended caller
// (chat/panel/cli) that explicitly asks for a window or an active tab gets the old behaviour, where
// the new tab is active unless active:false (R3 E2: it then hides the window's visible tab).
function legacyTabCreate(parameters) {
  const scope = commandScopes.get(parameters)
  return !scope || (scope.caller !== 'cron' && (Number.isFinite(Number(parameters?.windowId)) || parameters?.active === true))
}
const legacyTabCreateActive = parameters => (parameters?.active !== undefined ? !!parameters.active : true)
async function handleTabsCreate(parameters) {
  const scope = commandScopes.get(parameters)
  if (!legacyTabCreate(parameters)) {
    return openWorkspaceTab(scope, parameters?.url, parameters)
  }
  await recheckVisibility(parameters)
  const createProperties = {
    url: isNonEmptyString(parameters?.url) ? parameters.url : undefined,
    active: legacyTabCreateActive(parameters),
    pinned: parameters?.pinned !== undefined ? !!parameters.pinned : undefined,
    windowId: Number.isFinite(Number(parameters?.windowId)) ? Number(parameters.windowId) : undefined,
    index: Number.isFinite(Number(parameters?.index)) ? Number(parameters.index) : undefined
  }
  Object.keys(createProperties).forEach((key) => {
    if (createProperties[key] === undefined) delete createProperties[key]
  })
  return new Promise((resolve, reject) => {
    assertCommandDeadline(parameters)
    chrome.tabs.create(createProperties, (tab) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve({ tab: normalizeTab(tab), action: 'created' })
    })
  })
}

async function handleTabsClose(parameters) {
  const tabIds = normalizeTabIds(parameters?.tabIds ?? parameters?.tabId)
  if (tabIds.length === 0) {
    throw new Error('tabs.close requires tabId or tabIds')
  }
  // Block unsafe batches before even selecting a successor tab.
  for (const id of tabIds) await assertActivationSafe(parameters, id)
  await recheckVisibility(parameters)
  const successors = authorizedVisibility.get(parameters)?.change.successors || []
  const windowIds = [...new Set((await Promise.all(tabIds.map(getTabById))).map(tab => tab.windowId))].sort((a,b) => a-b)
  // Bind the entire ordered strip in every affected window, not only initially-active
  // closing tabs. Advance this expectation ONLY by our own known effects.
  const strip = tabs => tabs.sort((a,b) => a.index-b.index).map(tab => ({ id: tab.id, url: tab.url ?? null, active: tab.active === true }))
  const snapshot = async () => Promise.all(windowIds.map(async windowId => ({ windowId, tabs: strip(await queryTabs({ windowId })) })))
  const focusState = windows => JSON.stringify({
    focused: windows.filter(win => win.type === 'normal' && win.focused).map(win => win.id).sort((a,b) => a-b),
    touched: windows.filter(win => windowIds.includes(win.id)).sort((a,b) => a.id-b.id).map(win => ({ id: win.id, focused: win.focused === true }))
  })
  let closingWindowsFocus = successors.some(item => item.closesWindow) ? await chrome.windows.getAll({}) : null
  const closedTabIds = []
  try {
  let expected = await snapshot()
  await recheckVisibility(parameters)
  const check = async () => {
    for (const windowId of windowIds) await assertWindowSettled(windowId)
    if (closingWindowsFocus !== null) {
      // One final Chrome observation binds both focus and every affected strip.
      const windows = await chrome.windows.getAll({ populate: true })
      if (focusState(windows) !== focusState(closingWindowsFocus)) throw visibilityTargetChanged()
      const current = windowIds.map(windowId => ({ windowId, tabs: strip(windows.find(win => win.id === windowId)?.tabs || []) }))
      if (JSON.stringify(current) !== JSON.stringify(expected)) throw visibilityTargetChanged()
    } else if (JSON.stringify(await snapshot()) !== JSON.stringify(expected)) throw visibilityTargetChanged()
    assertCommandDeadline(parameters)
  }
  for (const successor of successors) {
    if (successor.id === null) continue
    await check()
    const current = await getTabById(successor.id)
    if (current.url !== successor.url || current.windowId !== successor.windowId) throw visibilityTargetChanged()
    // The visibility FIFO excludes other commands, not external Chrome changes.
    // Removals additionally make activation the final awaited check after topology.
    await check()
    assertCommandDeadline(parameters)
    await boundedChromeCall(parameters, () => chrome.tabs.update(successor.id, { active: true }), null, successor.id, check)
    expected = expected.map(win => win.windowId !== successor.windowId ? win : { ...win,
      tabs: win.tabs.map(tab => ({ ...tab, active: tab.id === successor.id })) })
  }
  // Validate ALL remaining members before EACH removal. A late activation in any
  // window aborts the batch before its first removal, rather than revealing a neighbour.
  const closingWindows = new Set(successors.filter(item => item.closesWindow).map(item => item.windowId))
  // For a wholly closing window remove its background members first, active member last.
  const removalOrder = [...tabIds].sort((a, b) => {
    const activeClosing = id => expected.some(win => closingWindows.has(win.windowId) && win.tabs.some(tab => tab.id === id && tab.active)) ? 1 : 0
    return activeClosing(a) - activeClosing(b)
  })
  for (const id of removalOrder) {
    await check()
    for (const win of expected) {
      if (win.tabs.some(tab => tab.active && tabIds.includes(tab.id)) && !(closingWindows.has(win.windowId) && (win.tabs.every(tab => tabIds.includes(tab.id))))) throw visibilityTargetChanged()
      const successor = successors.find(item => item.windowId === win.windowId && item.id !== null)
      if (successor && !win.tabs.some(tab => tab.id === successor.id && tab.active && tab.url === successor.url)) throw visibilityTargetChanged()
    }
    assertCommandDeadline(parameters)
    await boundedChromeCall(parameters, () => chrome.tabs.remove(id), id, null, async () => { await check(); await assertActivationSafe(parameters, id) })
    closedTabIds.push(id)
    expected = expected.map(win => ({ ...win, tabs: win.tabs.filter(tab => tab.id !== id) }))
    // A confirmed last-tab removal accounts for exactly this intended window loss.
    // Never refresh the baseline from Chrome: that could accept an external focus change.
    const closedWindow = expected.find(win => closingWindows.has(win.windowId) && win.tabs.length === 0 && closingWindowsFocus?.some(item => item.id === win.windowId))
    if (closedWindow) closingWindowsFocus = closingWindowsFocus.filter(win => win.id !== closedWindow.windowId)
  }
  return { tabIds, action: 'closed' }
  } catch (error) {
    error.closedTabIds = closedTabIds
    if (error.code === 'LOCAL_ACTION_NOT_DISPATCHED' && closedTabIds.length) error.message = `The next close was not dispatched because its safety record could not be saved in time. Already closed tab IDs: ${closedTabIds.join(', ')}.`
    throw error
  }
}

async function handleTabsReload(parameters) {
  const tabId = await resolveTargetTabId(parameters || {})
  const reloadProperties = { bypassCache: !!parameters?.bypassCache }
  await assertActivationSafe(parameters, tabId)
  return new Promise((resolve, reject) => {
    const callback = async () => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      await getAgentWorkspace().documentLoaded(tabId).catch(() => {})
      resolve({
        tabId,
        action: 'reloaded',
        bypassCache: reloadProperties.bypassCache
      })
    }
    assertCommandDeadline(parameters)
    chrome.tabs.reload(tabId, reloadProperties, callback)
  })
}

function normalizeTabIds(value) {
  const raw = Array.isArray(value) ? value : [value]
  return raw.map(Number).filter(Number.isFinite)
}

async function handleNavigate(parameters) {
  assertCommandDeadline(parameters)
  const url = (parameters || {}).url
  if (!isNonEmptyString(url)) {
    throw new Error('navigate requires url')
  }
  const maybeTabId = parameters.tabId
  const scope = commandScopes.get(parameters)
  if (scope && !Number.isFinite(Number(maybeTabId))) {
    const opened = await openWorkspaceTab(scope, url, parameters)
    if (!staleNavigations.has(parameters)) return opened
    return { ...opened, replacedTabId: staleNavigations.get(parameters), recovery: 'fresh_tab',
      note: [opened.note, `Tab ${staleNavigations.get(parameters)} could not be verified (Sidecar was updated or restarted since it opened), so it was left alone and this new agent tab was opened instead. Use the new tabId from now on.`].filter(Boolean).join(' ') }
  }
  if (Number.isFinite(Number(maybeTabId))) {
    await assertActivationSafe(parameters, Number(maybeTabId))
    return new Promise((resolve, reject) => {
      assertCommandDeadline(parameters)
      chrome.tabs.update(Number(maybeTabId), { url }, async (tab) => {
        const error = chrome.runtime.lastError
        if (error) {
          reject(new Error(error.message))
          return
        }
        await getAgentWorkspace().documentLoaded(Number(maybeTabId)).catch(() => {})
        resolve({ tab: normalizeTab(tab), action: 'updated' })
      })
    })
  }

  return new Promise((resolve, reject) => {
    assertCommandDeadline(parameters)
    chrome.tabs.create({ url }, (tab) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve({ tab: normalizeTab(tab), action: 'created' })
    })
  })
}

function normalizeWindow(window) {
  return {
    id: window.id,
    focused: window.focused,
    top: window.top,
    left: window.left,
    width: window.width,
    height: window.height,
    state: window.state,
    type: window.type,
    incognito: window.incognito,
    alwaysOnTop: window.alwaysOnTop,
    tabs: Array.isArray(window.tabs) ? window.tabs.map((tab) => normalizeTab(tab)) : undefined
  }
}
async function listWindow(parameters, window) {
  const result = { ...normalizeWindow({ ...window, tabs: undefined }), tabs: Array.isArray(window.tabs) ? await listTabs(parameters, window.tabs) : undefined }
  const notes = listNotes.get(parameters)?.filter(n => window.tabs?.some(t => t.id === n.tabId)); if (notes?.length) result.notes = notes
  return result
}

async function handleWindowsList(parameters) {
  const windows = await new Promise((resolve, reject) => {
    chrome.windows.getAll({ populate: !!parameters?.populate }, (windows) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve(windows)
    })
  })
  const scope = commandScopes.get(parameters)
  if (!scope?.restricted) return { windows: await Promise.all(windows.map((window) => listWindow(parameters, window))) }
  // Cron without "may use my tabs": only windows holding this profile's agent tabs, only those tabs.
  const members = await getAgentWorkspace().memberTabs(scope.profile)
  const windowIds = new Set(members.map(tab => tab.windowId))
  return { windows: await Promise.all(windows.filter(window => windowIds.has(window.id)).map(window => listWindow(parameters, { ...window, tabs: Array.isArray(window.tabs) ? window.tabs.filter(tab => members.some(member => member.id === tab.id)) : undefined }))) }
}

async function handleWindowsFocus(parameters) {
  const windowId = Number(parameters?.windowId)
  if (!Number.isFinite(windowId)) {
    throw new Error('windows.focus requires windowId')
  }
  await recheckVisibility(parameters)
  return new Promise((resolve, reject) => {
    assertCommandDeadline(parameters)
    chrome.windows.update(windowId, { focused: true }, (window) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve({ window: normalizeWindow(window), action: 'focused' })
    })
  })
}

// SECURITY-DECISIONS-R1 B11: captures use the global per-profile round-robin scheduler,
// then the browser-wide visibility FIFO for recheck, activation and capture dispatch.
// Keep an image only if the authorized target was active before AND after capture.
// Chrome's MAX_CAPTURE_VISIBLE_TAB_CALLS_PER_SECOND is shared by this extension across ALL
// windows. Keep per-window target binding, but pace captures globally (at most two in any second).
// Wait before rechecking authorization or activating anything: expiry/revocation while queued has
// zero Chrome mutations. Chrome can still change state between its final check and the API call.
let lastCaptureAt = 0, capturePumpRunning = false
const captureProfiles = new Map(), captureCounts = new Map()
const CAPTURE_PROFILE_CAP = 4, CAPTURE_SLOT_MS = 1000
const captureTimeout = () => Object.assign(new Error('Screenshot queue or capture timed out'), { code: 'DEADLINE_EXCEEDED' })
// A bounded round-robin scheduler. Each slot has a watchdog independent of Chrome's callback;
// a timed-out continuation is fenced before every effect, and its late image is never returned.
function serializeCapture(profile, deadlineAt, task) {
  if ((captureCounts.get(profile) || 0) >= CAPTURE_PROFILE_CAP) return Promise.reject(Object.assign(new Error('Too many screenshots for this profile'), { code: 'LOCAL_SCREENSHOT_QUEUE_FULL' }))
  captureCounts.set(profile, (captureCounts.get(profile) || 0) + 1)
  return new Promise((resolve, reject) => {
    const item = { task, resolve, reject, expired: false, deadlineAt, profile }
    const queue = captureProfiles.get(profile) || []
    queue.push(item); captureProfiles.set(profile, queue)
    item.timer = setTimeout(() => { item.expired = true; reject(captureTimeout()) }, Math.max(0, deadlineAt - Date.now()))
    pumpCaptures().catch(error => { reject(error) })
  }).finally(() => captureCounts.set(profile, captureCounts.get(profile) - 1))
}
async function pumpCaptures() {
  if (capturePumpRunning) return
  capturePumpRunning = true
  try {
    while (captureProfiles.size) {
      const profile = captureProfiles.keys().next().value
      const queue = captureProfiles.get(profile), item = queue.shift()
      const rotate = () => {
        captureProfiles.delete(profile)
        if (queue.length) captureProfiles.set(profile, queue)
      }
      // Keep this profile's queue identity until its turn ends, including arrivals
      // during an in-flight callback. Then rotate behind every other profile.
      if (item.expired) { clearTimeout(item.timer); rotate(); continue }
      const delay = lastCaptureAt + 550 - Date.now()
      if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay))
      let aborted = false, watchdog
      const check = () => { if (aborted || item.expired || Date.now() >= item.deadlineAt) throw captureTimeout() }
      try {
        check()
        const timeout = new Promise((_, reject) => { watchdog = setTimeout(() => { aborted = true; reject(captureTimeout()) }, Math.min(CAPTURE_SLOT_MS, item.deadlineAt - Date.now())) })
        const value = await Promise.race([Promise.resolve().then(() => item.task(check)), timeout])
        check(); item.resolve(value)
      } catch (error) { item.reject(error) }
      finally { aborted = true; clearTimeout(watchdog); clearTimeout(item.timer); rotate() }
    }
  } finally { capturePumpRunning = false }
}
const authorizedScreenshotUrls = new WeakMap()
function screenshotTargetChanged() {
  return Object.assign(new Error('The screenshot target was not the visible tab at capture; image discarded'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
}
async function assertScreenshotTarget(windowId, tabId, expectedUrl) {
  const [active] = await queryTabs({ active: true, windowId })
  if (!active || active.id !== tabId || (isString(expectedUrl) && active.url !== expectedUrl)) throw screenshotTargetChanged()
}

async function handleScreenshot(parameters) {
  const tabId = await resolveTargetTabId(parameters || {})
  const tab = await getTabById(tabId)
  const windowId = tab?.windowId
  if (!isFinite(windowId)) {
    throw new Error('Could not resolve window for screenshot target')
  }
  const expectedUrl = authorizedScreenshotUrls.get(parameters) ?? tab.url
  const profile = commandScopes.get(parameters)?.profile ?? '[local]'
  return serializeCapture(profile, parameters.deadlineAt ?? Date.now() + 30000, async checkSlot => {
    checkSlot()
    assertCommandDeadline(parameters)
    const { image } = await serializeVisibility(parameters, async () => {
    checkSlot()
    assertCommandDeadline(parameters)
    if (isString(expectedUrl) && tab.url !== expectedUrl) throw screenshotTargetChanged()
    await recheckVisibility(parameters)
    const [active] = await queryTabs({ active: true, windowId })
    if (active?.id !== tabId) {
      await recheckVisibility(parameters)
      await boundedChromeCall(parameters, () => new Promise((resolve, reject) => {
        assertCommandDeadline(parameters)
        checkSlot()
        chrome.tabs.update(tabId, { active: true }, () => {
          const error = chrome.runtime.lastError
          if (error) {
            reject(new Error(error.message))
            return
          }
          resolve()
        })
      }), null, tabId, () => recheckVisibility(parameters))
    }
    assertCommandDeadline(parameters)
    await assertScreenshotTarget(windowId, tabId, expectedUrl)
    await assertReadSafe(parameters, tabId)
    const image = new Promise((resolve, reject) => {
      checkSlot()
      lastCaptureAt = Date.now()
      assertCommandDeadline(parameters)
      chrome.tabs.captureVisibleTab(windowId, { format: 'png' }, (dataUrl) => {
        const error = chrome.runtime.lastError
        if (error) {
          reject(Object.assign(new Error(error.message), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' }))
          return
        }
        if (!isString(dataUrl) || dataUrl.length === 0) {
          reject(Object.assign(new Error('No screenshot data returned'), { code: 'LOCAL_ACTION_TAB_UNVERIFIABLE' }))
          return
        }
        resolve(dataUrl)
      })
    })
    // Last Chrome effect has been dispatched. No late callback can activate/remove
    // anything. Do not hold the visibility mutex on a hung read-only capture callback.
    image.catch(() => {})
    return { image }
    })
    const imageData = await image
    await assertReadSafe(parameters, tabId)
    await assertScreenshotTarget(windowId, tabId, expectedUrl)
    checkSlot()
    assertCommandDeadline(parameters)
    return {
      tabId,
      windowId,
      dataUrl: imageData,
      capturedAt: nowIso()
    }
  })
}

function getTabById(tabId) {
  return new Promise((resolve, reject) => {
    chrome.tabs.get(tabId, (tab) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve(tab)
    })
  })
}

// 0.4.2: mail operations wait on the page (a pane that re-renders, rows of a virtualised list, a freshly loaded app;
// each bounded at 10 s or less), so their content command may take up to MAIL_COMMAND_TIMEOUT_MS instead of the generic
// 5 s, still bounded by the command deadline.
const MAIL_COMMAND_TIMEOUT_MS = 20000
function handleMailTool(tool) {
  return (parameters = {}) => {
    if (!Number.isFinite(parameters.timeoutMs)) parameters.timeoutMs = tool === 'chrome.mail.draftAttach' ? 50000 : MAIL_COMMAND_TIMEOUT_MS
    return resolveContentScriptTargetTabId(parameters).then(tabId => sendCommandToContentScript(tabId, tool, parameters))
  }
}

function handleDomSnapshot(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_DOM_SNAPSHOT, parameters || {})
  })
}

function handleAccessibilitySnapshot(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_ACCESSIBILITY_SNAPSHOT, parameters || {})
  })
}

function handleFindElement(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_FIND_ELEMENT, parameters || {})
  })
}

function handleClickByText(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_CLICK_BY_TEXT, parameters || {})
  })
}

function handleTypeIntoField(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_TYPE_INTO_FIELD, parameters || {})
  })
}

function handleClick(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_CLICK, parameters || {})
  })
}

function handleClickAt(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_CLICK_AT, parameters || {})
  })
}

function handleType(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_TYPE, parameters || {})
  })
}

function handleKeypress(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_KEYPRESS, parameters || {})
  })
}

function handleWaitForSelector(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_WAIT_FOR_SELECTOR, parameters || {})
  })
}

function handleSelectionGet(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_SELECTION_GET, parameters || {})
  })
}

function handleSelectionSet(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_SELECTION_SET, parameters || {})
  })
}

function handleClipboardReadText(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_CLIPBOARD_READ_TEXT, parameters || {})
  })
}

function handleClipboardWriteText(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_CLIPBOARD_WRITE_TEXT, parameters || {})
  })
}

function handleClipboardPasteText(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_CLIPBOARD_PASTE_TEXT, parameters || {})
  })
}

function handleUploadFile(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_UPLOAD_FILE, parameters || {})
  })
}

function handleVisualCursorMove(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_VISUAL_CURSOR_MOVE, parameters || {})
  })
}

function handleVisualHighlightElement(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_VISUAL_HIGHLIGHT_ELEMENT, parameters || {})
  })
}

function handleVisualHighlightRect(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_VISUAL_HIGHLIGHT_RECT, parameters || {})
  })
}

function handleVisualClear(parameters) {
  return resolveContentScriptTargetTabId(parameters || {}).then((tabId) => {
    return sendCommandToContentScript(tabId, COMMAND_IDS.CHROME_VISUAL_CLEAR, parameters || {})
  })
}

function listFrames(tabId, parameters = {}) {
  return new Promise((resolve, reject) => {
    assertCommandDeadline(parameters)
    chrome.scripting.executeScript(
      {
        target: { tabId, allFrames: true }, injectImmediately: true,
        args: [workspaceReadTargets.get(parameters)?.has(tabId) === true, approvedReadTargets.get(parameters)?.has(tabId) === true],
        func: (quarantined, approved) => {
          // Each frame checks synchronously in the task that serializes its output.
          if (quarantined && !approved && (globalThis.sidecarUserUsed === true || navigator.userActivation?.hasBeenActive !== false)) return { userUsedTab: globalThis.sidecarUserUsed === true || navigator.userActivation?.hasBeenActive === true, unverifiable: navigator.userActivation?.hasBeenActive !== true }
          let depth = 0
          let cursor = window
          while (cursor && cursor !== cursor.parent) {
            try {
              const parent = cursor.parent
              if (!parent) break
              cursor = parent
              depth += 1
              if (depth > 128) break
            } catch (_error) {
              break
            }
          }
          // R22: also count child frames inside (open or closed) shadow trees, which
          // window.frames omits. Mirrors probeFrame in src/agent-workspace.mjs.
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
              if (roots.length > 10000) { shadow = -1; break }
              for (const element of roots[r].querySelectorAll('*')) {
                const root = rootOf(element)
                if (root) roots.push(root)
                if (r === 0) continue
                const tag = String(element.tagName).toUpperCase()
                if (tag === 'EMBED') { shadow = -1; break }
                if ((tag === 'IFRAME' || tag === 'FRAME' || tag === 'OBJECT') && element.contentWindow && !listed.has(element.contentWindow)) shadow++
              }
              if (shadow < 0) break
            }
          }
          return {
            active: globalThis.sidecarUserUsed === true || navigator.userActivation?.hasBeenActive,
            children: window.frames.length,
            shadow,
            url: window.location.href,
            title: document.title,
            name: window.name || '',
            depth,
            viewport: {
              width: window.innerWidth,
              height: window.innerHeight
            }
          }
        }
      },
      (results) => {
        const error = chrome.runtime.lastError
        if (error) {
          reject(new Error(error.message))
          return
        }
        try {
          assertCommandDeadline(parameters)
        } catch (deadlineError) {
          reject(deadlineError)
          return
        }
        if (workspaceReadTargets.get(parameters)?.has(tabId) && !approvedReadTargets.get(parameters)?.has(tabId) && (!results?.length || !results.some(entry => entry.frameId === 0) || results.some(entry => entry.result?.userUsedTab || !entry.result || entry.error || !Number.isInteger(entry.result.children) || !Number.isInteger(entry.result.shadow ?? 0) || (entry.result.shadow ?? 0) < 0) || results.length !== 1 + results.reduce((n, entry) => n + entry.result.children + (entry.result.shadow ?? 0), 0))) {
          if (results?.some(entry => entry.result?.userUsedTab)) getTabById(tabId).then(tab => tabUseState(chrome, tab, { used: true })).then(() => reject(userUsedTabError()), reject)
          else reject(tabUnverifiableError())
          return
        }
        const bound = listDocuments.get(parameters)?.get(tabId)
        if (approvedReadTargets.get(parameters)?.has(tabId) && listDocuments.has(parameters) && (!bound || results?.find(entry => entry.frameId === 0)?.documentId !== bound.documentId)) { reject(visibilityTargetChanged()); return }
        const frames = (results || []).map((entry, index) => ({
          frameId: entry.frameId,
          documentId: entry.documentId,
          index,
          url: entry.result?.url || '',
          title: entry.result?.title || '',
          name: entry.result?.name || '',
          depth: entry.result?.depth || 0,
          viewport: entry.result?.viewport || null
        }))
        if (results?.some(entry => entry.result?.active === true)) {
          getTabById(tabId).then(tab => tabUseState(chrome, tab, { used: true })).then(() => resolve({ tabId, frames }), reject)
        } else resolve({ tabId, frames })
      }
    )
  })
}

// R2 G1: frames.list discloses every frame's title, URL and window.name, so each frame origin is read.
// Frames without a web URL (about:blank, srcdoc, data:) are attributed to the tab's own origin. For cron,
// frames on origins that are not granted show their origin only (no title, name or path), like tab lists.
async function handleFramesList(parameters) {
  const tabId = await resolveTargetTabId(parameters || {})
  await assertReadSafe(parameters, tabId)
  const result = await listFrames(tabId, parameters)
  await assertReadSafe(parameters, tabId)
  const top = result.frames.find(frame => frame.depth === 0)?.url
  const scope = commandScopes.get(parameters)
  const grants = scope?.caller === 'cron' ? getLocalActionGate().access.grantsFor(scope.profile) : null
  const frames = result.frames.map(frame => {
    const source = isWebUrl(frame.url) ? frame.url : top || FLOW_UNKNOWN
    if (grants && !(isWebUrl(source) && isGrantedUrl(source, grants))) return { ...frame, url: flowOrigin(frame.url), title: '', name: '', hidden: true }
    return { ...frame, source }
  })
  noteReads(parameters, frames.filter(frame => !frame.hidden).map(frame => frame.source))
  return { ...result, frames: frames.map(({ source, hidden, ...frame }) => frame) }
}

// R2 G8 (F-04): the file name only, never the local path, for every caller.
function downloadBasename(filename) {
  return isString(filename) ? filename.split(/[\\/]/).filter(Boolean).pop() || '' : filename
}
function normalizeDownloadItem(item) {
  return {
    id: item.id,
    url: item.url,
    finalUrl: item.finalUrl,
    filename: downloadBasename(item.filename),
    mime: item.mime,
    state: item.state,
    paused: item.paused,
    danger: item.danger,
    error: item.error,
    startTime: item.startTime,
    endTime: item.endTime,
    estimatedEndTime: item.estimatedEndTime,
    bytesReceived: item.bytesReceived,
    totalBytes: item.totalBytes,
    exists: item.exists
  }
}

function searchDownloads(query = {}) {
  return new Promise((resolve, reject) => {
    chrome.downloads.search(query, (items) => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve(items || [])
    })
  })
}

const OWN_DOWNLOADS_KEY = 'sidecarOwnDownloads'
// All Sidecar-initiated downloads must use this wrapper; browser/page downloads are not attributed.
async function startSidecarDownload(profile, options) {
  const id = await chrome.downloads.download(options)
  const key = `${OWN_DOWNLOADS_KEY}:${profile}:${id}`
  await chrome.storage.session.set({ [key]: true })
  return id
}
const approvedDownloads = new WeakMap()
async function handleDownloadsList(parameters) {
  const scope = commandScopes.get(parameters)
  const limit = Number.isFinite(Number(parameters?.limit)) ? Number(parameters.limit) : 20
  const query = {
    id: Number.isFinite(Number(parameters?.id)) ? Number(parameters.id) : undefined,
    url: isNonEmptyString(parameters?.url) ? parameters.url : undefined,
    filenameRegex: isNonEmptyString(parameters?.filenameRegex) ? parameters.filenameRegex : undefined,
    state: isNonEmptyString(parameters?.state) ? parameters.state : undefined,
    limit,
    orderBy: ['-startTime']
  }
  Object.keys(query).forEach((key) => {
    if (query[key] === undefined) delete query[key]
  })
  let items = await searchDownloads(query)
  const own = await chrome.storage.session.get(null)
  const foreign = items.filter(item => own[`${OWN_DOWNLOADS_KEY}:${scope?.profile}:${item.id}`] !== true)
  if (scope?.caller === 'cron') items = items.filter(item => own[`${OWN_DOWNLOADS_KEY}:${scope.profile}:${item.id}`] === true)
  else if (foreign.length) {
    const fingerprint = item => JSON.stringify([item.id, item.url, item.finalUrl, downloadBasename(item.filename)])
    const bound = approvedDownloads.get(parameters)
    if (!bound || foreign.some(item => !bound.has(fingerprint(item)))) {
      const gate = getLocalActionGate()
      await gate.authorize('chrome.downloads.list', parameters, { userReadRisk: true, downloadReadRisk: true, downloads: foreign.map(normalizeDownloadItem) }, null, scope || {})
      const current = await searchDownloads(query)
      const expected = new Set(items.map(fingerprint))
      if (current.length !== items.length || current.some(item => !expected.has(fingerprint(item)))) throw visibilityTargetChanged()
      approvedDownloads.set(parameters, new Set(foreign.map(fingerprint)))
    }
  }
  const downloads = items.map(normalizeDownloadItem)
  // R2 G1: download URLs and names are a read of each download's source origin.
  noteReads(parameters, downloads.flatMap(item => [item.url, item.finalUrl]).filter(isString))
  return { downloads }
}

async function handleDownloadsWait(parameters, requestId) {
  const timeoutMs = clamp(parameters?.timeoutMs || 30000, 500, 300000)
  const pollMs = clamp(parameters?.pollMs || 500, 100, 5000)
  const startedAt = now()
  while (now() - startedAt <= timeoutMs) {
    assertCommandDeadline(parameters)
    if (isNonEmptyString(requestId) && cancelledRequestIds.has(requestId)) {
      throw Object.assign(new Error('Download wait cancelled'), { code: 'COMMAND_CANCELLED' })
    }
    const listParameters = { ...parameters, limit: parameters?.limit || 20 }
    commandScopes.set(listParameters, commandScopes.get(parameters))
    if (approvedDownloads.has(parameters)) approvedDownloads.set(listParameters, approvedDownloads.get(parameters))
    const result = await handleDownloadsList(listParameters)
    if (approvedDownloads.has(listParameters)) approvedDownloads.set(parameters, approvedDownloads.get(listParameters))
    const desiredState = parameters?.state || 'complete'
    const matching = result.downloads.filter((item) => item.state === desiredState)
    if (matching.length > 0) {
      assertCommandDeadline(parameters)
      noteReads(parameters, matching.flatMap(item => [item.url, item.finalUrl]).filter(isString))
      return {
        matched: true,
        elapsedMs: now() - startedAt,
        downloads: matching
      }
    }
    await new Promise((resolve) => setTimeout(resolve, pollMs))
  }
  throw new Error('Timeout waiting for download')
}

function handleDownloadsCancel(parameters) {
  const downloadId = Number(parameters?.id)
  if (!Number.isFinite(downloadId)) {
    throw new Error('downloads.cancel requires id')
  }
  return new Promise((resolve, reject) => {
    assertCommandDeadline(parameters)
    chrome.downloads.cancel(downloadId, () => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve({ id: downloadId, action: 'cancelled' })
    })
  })
}

// Private, single-use binding: caller flags and remembered approvals cannot create it.
const approvedDownloadOpens = new WeakMap()
const downloadOpenIdentity = item => JSON.stringify(['id', 'filename', 'url', 'finalUrl', 'startTime', 'endTime', 'mime', 'state', 'danger', 'exists', 'fileSize', 'totalBytes'].map(key => item[key] ?? null))
const downloadTargetChanged = () => Object.assign(new Error('The downloaded file changed or is no longer approved for this request; request fresh local approval'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
async function handleDownloadsOpen(parameters) {
  const downloadId = Number(parameters?.id)
  if (!Number.isFinite(downloadId)) {
    throw new Error('downloads.open requires id')
  }
  const bound = approvedDownloadOpens.get(parameters)
  approvedDownloadOpens.delete(parameters) // consume before any await; never reusable
  if (!bound || downloadId !== bound.id) throw downloadTargetChanged()
  const current = (await searchDownloads({ id: downloadId }))[0]
  assertCommandDeadline(parameters) // includes Pause and policy/access-generation revocation
  if (bound.generation !== activeConnectionGeneration || cancelledRequestIds.has(bound.requestId)) {
    throw Object.assign(new Error('Download open was cancelled'), { code: 'LOCAL_ACTION_CANCELLED' })
  }
  if (!current || downloadOpenIdentity(current) !== bound.identity) throw downloadTargetChanged()
  return new Promise((resolve, reject) => {
    assertCommandDeadline(parameters)
    chrome.downloads.open(downloadId, () => {
      const error = chrome.runtime.lastError
      if (error) {
        reject(new Error(error.message))
        return
      }
      resolve({ id: downloadId, action: 'opened' })
    })
  })
}

function handleCommand(commandId, parameters, requestId) {
  const handlers = {
    [COMMAND_IDS.CHROME_TABS_LIST]: handleTabsList,
    [COMMAND_IDS.CHROME_TABS_QUERY]: handleTabsQuery,
    [COMMAND_IDS.CHROME_TABS_ACTIVATE]: handleTabsActivate,
    [COMMAND_IDS.CHROME_TABS_CREATE]: handleTabsCreate,
    [COMMAND_IDS.CHROME_TABS_CLOSE]: handleTabsClose,
    [COMMAND_IDS.CHROME_TABS_RELOAD]: handleTabsReload,
    [COMMAND_IDS.CHROME_WINDOWS_LIST]: handleWindowsList,
    [COMMAND_IDS.CHROME_WINDOWS_FOCUS]: handleWindowsFocus,
    [COMMAND_IDS.CHROME_NAVIGATE]: handleNavigate,
    [COMMAND_IDS.CHROME_SCREENSHOT]: handleScreenshot,
    [COMMAND_IDS.CHROME_DOM_SNAPSHOT]: handleDomSnapshot,
    [COMMAND_IDS.CHROME_ACCESSIBILITY_SNAPSHOT]: handleAccessibilitySnapshot,
    [COMMAND_IDS.CHROME_FIND_ELEMENT]: handleFindElement,
    [COMMAND_IDS.CHROME_CLICK_BY_TEXT]: handleClickByText,
    [COMMAND_IDS.CHROME_TYPE_INTO_FIELD]: handleTypeIntoField,
    [COMMAND_IDS.CHROME_CLICK]: handleClick,
    [COMMAND_IDS.CHROME_CLICK_AT]: handleClickAt,
    [COMMAND_IDS.CHROME_TYPE]: handleType,
    [COMMAND_IDS.CHROME_KEYPRESS]: handleKeypress,
    [COMMAND_IDS.CHROME_WAIT_FOR_SELECTOR]: handleWaitForSelector,
    [COMMAND_IDS.CHROME_SELECTION_GET]: handleSelectionGet,
    [COMMAND_IDS.CHROME_SELECTION_SET]: handleSelectionSet,
    [COMMAND_IDS.CHROME_CLIPBOARD_READ_TEXT]: handleClipboardReadText,
    [COMMAND_IDS.CHROME_CLIPBOARD_WRITE_TEXT]: handleClipboardWriteText,
    [COMMAND_IDS.CHROME_CLIPBOARD_PASTE_TEXT]: handleClipboardPasteText,
    [COMMAND_IDS.CHROME_UPLOAD_FILE]: handleUploadFile,
    [COMMAND_IDS.CHROME_VISUAL_CURSOR_MOVE]: handleVisualCursorMove,
    [COMMAND_IDS.CHROME_VISUAL_HIGHLIGHT_ELEMENT]: handleVisualHighlightElement,
    [COMMAND_IDS.CHROME_VISUAL_HIGHLIGHT_RECT]: handleVisualHighlightRect,
    [COMMAND_IDS.CHROME_VISUAL_CLEAR]: handleVisualClear,
    [COMMAND_IDS.CHROME_DOWNLOADS_LIST]: handleDownloadsList,
    [COMMAND_IDS.CHROME_DOWNLOADS_WAIT]: handleDownloadsWait,
    [COMMAND_IDS.CHROME_DOWNLOADS_CANCEL]: handleDownloadsCancel,
    [COMMAND_IDS.CHROME_DOWNLOADS_OPEN]: handleDownloadsOpen,
    [COMMAND_IDS.CHROME_FRAMES_LIST]: handleFramesList,
    // 0.4.0 Mail Lane: adapter operations run in the bound document's content script (src/adapters).
    ...Object.fromEntries(MAIL_TOOLS.map(tool => [tool, handleMailTool(tool)]))
  }

  const handler = handlers[commandId]
  if (!handler) {
    throw Object.assign(new Error(`Unknown command ${commandId}`), {
      code: ERROR_CODES.UNKNOWN_COMMAND
    })
  }
  assertCommandDeadline(parameters)
  return handler(parameters, requestId)
}

const activeAgentRequests = new Set()

async function readApprovalDocument(tabId, frameId, parameters) {
  assertCommandDeadline(parameters)
  return new Promise((resolve, reject) => {
    chrome.scripting.executeScript({ target: { tabId, frameIds: [frameId] }, func: () => location.href }, results => {
      if (chrome.runtime.lastError || !results?.[0]?.documentId || typeof results[0].result !== 'string') {
        reject(Object.assign(new Error('Cannot bind approval to the target document'), { code: 'LOCAL_ACTION_TARGET_UNAVAILABLE' }))
        return
      }
      resolve({ documentId: results[0].documentId, url: results[0].result })
    })
  })
}

// Content-script tools: the target frame's document is bound locally (documentId) before authorization,
// so the read/act lands on exactly the document whose origin was checked (B3 read origins, B4 sandbox).
const CONTENT_TOOLS = new Set(['chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.findElement', 'chrome.clickByText', 'chrome.typeIntoField',
  'chrome.click', 'chrome.clickAt', 'chrome.type', 'chrome.keypress', 'chrome.waitForSelector', 'chrome.selection.get', 'chrome.selection.set',
  'chrome.clipboard.readText', 'chrome.clipboard.writeText', 'chrome.clipboard.pasteText', 'chrome.uploadFile', 'chrome.visual.cursor.move',
  'chrome.visual.highlightElement', 'chrome.visual.highlightRect', 'chrome.visual.clear', ...MAIL_TOOLS])
// B3 write destinations derived locally from the R2 G1 table + document URL + preflight destinations
// (never caller flags). Tools whose preflight can name link/form destinations:
const TYPING_TOOLS = ['chrome.type', 'chrome.typeIntoField']
const DOCUMENT_WRITE_TOOLS = new Set(['chrome.type', 'chrome.typeIntoField', 'chrome.keypress', 'chrome.clipboard.pasteText', 'chrome.uploadFile'])
const CLICK_TOOLS = new Set(['chrome.click', 'chrome.clickByText', 'chrome.clickAt'])

// ---- 0.4.0 Mail Lane: grant constraints (lane, account binding, model endpoints) ------------------------------
// Checked after the existing document binding and cron/workspace checks, before any preflight or content read, and
// only when one of the profile's grants covering the target document or its tab carries options. Without options
// (every 0.3.0 grant) nothing here runs and nothing changes.
const grantConstraints = new WeakMap()   // parameters -> merged options (for sendTabMessage and the ready answer)
const laneNavOnly = new WeakSet()        // chrome.click allowed only on an adapter navigation target (rechecked in page)
const MAIL_TOOL_SET = new Set(MAIL_TOOLS)
const mailSites = new WeakMap()
const brokerErrorCode = code => brokerError({ code }).code
const constraintsActive = options => !!options && (options.lane !== 'full' || options.accounts.length > 0 || options.localModelOnly === true)
// 0.4.6 review: lane and account refusals carry the origin of the page already scoped for this command (the target
// document, else its tab) for the fix sentence; the refusal log never looks up a tab id itself.
const laneRefused = (tool, site = null) => Object.assign(new Error(`${tool} is off on this site for this Hermes profile (its site grant has a ${'draft or read'} lane); use ${LANE_HINTS[tool] || 'the chrome_mail_* tools'} instead.`), { code: 'LOCAL_ACTION_LANE_REFUSED', laneTool: tool, ...(site ? { origin: site } : {}) })
const accountError = (state, site = null) => Object.assign(new Error(state === 'mismatch' ? 'The signed-in account is not the one this site grant expects; nothing was read.' : 'Sidecar could not confirm the signed-in account; nothing was read. Call chrome_mail_ready first: it opens the page\'s account menu once to check it.'), { code: state === 'mismatch' ? 'LOCAL_ACTION_ACCOUNT_MISMATCH' : 'LOCAL_ACTION_ACCOUNT_UNKNOWN', ...(site ? { origin: site } : {}) })
const modelNotAllowed = (verdict, failing = [], site = null) => Object.assign(new Error('A model route of this Hermes profile is not on the site grant\'s allowed model endpoints; page content stays in Chrome.'), {
  code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED', ...(typeof verdict?.routeKey === 'string' ? { routeKey: verdict.routeKey } : {}),
  // 0.4.6: every failing route by key, why, and local/remote class (0.4.6 review: never a host); the fix to use.
  routes: failing.map(({ key, reason, class: where }) => ({ key, reason, class: where })),
  fixId: failing.some(route => route.endpoint === null) ? 'pin_model_route' : 'allow_model_endpoint', ...(site ? { origin: site } : {}) })
// 0.4.6: the model-route check of a local-model-only grant. Refused routes are remembered (memory only) for the panel's
// "Allow this endpoint for <site>"; nothing is ever allowed here.
function checkModelRoutes(scope, constraints, url) {
  const verdict = modelRoutesVerdict(scope.models, constraints.allowedModelEndpoints)
  const failing = verdict.ok ? [] : modelRoutesFailing(scope.models, constraints.allowedModelEndpoints)
  const site = safeOrigin(url)
  // 0.4.6 review: a passing check on a page a grant covers drops the profile's record for that grant.
  if (!verdict.ok) getLocalActionGate().access.noteModelRoutes?.(scope.profile, url, failing)
  else getLocalActionGate().access.clearModelRoutes?.(scope.profile, url)
  return { ...verdict, failing, site }
}
const safeOrigin = url => { try { const parsed = new URL(url); return ['http:', 'https:'].includes(parsed.protocol) ? parsed.origin : null } catch { return null } }
function constraintsFor(profile, ...urls) {
  const access = getLocalActionGate().access
  let merged = null
  for (const url of urls) if (isNonEmptyString(url)) merged = mergeGrantOptions(merged, access.grantOptionsFor?.(profile, url) ?? null)
  return constraintsActive(merged) ? merged : null
}
function documentMessage(tabId, documentId, message, parameters) {
  return runWithTimeout(new Promise((resolve, reject) => {
    chrome.tabs.sendMessage(tabId, message, { documentId }, response => {
      if (chrome.runtime.lastError) { reject(new Error('Local page check unavailable')); return }
      handleContentResponse(response, resolve, reject)
    })
  }), 5000, parameters.deadlineAt)
}
// The account always comes from the tab's top document (the page's own account control); a mismatch or an
// unanswered probe refuses before anything is read.
async function assertGrantAccount(tabId, parameters, accounts) {
  if (!accounts.length) return 'not_configured'
  if (accounts.length > 1) return 'mismatch'
  const top = await readApprovalDocument(tabId, 0, parameters).catch(() => null)
  const result = top ? await documentMessage(tabId, top.documentId, { type: 'hermes-local-account', expectAccount: accounts[0] }, parameters).catch(() => null) : null
  return ['match', 'mismatch'].includes(result?.account) ? result.account : 'unknown'
}
async function enforceGrantConstraints(commandId, parameters, tabId, document, tab, scope) {
  const constraints = scope ? constraintsFor(scope.profile, document?.url, tab?.url) : null
  if (!constraints) return
  grantConstraints.set(parameters, constraints)
  const ready = commandId === 'chrome.mail.ready'
  const site = safeOrigin(document?.url || tab?.url)
  const decision = laneDecision(commandId, constraints.lane)
  if (decision === 'refuse') throw laneRefused(commandId, site)
  if (decision === 'nav-check') {
    const probe = await documentMessage(tabId, document.documentId, { type: 'hermes-local-lane', commandId, parameters }, parameters).catch(() => null)
    if (probe?.inNavRegion !== true) throw laneRefused(commandId, site)
    laneNavOnly.add(parameters)
  }
  if (constraints.localModelOnly) {
    const verdict = checkModelRoutes(scope, constraints, document?.url || tab?.url)
    constraints.models = verdict
    if (!verdict.ok && !ready) throw modelNotAllowed(verdict, verdict.failing, verdict.site)
  }
  const account = await assertGrantAccount(tabId, parameters, constraints.accounts)
  constraints.account = account
  if (account !== 'match' && account !== 'not_configured' && !ready) throw accountError(account, site)
}
// The private decision-log fields of a mail command: operation and a hash of the message/draft id, never content.
async function mailLogFields(commandId, parameters) {
  const id = typeof parameters.id === 'string' ? parameters.id : typeof parameters.draftId === 'string' ? parameters.draftId : null
  let msgIdHash = null
  if (id) {
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`sidecar-mail-id|${id}`))
    msgIdHash = [...new Uint8Array(digest)].slice(0, 8).map(byte => byte.toString(16).padStart(2, '0')).join('')
  }
  return { op: commandId.slice('chrome.mail.'.length), ...(msgIdHash ? { msgIdHash } : {}) }
}

// SECURITY-DECISIONS-R3 E2: the tabs whose visibility or focus this command changes, from Chrome's state
// now: the tab that becomes visible (or whose window gains focus) and the tab that stops being visible (or
// loses focus) in that window. Both pages can observe it, so both are write destinations. Empty when
// nothing visible changes (the tab is already active, the window already focused, a background tab).
// R4 X2: `topology` binds everything that decision depends on: every affected window's id and active tab (id + URL),
// each target tab's window id, index, URL and active state, the focused window where it matters, and for closing a
// visible tab the window's whole ordered tab list (the candidates Chrome may reveal). It is recomputed right before
// the Chrome call; any topology difference, or any affected page the card did not name, refuses with
// LOCAL_ACTION_TARGET_CHANGED.
async function visibilityChange(commandId, parameters, tab, tabs) {
  const inWindow = new Map()
  const tabsIn = async windowId => {
    if (!Number.isFinite(windowId)) return []
    if (!inWindow.has(windowId)) inWindow.set(windowId, (await queryTabs({ windowId })).sort((a, b) => a.index - b.index))
    return inWindow.get(windowId)
  }
  const activeIn = async windowId => (await tabsIn(windowId)).find(item => item.active) || null
  const lastFocused = () => chrome.windows.getLastFocused({ windowTypes: ['normal'] }).catch(() => null)
  const found = [], windows = new Set(), targets = [], revealing = new Set(), successors = []
  let focused, focusedWindowId = null
  if (commandId === 'chrome.tabs.activate' || commandId === 'chrome.screenshot') {
    // A screenshot activates its tab when it is not the visible one (handleScreenshot).
    if (tab) { targets.push(tab); if (commandId !== 'chrome.screenshot' || !tab.active) windows.add(tab.windowId) }
    if (tab && !tab.active) found.push(tab, await activeIn(tab.windowId))
  } else if (commandId === 'chrome.windows.focus') {
    const windowId = Number(parameters.windowId), last = await lastFocused()
    focused = { id: last?.id ?? null }
    windows.add(windowId); if (last) windows.add(last.id)
    if (!(last && last.id === windowId && last.focused)) found.push(await activeIn(windowId), last && last.id !== windowId ? await activeIn(last.id) : null)
    focusedWindowId = last?.id ?? null
  } else if (commandId === 'chrome.tabs.create') {
    if (legacyTabCreate(parameters) && legacyTabCreateActive(parameters)) {
      const explicit = Number.isFinite(Number(parameters.windowId))
      const last = explicit ? null : await lastFocused()
      // Without a windowId Chrome opens the tab in the focused window: bind which one that is.
      if (!explicit) focused = { id: last?.id ?? null }
      const windowId = explicit ? Number(parameters.windowId) : last?.id
      windows.add(windowId)
      found.push(await activeIn(windowId))
    }
  } else if (commandId === 'chrome.tabs.close') {
    // R6: do not predict Chromium's private selection history. Select and name a surviving
    // successor explicitly, activate it before removal, then close only background tabs.
    const closing = new Set(tabs.map(item => item.id))
    for (const item of tabs) { targets.push(item); windows.add(item.windowId); revealing.add(item.windowId) }
    for (const closed of tabs.filter(item => item.active)) {
      revealing.add(closed.windowId)
      const rest = (await tabsIn(closed.windowId)).filter(item => !closing.has(item.id))
      const successor = rest.find(item => item.openerTabId === closed.id) || rest.find(item => item.id === closed.openerTabId) || rest.find(item => item.index > closed.index) || rest.at(-1)
      found.push(closed, successor)
      if (!successor) {
        const last = await lastFocused()
        focused = { id: last?.id ?? null, focused: last?.focused === true }
      }
      successors.push(successor ? { id: successor.id, url: successor.url, windowId: successor.windowId } : { id: null, url: null, windowId: closed.windowId, closesWindow: true, focused: focused?.id === closed.windowId && focused?.focused === true })
    }
  }
  const bind = item => (item ? { id: item.id, windowId: item.windowId, index: item.index, url: item.url ?? null, active: item.active === true } : null)
  const topology = {
    focused: focused ?? null,
    targets: targets.map(bind),
    windows: await Promise.all([...windows].filter(Number.isFinite).sort((a, b) => a - b).map(async id => ({ id, active: (item => (item ? { id: item.id, url: item.url ?? null } : null))(await activeIn(id)) }))),
    candidates: await Promise.all([...revealing].sort((a, b) => a - b).map(async id => ({ windowId: id, tabs: (await tabsIn(id)).map(item => ({ id: item.id, index: item.index, url: item.url ?? null, openerTabId: item.openerTabId ?? null })) })))
  }
  for (const windowId of windows) await assertWindowSettled(windowId)
  return { tabs: dedupeTabs(found), successors, focusedWindowId, topology: JSON.stringify(topology) }
}
function dedupeTabs(list) {
  const out = new Map()
  for (const item of list) if (item && Number.isFinite(item.id) && !out.has(item.id)) out.set(item.id, { id: item.id, url: item.url, active: item.active === true, windowId: item.windowId })
  return [...out.values()]
}
const NO_VISIBILITY_CHANGE = Object.freeze({ tabs: [], focusedWindowId: null, topology: null })
const visibilityTargetChanged = () => Object.assign(new Error('The visible tab changed while awaiting approval; request fresh local approval'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
// The pages named on the card, and the topology they were derived from, must still be what Chrome shows; else ask again.
async function assertVisibilityUnchanged({ change, commandId, parameters, tab, tabs }) {
  if (change.topology === null) return
  const fresh = async item => (item ? getTabById(item.id).catch(() => null) : null)
  const currentTab = ['chrome.tabs.activate', 'chrome.screenshot'].includes(commandId) ? await fresh(tab) : tab
  const currentTabs = commandId === 'chrome.tabs.close' ? await Promise.all(tabs.map(fresh)) : tabs
  if ((tab && !currentTab) || currentTabs.some(item => !item)) throw visibilityTargetChanged()
  const now = await visibilityChange(commandId, parameters, currentTab, currentTabs)
  // The topology must be identical. The pages that see a change may only shrink (e.g. Chrome itself gained OS focus
  // when the user clicked Approve, so focusing that window is now a no-op); any page not named on the card refuses.
  const named = new Set(change.tabs.map(item => JSON.stringify(item)))
  if (now.topology !== change.topology || now.focusedWindowId !== change.focusedWindowId || now.tabs.some(item => !named.has(JSON.stringify(item)))) throw visibilityTargetChanged()
}
// R4 X2: what a visibility-changing handler checks right before its Chrome call.
const authorizedVisibility = new WeakMap()
async function recheckVisibility(parameters) {
  const bound = authorizedVisibility.get(parameters)
  if (!bound) {
    // Broker commands are always authorized first; an unbound one never reaches Chrome.
    if (commandScopes.has(parameters)) throw visibilityTargetChanged()
    return
  }
  await assertVisibilityUnchanged(bound)
  assertCommandDeadline(parameters)
}

async function authorizeLocalCommand(commandId, parameters, requestId) {
  const generation = activeConnectionGeneration
  const gate = getLocalActionGate()
  await gate.ready
  gate.assertActive()
  if (generation !== activeConnectionGeneration) throw Object.assign(new Error('Command connection changed before authorization'), { code: 'LOCAL_ACTION_CANCELLED' })
  const scope = commandScopes.get(parameters)
  const who = scope ? { profile: scope.profile, caller: scope.caller, session: scope.session, generation: scope.generation, reads: scope.reads, upload: scope.upload } : {}
  const grants = scope ? gate.access.grantsFor(scope.profile) : []
  const cron = scope?.caller === 'cron'
  const policy = Object.hasOwn(ACTION_POLICY, commandId) ? ACTION_POLICY[commandId] : null
  let tab = null, tabs = [], document = null, download = null, contentRisk, contentDetail, workspaceOwned, preflightDestination = null, preflightTargets = null
  let sharedBeforeLookup = false, typingLookupDeferred = false, clickPreflightDeferred = false, uploadWorkspaceTab = false
  if (!policy) {
    // Unclassified: the gate refuses it.
  } else if (CONTENT_TOOLS.has(commandId)) {
    const tabId = await resolveContentScriptTargetTabId(parameters)
    tab = await getTabById(tabId)
    // Pin the actual fallback tab AND frame/document selected locally.
    parameters.tabId = tabId
    const member = (await getAgentWorkspace().allMemberTabs()).some(t => t.id === tabId)
    if (cron && member) {
      const state = await settledReadState(tabId, parameters)
      if (state !== 'unused') throw state === 'used' ? userUsedTabError() : tabUnverifiableError()
    }
    // A selector can reveal frame URL predicates. Obtain explicit whole-tab sharing
    // before resolving it when this workspace is quarantined/unverifiable.
    if (!cron && parameters.frame && typeof parameters.frame === 'object' && member) {
      const state = await readState(tabId)
      if (state !== 'unused') {
        const root = await readApprovalDocument(tabId, 0, parameters).catch(() => null)
        await gate.authorize(commandId, parameters, { userReadRisk: true, unverifiable: state === 'unknown', tabId, url: tab.url, tabs: [tab] }, requestId, who)
        const current = await readApprovalDocument(tabId, 0, parameters).catch(() => null)
        if (!root || !current || root.documentId !== current.documentId || root.url !== current.url) throw visibilityTargetChanged()
        sharedBeforeLookup = true
      }
    }
    parameters.frameId = (await resolveFrameId(tabId, parameters)) ?? 0
    document = await readApprovalDocument(tabId, parameters.frameId, parameters)
    // 0.4.0 Mail Lane: lane, model endpoints and account binding of the profile's grant options (none: no-op).
    if (MAIL_TOOL_SET.has(commandId)) mailSites.set(parameters, flowOrigin(document.url))
    await enforceGrantConstraints(commandId, parameters, tabId, document, tab, scope)
    if (grantConstraints.get(parameters)?.localModelOnly) who.privateLog = true
    if (MAIL_TOOL_SET.has(commandId)) Object.assign(who, await mailLogFields(commandId, parameters))
    // 0.2.0 unattended uploads go only into this profile's own agent tabs (never a user tab, never another profile's).
    if (['chrome.uploadFile', 'chrome.mail.draftAttach'].includes(commandId) && scope) uploadWorkspaceTab = (await getAgentWorkspace().memberTabs(scope.profile)).some(t => t.id === tabId)
    const mode = gate.view().mode
    // Cron on an ungranted document: the gate refuses (B4); do not even ask the page for a preflight.
    const sandboxed = cron && !isGrantedUrl(document.url, grants)
    if (!sandboxed && TYPING_TOOLS.includes(commandId)) {
      // R19 (F18-06): the semantic target lookup is a content read, gated exactly like
      // chrome.findElement on this document (LOW_RISK in every mode): pause, cron grants and the
      // used/unverifiable refusal above. A quarantined or unverifiable workspace tab needs the
      // sharing card first, so its lookup waits for this command's own card (userReadRisk) and runs
      // after approval. Otherwise it runs now, recorded as a read of the document first, and binds
      // the exact element (F18-05) that the card, risk preflight and execution then use.
      typingLookupDeferred = member && !sharedBeforeLookup && (await readState(tabId)) !== 'unused'
      if (!typingLookupDeferred) {
        await recordCommandReads(parameters, [document.url])
        await bindTypingTarget(tabId, document, commandId, parameters, member ? { quarantineRead: true, readApproved: sharedBeforeLookup } : {}, generation, requestId)
      }
    }
    // R20: sharing precedes click DOM inspection. The forced card covers unknown destinations;
    // its explicitly approved execution performs the normal click safety inspection, not a
    // pre-sharing policy/site-grant lookup (nor an auto-policy authorization).
    clickPreflightDeferred = CLICK_TOOLS.has(commandId) && member && !sharedBeforeLookup && (await readState(tabId)) !== 'unused'
    // A site grant can only cover content actions after the same preflight says no password/payment/OTP
    // target and names any cross-origin link/form destination.
    const riskPreflight = policy.risk !== 'LOW_RISK' && mode === 'risky' && CONTENT_RISK_TOOLS.includes(commandId)
    const grantPreflight = policy.risk !== 'LOW_RISK' && mode !== 'yolo' && GRANT_PREFLIGHT_TOOLS.includes(commandId) && isGrantedUrl(document.url, grants)
    // B3: writes need their destinations (link/form targets) whenever a session could carry data across sites.
    const flowPreflight = mode !== 'yolo' && isNonEmptyString(who.session) && (CLICK_TOOLS.has(commandId) || DOCUMENT_WRITE_TOOLS.has(commandId))
    // A deferred typing lookup must not be replaced by a risk-preflight lookup before the card:
    // the card is shown anyway (userReadRisk) and an unknown write destination is assumed below.
    if (!sandboxed && !typingLookupDeferred && !clickPreflightDeferred && (riskPreflight || grantPreflight || flowPreflight)) {
      // Internal isolated-world preflight. No page/caller-supplied risk flags.
      const bound = typingTargetBindings.get(parameters)
      const riskParameters = bound ? { ...parameters, __hermesTargetBinding: bound } : parameters
      const result = await runWithTimeout(new Promise((resolve, reject) => {
        chrome.tabs.sendMessage(tabId, { type: 'hermes-local-risk', commandId, parameters: riskParameters }, { documentId: document.documentId }, response => {
          if (chrome.runtime.lastError) { reject(new Error('Local risk preflight unavailable')); return }
          handleContentResponse(response, resolve, reject)
        })
      }), 5000, parameters.deadlineAt).catch(() => null)
      // R28: on a granted document, a click whose target resolves to nothing is answered target_not_found
      // here: an approval (or, for cron, needs_approval) could never click anything. The lookup is a read of
      // this granted document, recorded like the typing lookup. Ungranted documents keep asking as before.
      if (grantPreflight && CLICK_TOOLS.has(commandId) && result?.targetNotFound === true) {
        await recordCommandReads(parameters, [document.url])
        throw Object.assign(new Error('No visible element on the page matched the click target; nothing was clicked'), { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })
      }
      if (riskPreflight) contentRisk = typeof result?.risky === 'boolean' ? result.risky : true
      if (grantPreflight && typeof result?.risky === 'boolean' && typeof result.sensitive === 'boolean') {
        contentDetail = { risky: result.risky, sensitive: result.sensitive, destination: typeof result.destination === 'string' ? result.destination : null }
      }
      if (typeof result?.destination === 'string') preflightDestination = result.destination
      // The content script's frame-accurate flow targets (document origin + every link/form destination).
      if (Array.isArray(result?.flowTargets)) preflightTargets = result.flowTargets.filter(isNonEmptyString).slice(0, 16)
    }
    if ((typingLookupDeferred || clickPreflightDeferred) && flowPreflight) preflightTargets = [document.url, FLOW_UNKNOWN]
  } else if (policy.target === 'download') {
    parameters.id = Number(parameters.id)
    if (!Number.isFinite(parameters.id)) throw new Error('Download action requires numeric id')
    download = (await searchDownloads({ id: parameters.id }))[0]
    if (!download) throw Object.assign(new Error('Download no longer exists'), { code: 'LOCAL_ACTION_TARGET_UNAVAILABLE' })
  } else if (commandId === 'chrome.frames.list') {
    tab = Number.isFinite(Number(parameters.tabId)) ? await getTabById(Number(parameters.tabId)) : await getActiveTab()
    parameters.tabId = tab.id
  } else if (policy.risk === 'LOW_RISK') {
    // Tab/window lists and download metadata: no page target.
  } else if (policy.target === 'tabs') {
    tabs = await Promise.all(normalizeTabIds(parameters.tabIds ?? parameters.tabId).map(getTabById))
    tab = tabs[0] || null
    if (scope && tabs.length) {
      const members = new Set((await getAgentWorkspace().memberTabs(scope.profile)).map(member => member.id))
      workspaceOwned = tabs.every(item => members.has(item.id))
    }
  } else if (policy.target === 'window') {
    tabs = await queryTabs({ windowId: Number(parameters.windowId) })
    tab = tabs.find(t => t.active) || tabs[0] || null
  } else if (policy.target === 'navigation' && scope && !Number.isFinite(Number(parameters.tabId))) {
    // New workspace tab: compare against the workspace's own tab, never the user's active tab when restricted.
    tab = scope.restricted ? await getAgentWorkspace().defaultTab(scope.profile) : await getActiveTab().catch(() => null)
  } else {
    tab = Number.isFinite(Number(parameters.tabId)) ? await getTabById(Number(parameters.tabId)) : await getActiveTab()
    if (policy.target !== 'navigation') parameters.tabId = tab.id
    // 0.4.0: a screenshot discloses the page like a read: same model-endpoint and account checks as content tools.
    if (commandId === 'chrome.screenshot' && scope && tab) {
      const constraints = constraintsFor(scope.profile, tab.url)
      if (constraints?.localModelOnly) {
        const verdict = checkModelRoutes(scope, constraints, tab.url)
        if (!verdict.ok) throw modelNotAllowed(verdict, verdict.failing, verdict.site)
        who.privateLog = true
      }
      if (constraints?.accounts.length) {
        const account = await assertGrantAccount(tab.id, parameters, constraints.accounts)
        if (account !== 'match') throw accountError(account, safeOrigin(tab.url))
      }
    }
  }
  // B3 / R2 G1 write destinations: any action on a page writes to that document's origin (its own script
  // sees clicks, selections and overlays) plus any link/form destination; navigation to the destination;
  // a reload to the tab's URL.
  const classes = toolFlow(commandId, parameters)
  const visibility = classes.writes.includes('visibility') ? await visibilityChange(commandId, parameters, tab, tabs) : NO_VISIBILITY_CHANGE
  // R4 X1: a command that opens a workspace tab may close older agent tabs (never a visible one). Each planned
  // eviction is a write to the closed tab's origin (X3) and is shown on the card.
  const opensWorkspaceTab = !!scope && ((commandId === 'chrome.tabs.create' && !legacyTabCreate(parameters)) || (commandId === 'chrome.navigate' && !Number.isFinite(Number(parameters.tabId))))
  const evictions = opensWorkspaceTab ? await getAgentWorkspace().planEviction(scope.profile) : []
  const flowDestinations = evictions.map(item => item.url)
  if (visibility.successors?.some(item => !item.closesWindow && !isWebUrl(item.url))) flowDestinations.push(FLOW_UNKNOWN)
  for (const kind of classes.writes) {
    if (kind === 'navigation') { if (isNonEmptyString(parameters.url)) flowDestinations.push(parameters.url) }
    else if (kind === 'visibility') flowDestinations.push(...visibility.tabs.map(item => item.url))
    // R4 X3: closing any tab is a write to its page (pagehide/unload), visible or not.
    else if (kind === 'closed') flowDestinations.push(...tabs.map(item => item.url))
    else if (kind === 'document') flowDestinations.push(document?.url ?? tab?.url, ...(preflightTargets ?? (preflightDestination ? [preflightDestination] : [])))
    else if (kind === 'tab') flowDestinations.push(tab?.url)
    else if (kind === 'clipboard') flowDestinations.push(FLOW_CLIPBOARD)
    else flowDestinations.push(FLOW_UNKNOWN)
  }
  if (cancelledRequestIds.has(requestId)) throw Object.assign(new Error('Command cancelled before local approval'), { code: 'LOCAL_ACTION_CANCELLED' })
  const ownWindowId = scope ? await getAgentWorkspace().agentWindowId(scope.profile) : null
  const departing = commandId === 'chrome.tabs.close' ? tabs :
    (commandId === 'chrome.tabs.reload' || (commandId === 'chrome.tabs.activate' && tab?.discarded) || (commandId === 'chrome.navigate' && Number.isFinite(Number(parameters.tabId)))) && tab ? [tab] : []
  const interacting = CONTENT_TOOLS.has(commandId) && classes.writes.includes('document') && tab ? [tab] : []
  const protectedTabs = [...new Map([...departing, ...interacting].map(t => [t.id, t])).values()]
  const allAgentIds = new Set((await getAgentWorkspace().allMemberTabs()).map(t => t.id))
  const detailedList = classes.reads.includes('tabs') && parameters.includeDetails === true && (commandId !== 'chrome.windows.list' || parameters.populate === true)
  const readCandidates = detailedList ? (await scopeTabs(parameters, await queryTabs(commandId === 'chrome.tabs.query' ? metadataQuery(parameters) : {}))).filter(detailsAllowed(parameters)) : classes.reads.some(kind => ['document', 'tab', 'frames'].includes(kind)) && tab ? [tab] : []
  const readTabs = readCandidates.filter(t => allAgentIds.has(t.id))
  const bindings = new Map()
  if (detailedList && !cron) for (const item of readTabs) bindings.set(item.id, await readApprovalDocument(item.id, 0, parameters).catch(() => null))
  if (detailedList) listDocuments.set(parameters, bindings)
  workspaceReadTargets.set(parameters, new Set(readTabs.map(t => t.id)))
  activationTargets.set(parameters, new Set(protectedTabs.map(t => t.id)))
  const unsafeTabs = []
  for (const item of protectedTabs) {
    // Activation metadata is inspected even without a grant; it never returns page contents.
    const departure = id => getAgentWorkspace().departureState(id, ['chrome.tabs.activate', 'chrome.tabs.reload'].includes(commandId))
    if (await (cron ? settledReadState(item.id, parameters, departure) : departure(item.id)) !== 'unused') unsafeTabs.push(item.id)
  }
  let unverifiable = false
  const unsafeReads = []
  for (const item of readTabs) {
    const state = cron && !detailedList ? await settledReadState(item.id, parameters) : await readState(item.id)
    if (state === 'unknown' && detailedList && cron) continue // Serialization omits it with a per-tab note.
    if (state !== 'unused') { unsafeReads.push(item.id); if (state === 'unknown') unverifiable = true }
  }
  const filteredList = detailedList && (parameters.title !== undefined || parameters.url !== undefined)
  if ((unsafeTabs.length || (unsafeReads.length && !filteredList)) && scope?.caller === 'cron') {
    if (unsafeTabs.length) {
      const state = await activationState(chrome, unsafeTabs[0])
      throw state === 'used' ? userUsedTabError() : tabUnverifiableError()
    }
    throw unverifiable ? tabUnverifiableError() : userUsedTabError()
  }
  const userActivationRisk = unsafeTabs.length > 0
  const userReadRisk = unsafeReads.length > 0 && !(cron && filteredList)
  const closingFocus = visibility.successors?.some(item => item.closesWindow) ? await chrome.windows.getLastFocused({ windowTypes: ['normal'] }).catch(() => null) : null
  const ownMailWindows = new Set()
  for (const item of tabs) if (scope && await getAgentWorkspace().isMailTab(item, scope.profile)) ownMailWindows.add(item.windowId)
  const closesUserWindow = visibility.successors?.some(item => item.closesWindow && ((item.windowId !== ownWindowId && !ownMailWindows.has(item.windowId)) || (closingFocus?.id === item.windowId && closingFocus.focused)))
  const authorization = await gate.authorize(commandId, parameters, { userReadRisk, unverifiable, userActivationRisk, closesUserWindow, ...(commandId === 'chrome.downloads.open' && download ? { downloads: [normalizeDownloadItem(download)] } : {}), tabId: tab?.id, url: document?.url || download?.finalUrl || download?.url || tab?.url, tabs: detailedList ? readTabs : tabs, evictions, reveals: visibility.successors, unknownReveal: visibility.successors?.some(item => !item.closesWindow && !isWebUrl(item.url)), contentRisk, contentDetail, workspaceOwned, uploadWorkspaceTab, flowDestinations: [...new Set(flowDestinations.map(value => value ?? FLOW_UNKNOWN))] }, requestId, who)
  if (userActivationRisk) approvedActivationTargets.set(parameters, new Set(unsafeTabs))
  if (userReadRisk) approvedReadTargets.set(parameters, new Set(detailedList ? readTabs.map(item => item.id) : unsafeReads))
  localAuthorizationEpochs.set(parameters, authorization.epoch)
  gate.assertActive()
  assertCommandDeadline(parameters)
  if (generation !== activeConnectionGeneration || cancelledRequestIds.has(requestId)) throw Object.assign(new Error('Command connection changed or was cancelled'), { code: 'LOCAL_ACTION_CANCELLED' })
  for (const original of tabs.length ? tabs : tab ? [tab] : []) {
    const current = await getTabById(original.id)
    if (current.url !== original.url) throw Object.assign(new Error('Target changed while awaiting approval; request fresh local approval'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  }
  await assertVisibilityUnchanged({ change: visibility, commandId, parameters, tab, tabs })
  if (opensWorkspaceTab && JSON.stringify(await getAgentWorkspace().planEviction(scope.profile)) !== JSON.stringify(evictions)) {
    throw Object.assign(new Error('The agent tabs to close changed while awaiting approval; request fresh local approval'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  }
  authorizedVisibility.set(parameters, { change: visibility, commandId, parameters, tab, tabs })
  if (opensWorkspaceTab) plannedEvictions.set(parameters, evictions)
  if (document) {
    const current = await readApprovalDocument(tab.id, parameters.frameId, parameters)
    if (current.documentId !== document.documentId || current.url !== document.url) throw Object.assign(new Error('Approved document changed'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
    localApprovedDocuments.set(parameters, { ...document, autoPolicy: authorization?.autoPolicy === true && CONTENT_RISK_TOOLS.includes(commandId), siteGrant: authorization?.siteGrant === true, grantDestination: contentDetail?.destination ?? null })
  }
  if (commandId === 'chrome.downloads.open' && download) {
    approvedDownloadOpens.set(parameters, { id: download.id, identity: downloadOpenIdentity(download), generation, requestId })
  }
  if (commandId === 'chrome.screenshot' && tab) authorizedScreenshotUrls.set(parameters, tab.url)
  gate.assertAuthorization(authorization.epoch)
  // B3 / R2 G1: the agent is about to receive this document's (or tab's, or the clipboard's) content;
  // remember it for this session first. Result-dependent reads (lists) are recorded after the handler.
  const before = []
  for (const kind of classes.reads) {
    if (kind === 'document') before.push(document?.url ?? tab?.url ?? FLOW_UNKNOWN)
    else if (kind === 'tab') before.push(tab?.url ?? FLOW_UNKNOWN)
    else if (kind === 'clipboard') before.push(FLOW_CLIPBOARD)
    else if (kind === 'unknown') before.push(FLOW_UNKNOWN)
  }
  await recordCommandReads(parameters, before)
  assertCommandDeadline(parameters)
  // R19: the quarantined/unverifiable tab's lookup, after its sharing card, read already recorded.
  if (typingLookupDeferred) {
    await bindTypingTarget(tab.id, document, commandId, parameters, { quarantineRead: true, readApproved: true }, generation, requestId)
    gate.assertAuthorization(authorization.epoch)
    assertCommandDeadline(parameters)
  }
}

// R19 (FINAL16 F18-05/F18-06): one gated, read-accounted target lookup in the approved document.
// The content script keeps the resolved element under a random id; the worker keeps only the id
// (never sent to the broker, the caller or the page). The typed payload is not sent.
async function bindTypingTarget(tabId, document, commandId, parameters, quarantine = {}, connectionGeneration = activeConnectionGeneration, requestId = null) {
  const assertLookupAuthority = () => {
    const scope = commandScopes.get(parameters)
    if (scope) getLocalActionGate().assertAuthorization(scope.generation)
    assertCommandDeadline(parameters)
    if (connectionGeneration !== activeConnectionGeneration || cancelledRequestIds.has(requestId)) {
      throw Object.assign(new Error('Command connection changed or was cancelled'), { code: 'LOCAL_ACTION_CANCELLED' })
    }
  }
  assertLookupAuthority()
  const bindingId = crypto.randomUUID()
  const { text: _payload, deadlineAt: _deadline, ...query } = parameters
  const changed = () => Object.assign(new Error('The approved page changed before its typing target could be found'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  const send = () => new Promise((resolve, reject) => {
    assertLookupAuthority()
    chrome.tabs.sendMessage(tabId, { type: 'hermes-local-bind', bindingId, commandId, parameters: query, ...quarantine }, { documentId: document.documentId }, response => {
      try { assertLookupAuthority() } catch (error) { reject(error); return }
      const lastError = chrome.runtime.lastError
      if (lastError) { reject(lastError.message?.includes('Receiving end does not exist') ? Object.assign(changed(), { noListener: true }) : changed()); return }
      handleContentResponse(response, resolve, reject)
    })
  })
  await runWithTimeout(send().catch(async error => {
    // F20-05: a document without the content script gets it injected once, as commands do;
    // the retry stays pinned to the same documentId.
    if (!error?.noListener) throw error
    assertLookupAuthority()
    await injectContentScript(tabId, parameters.frameId, parameters)
    return send()
  }).catch(error => { delete error?.noListener; throw error }), 5000, parameters.deadlineAt)
  assertLookupAuthority()
  typingTargetBindings.set(parameters, bindingId)
}

// R2 G3: reads go into this extension's session set and into the command's `flow` (sent back to the
// broker, which keeps the authoritative per-session set). A failed session-storage write fails that
// session closed inside the guard; the command itself continues.
const commandFlows = new WeakMap()
async function recordCommandReads(parameters, urls) {
  const flow = commandFlows.get(parameters)
  const scope = commandScopes.get(parameters)
  if (!urls.length) return
  const origins = isNonEmptyString(scope?.session) ? await getLocalActionGate().flow.recordReads(scope.session, urls) : urls.map(flowOrigin)
  if (flow) for (const origin of origins) flow.add(origin)
}
// Result frames: the origins this command read ride on a non-enumerable symbol property of the result
// (or of the error) so the broker client can send them as `flow` without them reaching the tool result.
const FLOW_RESULT = Symbol.for('sidecar-chrome.flow')
function attachFlow(target, flow) {
  if (target && (typeof target === 'object' || typeof target === 'function')) {
    try { Object.defineProperty(target, FLOW_RESULT, { value: [...flow].sort(), enumerable: false, configurable: true }) } catch {}
  }
  return target
}
// R2 G3: the broker's read set for this (profile, session), unioned with the local one. Malformed
// entries count as a read of an unknown origin (fail closed).
function brokerReads(value) {
  if (value === undefined || value === null) return []
  if (!Array.isArray(value) || value.length > 1024) return [FLOW_UNKNOWN]
  return [...new Set(value.map(item => (isFlowOrigin(item) ? item : FLOW_UNKNOWN)))]
}


// Protocol 2: every command names the calling Hermes profile and caller (set by the plugin, never tool args).
// SECURITY-DECISIONS-R1: frames also carry an opaque `session` (plugin-derived); without one, the
// profile+caller pair is one shared session, so the data-flow guard still applies (fail closed).
const SESSION_ID = /^[\x21-\x7e]{1,200}$/
async function resolveCommandScope(message) {
  const gate = getLocalActionGate()
  await gate.ready
  await gate.access.ready
  gate.assertActive() // Pause blocks everything, before any link/workspace lookups.
  const profile = message.profile
  if (!isProfileName(profile) || !gate.access.isLinked(profile)) {
    throw scopeError('NOT_LINKED', `Hermes profile ${isProfileName(profile) ? profile : '(missing)'} is not linked to this Chrome. Run /sidecar-chrome link <label> from that profile and allow it in the Sidecar panel.`)
  }
  // B7: everything below is bound to the policy generation current at this moment.
  const generation = gate.generation(profile)
  // R4 X4: only the exact attended callers are attended; anything else (missing, misspelt, other types) is cron.
  const claimed = ATTENDED_CALLERS.includes(message.caller) ? message.caller : 'cron'
  // 0.2.0: a script (the plugin's script client) is always cron, never more: its own workspace tabs only, whatever
  // "May use my tabs" says, and nothing at all unless the user allowed scripts for this profile. Any client value
  // other than the plain agent marker counts as a script (fail closed).
  const client = message.client === undefined || message.client === 'agent' ? 'agent' : 'script'
  if (client === 'script' && !gate.access.scriptsAllowed(profile)) {
    throw scopeError('SCRIPTS_DISABLED', `Scripts may not use this Chrome for ${profile}: turn on "Scripts may use this Chrome" for it in Sidecar Settings.`)
  }
  // R2 G5: a profile set to "Unattended only" is cron, whatever the frame claims.
  const caller = client === 'script' || gate.access.unattendedOnly(profile) ? 'cron' : claimed
  const session = `${profile}|${typeof message.session === 'string' && SESSION_ID.test(message.session) ? `s:${message.session}` : `~${caller}`}`
  return { profile, caller, client, session, generation, reads: brokerReads(message.reads), upload: await brokerUpload(message), models: brokerModelRoutes(message.modelRoutes),
    restricted: caller === 'cron' && (client === 'script' || !gate.access.mayUseMyTabs(profile)) }
}
// 0.4.0: the calling profile's resolved model routes, from the authenticated broker frame (plugin locality.py), never
// from tool arguments. Anything malformed is "unknown", which a localModelOnly grant refuses.
const ROUTE_KEY = /^[A-Za-z0-9_.:[\]-]{1,80}$/
function brokerModelRoutes(value) {
  if (!value || typeof value !== 'object' || typeof value.complete !== 'boolean' || !Array.isArray(value.routes) || value.routes.length > 64) return null
  const routes = []
  for (const route of value.routes) {
    if (!route || typeof route !== 'object' || typeof route.key !== 'string' || !ROUTE_KEY.test(route.key)) return null
    if (route.endpoint !== null && !(typeof route.endpoint === 'string' && route.endpoint.length <= 300)) return null
    let endpoint = null
    try { endpoint = route.endpoint === null ? null : normalizeModelEndpoint(route.endpoint) } catch { endpoint = null }
    // 0.4.6: why a route has no endpoint (diagnostics only; refused either way).
    routes.push({ key: route.key, endpoint, ...(endpoint === null && ROUTE_FAIL_REASONS.includes(route.reason) ? { reason: route.reason } : {}) })
  }
  return { complete: value.complete, routes }
}
// 0.2.0: the broker read this upload from the profile's approved folder (plugin uploads.py) and says so in the
// authenticated frame (never in tool arguments). It must describe exactly the bytes it carries; else invalid.
const UPLOAD_TYPES = ['application/pdf', 'image/png', 'image/jpeg', 'image/webp', 'image/gif', 'video/mp4', 'video/quicktime']
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024
function base64Length(text) {
  if (typeof text !== 'string' || text.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) return -1
  return text.length / 4 * 3 - (text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0)
}
// R27 (review F7): no controls, line/paragraph separators or format characters (bidi overrides, zero-width
// marks) in an upload name: `report<U+202E>gnp.mov` would show reversed in the decision log and on the page.
const UPLOAD_NAME_REFUSED = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}/\\]/u
const SHA256_HEX = /^[0-9a-f]{64}$/
async function sha256Base64(text) {
  const binary = atob(text)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map(b => b.toString(16).padStart(2, '0')).join('')
}
async function brokerUpload(message) {
  if (message.upload === undefined) {
    if (message.tool === 'chrome.mail.draftAttach') throw Object.assign(new Error('Approved upload required'), { code: 'INVALID_MESSAGE' })
    return null
  }
  const upload = message.upload, args = message.args || {}
  const invalid = () => { throw Object.assign(new Error('Invalid upload frame'), { code: 'INVALID_MESSAGE' }) }
  if (!['chrome.uploadFile', 'chrome.mail.draftAttach'].includes(message.tool) || !upload || typeof upload !== 'object' || Array.isArray(upload) || upload.source !== 'approved_dir') invalid()
  const { name, size, type, sha256, folders } = upload
  if (message.tool === 'chrome.mail.draftAttach' && (type !== 'application/pdf' || !/\.pdf$/i.test(name))) invalid()
  if (typeof name !== 'string' || !name || name.length > 255 || UPLOAD_NAME_REFUSED.test(name) || name !== args.fileName) invalid()
  if (!Number.isSafeInteger(size) || size < 0 || size > MAX_UPLOAD_BYTES || !UPLOAD_TYPES.includes(type) || type !== args.mimeType) invalid()
  if (Object.hasOwn(args, 'files') || Object.hasOwn(args, 'text') || base64Length(args.fileBase64) !== size) invalid()
  // R27 (review F2): the folder set the broker read it from (plugin 0.2.1+); absent from older plugins (then asks).
  if (folders !== undefined && !(typeof folders === 'string' && SHA256_HEX.test(folders))) invalid()
  // R27 (review F6): the marker describes exactly these bytes.
  if (typeof sha256 !== 'string' || !SHA256_HEX.test(sha256)) invalid()
  let actual
  try { actual = await sha256Base64(args.fileBase64) } catch { invalid() }
  if (actual !== sha256) invalid()
  return Object.freeze({ name, size, type, ...(folders !== undefined ? { folders } : {}) })
}
// 0.3.0 workspace recovery: after an extension update/reload or a lost worker, this profile's old agent tabs can no
// longer be verified (their provenance lived in session storage). A cron navigation that names such a tab never
// touches, adopts or reads it: it opens a fresh tab in the profile's workspace instead (the same path, grants and
// cap as chrome_navigate without tabId) and says which tab it left alone. Only 'unknown' provenance is redirected:
// a tab the person used stays a user_used_tab refusal, and a tab of the user or another profile stays refused.
const staleNavigations = new WeakMap()
async function redirectUnverifiableNavigation(parameters, scope) {
  if (!Number.isFinite(Number(parameters.tabId))) return
  const tabId = Number(parameters.tabId), workspace = getAgentWorkspace()
  let state
  try {
    if (await workspace.contains(scope.profile, tabId)) state = await settledReadState(tabId, parameters, id => workspace.departureState(id))
    else if (await workspace.unknownProvenance(tabId)) state = 'unknown'
  } catch { return } // the ordinary scope and authorization checks decide (fail closed there)
  if (state !== 'unknown') return
  delete parameters.tabId
  staleNavigations.set(parameters, tabId)
}
const UNSCOPED_TOOLS = new Set(['chrome.tabs.list', 'chrome.tabs.query', 'chrome.windows.list', 'chrome.tabs.create'])
// Cron without "may use my tabs": only the profile's own workspace tabs (section 3). Lists are filtered later.
async function applyWorkspaceScope(tool, parameters, scope) {
  if (scope.caller === 'cron' && ['chrome.downloads.list', 'chrome.downloads.wait'].includes(tool)) return
  // Download mutations retain the explicit my-tabs permission.
  if (scope.restricted && DOWNLOAD_TOOLS.includes(tool)) {
    await getLocalActionGate().needsApproval(tool, parameters, {}, scope, { where: 'your downloads', fixId: 'allow_my_tabs', hint: `Cron jobs use downloads only when "May use my tabs" is on for ${scope.profile} in Sidecar Settings, or run this from chat.` })
  }
  // R2 G4: cron never focuses a window, with or without "May use my tabs".
  if (scope.caller === 'cron' && tool === 'chrome.windows.focus') throw scopeError('OUTSIDE_WORKSPACE', 'Cron jobs never focus browser windows.')
  if (scope.caller === 'cron' && tool === 'chrome.navigate') await redirectUnverifiableNavigation(parameters, scope)
  if (!scope.restricted) return
  if (UNSCOPED_TOOLS.has(tool)) return
  const workspace = getAgentWorkspace()
  const requireMember = async tabId => {
    if (!(await workspace.contains(scope.profile, tabId))) {
      if (await workspace.unknownProvenance(tabId)) throw tabUnverifiableError()
      throw scopeError('OUTSIDE_WORKSPACE', `Tab ${tabId} is not one of ${scope.profile}'s agent tabs; cron jobs may only use their own workspace tabs.`)
    }
  }
  if (tool === 'chrome.tabs.close') {
    for (const tabId of normalizeTabIds(parameters.tabIds ?? parameters.tabId)) await requireMember(tabId)
    return
  }
  if (tool === 'chrome.navigate' && !Number.isFinite(Number(parameters.tabId))) return // opens a workspace tab
  if (Number.isFinite(Number(parameters.tabId))) await requireMember(Number(parameters.tabId))
  else {
    const tab = await workspace.defaultTab(scope.profile)
    if (!tab) throw scopeError('NO_TAB', `No agent tab yet for ${scope.profile}: open one with chrome.tabs.create or chrome.navigate.`)
    parameters.tabId = tab.id
  }
  if (tool === 'chrome.tabs.activate' || tool === 'chrome.screenshot') {
    // Activating is harmless only inside the unfocused agent window; never switch the user's visible tab.
    const tab = await getTabById(Number(parameters.tabId))
    if (!tab.active && !(await workspace.inAgentWindow(tab, scope.profile))) throw scopeError('OUTSIDE_WORKSPACE', 'This agent tab sits in your own window; a cron job will not switch your visible tab. Choose "Separate agent window" in Sidecar Settings.')
  }
}

// ---- 0.4.2: the profile's own mail tab --------------------------------------------------------------------------
// chrome.mail.openTab opens (or reuses) one agent workspace tab on the home route of a mail site this profile has a
// grant for; chrome.mail.closeTab closes the profile's mail tabs. Both run as the ordinary chrome.tabs.create /
// chrome.tabs.close broker commands of the same profile, caller and session (every check, Pause, grant and log entry of
// those applies); the worker picks the destination itself, so neither tool can open another site or touch another tab.
const MAIL_TAB_TOOL_SET = new Set(MAIL_TAB_TOOLS)
// Private markers: callers cannot request this placement through generic tab arguments.
const mailWindowRequests = new WeakSet(), mailWindowParameters = new WeakSet()
const MAIL_TAB_LOAD_WAIT_MS = 15000
function mailHostOf(raw) {
  try {
    const url = new URL(String(raw))
    const host = url.hostname.toLowerCase()
    return url.protocol === 'https:' && !url.username && !url.password && Object.hasOwn(MAIL_SITE_HOMES, host) ? host : null
  } catch { return null }
}
const grantedMailHosts = profile => Object.keys(MAIL_SITE_HOMES).filter(host => isGrantedUrl(`https://${host}/`, getLocalActionGate().access.grantsFor(profile)))
// The profile's workspace tabs on a mail site, newest first. Unattended callers get only tabs it may still use.
async function profileMailTabs(scope, hosts = Object.keys(MAIL_SITE_HOMES)) {
  const tabs = (await getAgentWorkspace().memberTabs(scope.profile)).filter(tab => hosts.includes(mailHostOf(tab.url))).sort((a, b) => b.id - a.id)
  if (scope.caller !== 'cron') return tabs
  const usable = []
  for (const tab of tabs) if ((await readState(tab.id).catch(() => 'unknown')) === 'unused') usable.push(tab)
  return usable
}
const mailSiteError = (code, message) => Object.assign(new Error(message), { code })
function requestedMailHost(site) {
  const text = String(site).trim().toLowerCase()
  try { return new URL(text.includes('://') ? text : `https://${text}`).hostname } catch { return null }
}
async function waitTabLoaded(tabId, deadlineAt) {
  const until = Math.min(Date.now() + MAIL_TAB_LOAD_WAIT_MS, (Number.isFinite(deadlineAt) ? deadlineAt : Infinity) - 2000)
  for (;;) {
    const tab = await getTabById(tabId).catch(() => null)
    if (!tab || tab.status !== 'loading') return !!tab
    if (Date.now() + READ_LOAD_POLL_MS > until) return false
    await new Promise(resolve => setTimeout(resolve, READ_LOAD_POLL_MS))
  }
}
async function dispatchMailTabCommand(message) {
  await restoreUnresolved()
  validateToolArgs(message.tool, message.args)
  const scope = await resolveCommandScope(message)   // Pause and links first, as for every command
  const args = message.args || {}
  const inner = (suffix, tool, innerArgs) => {
    const request = { ...message, id: `${message.id}:${suffix}`, tool, args: innerArgs }
    if (suffix === 'open') mailWindowRequests.add(request)
    return dispatchBrokerCommand(request)
  }
  const flowOf = result => new Set(Array.isArray(result?.[FLOW_RESULT]) ? result[FLOW_RESULT] : [])
  if (message.tool === 'chrome.mail.closeTab') {
    const own = (await profileMailTabs(scope)).map(tab => tab.id)
    let ids = own
    if (Number.isFinite(Number(args.tabId))) {
      if (!own.includes(Number(args.tabId))) throw scopeError('OUTSIDE_WORKSPACE', `Tab ${Number(args.tabId)} is not one of ${scope.profile}'s mail tabs; nothing was closed.`)
      ids = [Number(args.tabId)]
    }
    if (!ids.length) return { closed: [] }
    const result = await inner('close', 'chrome.tabs.close', { tabIds: ids })
    return attachFlow({ closed: ids }, flowOf(result))
  }
  let hosts = grantedMailHosts(scope.profile)
  if (isNonEmptyString(args.site)) {
    const wanted = requestedMailHost(args.site)
    hosts = hosts.filter(host => host === wanted)
  }
  if (!hosts.length) {
    throw mailSiteError('MAIL_SITE_NOT_GRANTED', `${scope.profile} has no site grant on a mail site Sidecar's mail tools serve (${Object.keys(MAIL_SITE_HOMES).join(', ')}); no tab was opened.`)
  }
  // Several granted mail sites: the one whose grant carries mail options (lane, account, model endpoints), else ask.
  if (hosts.length > 1) {
    const configured = hosts.filter(host => constraintsFor(scope.profile, `https://${host}/`))
    if (configured.length === 1) hosts = configured
  }
  if (hosts.length > 1) throw mailSiteError('MAIL_SITE_AMBIGUOUS', `Several mail sites are granted to ${scope.profile}; pass site, one of: ${hosts.join(', ')}.`)
  const host = hosts[0], site = `https://${host}`
  const candidates = await profileMailTabs(scope, [host])
  const existing = (await Promise.all(candidates.map(async tab => await getAgentWorkspace().isMailTab(tab, scope.profile) && tab.active ? tab : null))).find(Boolean)
  if (existing) return { tabId: existing.id, reused: true, site }
  const created = await inner('open', 'chrome.tabs.create', { url: `${site}${MAIL_SITE_HOMES[host]}` })
  const tabId = created?.tab?.id
  if (!Number.isInteger(tabId)) throw Object.assign(new Error('The mail tab could not be opened'), { code: 'MAIL_OP_FAILED', stage: 'open_tab', pageVisible: false })
  const loaded = await waitTabLoaded(tabId, message.deadlineMs)
  return attachFlow({ tabId, reused: false, site, ...(loaded ? {} : { loading: true }), ...(isNonEmptyString(created.note) ? { note: created.note } : {}) }, flowOf(created))
}

// The broker may request canonical tools, never approval/control operations.
async function dispatchBrokerCommand(message) {
  try {
    return await (MAIL_TAB_TOOL_SET.has(message?.tool) ? dispatchMailTabCommand(message) : dispatchAgentCommand(message))
  } catch (error) {
    await noteRefusal(message, error).catch(() => {})
    throw error
  }
}
async function dispatchAgentCommand(message) {
  await restoreUnresolved() // Restore all fences before any command admission.
  validateToolArgs(message.tool, message.args)
  const requestId = message.id
  if (activeAgentRequests.has(requestId)) throw Object.assign(new Error('Request already pending locally'), { code: 'LOCAL_ACTION_DUPLICATE' })
  activeAgentRequests.add(requestId)
  const commandParameters = { ...message.args, deadlineAt: message.deadlineMs }
  if (mailWindowRequests.has(message)) mailWindowParameters.add(commandParameters)
  delete commandParameters.__hermesApprovedDocumentUrl
  delete commandParameters.__hermesPolicyAuto
  delete commandParameters.__hermesPolicyTool
  delete commandParameters.__hermesSiteGrant
  delete commandParameters.__hermesQuarantineRead
  delete commandParameters.__hermesReadApproved
  delete commandParameters.__hermesGrantDestination
  delete commandParameters.__hermesTargetBinding
  delete commandParameters.__hermesExpectAccount
  delete commandParameters.__hermesLaneNavOnly
  const flow = new Set(), notes = []
  commandFlows.set(commandParameters, flow)
  commandReadNotes.set(commandParameters, notes)
  try {
    const scope = await resolveCommandScope(message)
    commandScopes.set(commandParameters, scope)
    // 0.4.2: a mail tool without tabId uses this profile's own mail tab when it has one (else the 0.4.1 default).
    if (MAIL_TOOL_SET.has(message.tool) && !Number.isFinite(Number(commandParameters.tabId))) {
      const candidates = await profileMailTabs(scope)
      const dedicated = []
      for (const tab of candidates) if (await getAgentWorkspace().isMailTab(tab, scope.profile)) dedicated.push(tab)
      const mailTab = dedicated[0] || candidates[0]
      if (mailTab) commandParameters.tabId = mailTab.id
    }
    await applyWorkspaceScope(message.tool, commandParameters, scope)
    await authorizeLocalCommand(message.tool, commandParameters, requestId)
    assertCommandDeadline(commandParameters)
    const execute = async () => {
      assertCommandDeadline(commandParameters)
      await recheckVisibility(commandParameters)
      return handleCommand(message.tool, commandParameters, requestId)
    }
    let result = await (mutatesVisibility(message.tool, commandParameters)
      ? serializeVisibility(commandParameters, execute)
      : handleCommand(message.tool, commandParameters, requestId))
    // Reads found in the result are recorded before the result leaves this worker.
    await recordCommandReads(commandParameters, notes.splice(0))
    // The create completed; only its optional eviction timed out. No further effects
    // are allowed, but return the already-created tab rather than invite a duplicate.
    if (!createdWithPendingEviction.has(commandParameters)) assertCommandDeadline(commandParameters)
    if (cancelledRequestIds.has(requestId)) throw Object.assign(new Error('Command cancelled'), { code: 'LOCAL_ACTION_CANCELLED' })
    if (message.tool === 'chrome.mail.ready') result = readyAnswerFor(result, commandParameters)
    if (MAIL_TOOL_SET.has(message.tool)) await recordMailResult(message.tool, commandParameters, 'ok')
    return attachFlow(result ?? {}, flow)
  } catch (error) {
    if (MAIL_TOOL_SET.has(message.tool)) await recordMailResult(message.tool, commandParameters, error?.code, error?.fixId).catch(() => {})
    if (error?.code === 'LOCAL_ACTION_USER_USED_TAB' && Number.isInteger(commandParameters.tabId)) {
      await tabUseState(chrome, await getTabById(commandParameters.tabId), { used: true }).catch(() => {})
    }
    if ((deliveredActions.has(commandParameters) && ['LOCAL_ACTION_USER_USED_TAB', 'LOCAL_ACTION_TAB_UNVERIFIABLE'].includes(error?.code)) ||
        (deliveredClicks.has(commandParameters) && error?.code !== 'LOCAL_ACTION_ACTION_DELIVERED')) {
      error = Object.assign(new Error('The action was delivered to the page, but its result was withheld (the tab became quarantined or unverifiable, or the command was paused, cancelled or ran out of time). Do not retry automatically; the action may already have happened.'), { code: 'LOCAL_ACTION_ACTION_DELIVERED' })
    }
    for (const effect of unresolvedVisibility.values()) if (effect.parameters === commandParameters) effect.timedOut = true
    throw attachFlow(error, flow)
  } finally {
    activeAgentRequests.delete(requestId)
    cancelledRequestIds.delete(requestId)
  }
}
// chrome.mail.ready: the page's answer plus this profile's grant options for it (lane, model endpoints, account).
function readyAnswerFor(result, parameters) {
  const constraints = grantConstraints.get(parameters)
  const out = { ...(result || {}), lane: constraints?.lane ?? 'full', localModelOnly: constraints?.localModelOnly === true }
  if (constraints?.localModelOnly) {
    out.modelEndpoints = constraints.models?.ok ? 'allowed' : 'not_allowed'
    if (!constraints.models?.ok && constraints.models?.routeKey) out.modelRouteKey = constraints.models.routeKey
    // 0.4.6: every failing route by key, host only and why (the same list a refusal carries).
    if (!constraints.models?.ok && Array.isArray(constraints.models?.failing)) out.modelRoutes = constraints.models.failing.map(({ key, reason, class: where }) => ({ key, reason, class: where }))
    if (!constraints.models?.ok && out.ready) { out.ready = false; out.reason = 'model_not_allowed' }
  }
  return out
}
async function recordMailResult(tool, parameters, code, fixId) {
  const scope = commandScopes.get(parameters)
  if (!scope) return
  const result = code === 'ok' ? 'ok' : brokerErrorCode(code)
  await getLocalActionGate().recordMail?.(tool, { site: mailSites.get(parameters) ?? '[unavailable]', result, ...(typeof fixId === 'string' ? { fixId } : {}),
    ...(await mailLogFields(tool, parameters)) }, { profile: scope.profile, caller: scope.caller, privateLog: grantConstraints.get(parameters)?.localModelOnly === true })
}
// 0.4.6: a refusal of a non-mail tool goes to the decision log with its fix (mail tools log their mail result, and
// needs_approval logs itself). 0.4.6 review: the origin comes only from the refusal itself (set at the throw site from
// the document or tab already scoped for this caller); a tab id the caller named is never looked up here, so a refused
// caller cannot make the log record another tab's origin. The gate collapses repeats of one profile, tool and code.
const loggedRefusals = new WeakSet()
async function noteRefusal(message, error) {
  if (!error || typeof error !== 'object' || loggedRefusals.has(error)) return
  loggedRefusals.add(error)
  const code = brokerError(error).code
  if (!fixIdFor(code, error.fixId) || code === 'paused') return
  if (code === 'needs_approval' || MAIL_TOOL_SET.has(message?.tool) || MAIL_TAB_TOOL_SET.has(message?.tool) && code !== 'mail_site_not_granted') return
  const site = typeof error.origin === 'string' ? safeOrigin(error.origin) : null
  const gate = getLocalActionGate()
  // The caller as the scope rules see it (a script or an "Unattended only" profile is cron), never just the frame's claim.
  const claimed = ATTENDED_CALLERS.includes(message?.caller) ? message.caller : 'cron'
  const caller = (message?.client !== undefined && message?.client !== 'agent') || gate.access.unattendedOnly(message?.profile) ? 'cron' : claimed
  await gate.recordRefusal?.(message.tool, { site: site || '[unavailable]', code, fixId: error.fixId },
    { profile: isProfileName(message?.profile) ? message.profile : undefined, caller })
}
function cancelBrokerCommands() {
  activeConnectionGeneration++
  for (const id of activeAgentRequests) cancelledRequestIds.add(id)
  localActionGate?.cancelAll()
  for (const waiter of pendingCommandWaiters.values()) waiter.cancel?.(Object.assign(new Error('Broker disconnected'), { code: 'LOCAL_ACTION_CANCELLED' }))
  pendingCommandWaiters.clear()
}
// 0.4.6 review: a disconnect also drops the refused-model-route records (the panel's "Allow" offers).
function onBrokerDisconnect() {
  cancelBrokerCommands()
  localActionGate?.access?.cancelLinkRequests?.()
  localActionGate?.access?.clearModelRoutes?.()
}
let brokerClient = null
function getBrokerClient() {
  if (!brokerClient) brokerClient = createBrokerClient({ chrome, dispatch: dispatchBrokerCommand,
    onDisconnect: onBrokerDisconnect,
    getLinks: () => getLocalActionGate().access.links(),
    // The broker can only ask; the trusted panel (or 120 s timeout = no) answers.
    onLinkRequest: (request, reply) => { const access = getLocalActionGate().access; access.ready.then(() => access.requestLink(request, reply), () => reply(false)) },
    // R27 (review F2): a different upload folder set turns that profile's "Unattended uploads" off.
    onUploadFolders: sets => { getLocalActionGate().access.setUploadFolders?.(sets)?.catch?.(() => {}) },
    onReadiness: readinessAnswer })
  return brokerClient
}
// 0.3.0 (chrome_ready): one profile's own switches and whether its cron grants cover the origins a job named.
// Reads no tab, page or URL; an unknown or unlinked profile learns only that it is not linked.
async function readinessAnswer({ profile, origins }) {
  const gate = getLocalActionGate()
  await gate.ready
  await gate.access.ready
  let paused = false
  try { gate.assertActive() } catch { paused = true }
  const linked = isProfileName(profile) && gate.access.isLinked(profile)
  const grants = linked ? gate.access.grantsFor(profile) : []
  return { linked, paused, scripts: linked && gate.access.scriptsAllowed(profile),
    grants: Object.fromEntries((origins || []).map(origin => [origin, linked && isGrantedUrl(origin + '/', grants)])),
    version: chrome.runtime?.getManifest?.()?.version }
}
function isPanelSender(sender) {
  const url = chrome.runtime.getURL('sidepanel/sidepanel.html')
  return sender?.id === chrome.runtime.id && sender.url === url && !sender.tab &&
    (sender.frameId === undefined || sender.frameId === 0) &&
    (sender.origin === undefined || sender.origin === `chrome-extension://${chrome.runtime.id}`)
}
chrome.runtime.onMessage?.addListener((message, sender, sendResponse) => {
  if (message?.type === 'sidecar:tab-user-used' && sender?.id === chrome.runtime.id && Number.isInteger(sender.tab?.id) && Number.isInteger(sender.tab?.windowId)) {
    tabUseState(chrome, sender.tab, { used: true }).then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false }))
    return true
  }
  if (!isPanelSender(sender)) return false
  if (message?.type === 'sidecar:status') {
    // storageProtection: 'trusted' | 'pending' | 'failed' (B8); 'failed' comes with state 'blocked' and the reason.
    if (storageAccessLevel !== 'pending') { sendResponse(statusReply()); return false }
    storageRestricted.then(() => sendResponse(statusReply()))
    return true
  }
  if (message?.type === 'sidecar:paired') {
    // Coalesced with the storage.onChanged refresh below: one reconnect per pairing change.
    applyPairingChange().then(() => sendResponse(statusReply()))
      .catch(() => sendResponse({ type: 'sidecar:status', state: 'offline', lastError: 'Connection failed', storageProtection: storageAccessLevel }))
    return true
  }
  return false
})
// A successful pair links the creating Hermes profile once; unpair (or a pairing that can no longer
// authenticate, e.g. a protocol-2 record marked for re-pairing) revokes all links and grants.
async function syncPairingLinks(pairing) {
  const access = getLocalActionGate().access
  if (!access) return
  if (pairingRecord(pairing).status !== 'ok') { await access.clearLinks(); return }
  if (isProfileName(pairing.profile)) await access.ensureInitialLink(pairing.profile, `${pairing.profile}|${pairing.pairedAt ?? ''}`)
}
// Pairing changes (storage.onChanged and the panel's sidecar:paired) run one at a time, links first:
// the new socket's first `links` frame can only REMOVE links on the broker (A6), so the creating
// profile must already be linked locally when it is sent.
let pairingChanges = Promise.resolve()
function applyPairingChange() {
  const run = async () => {
    if (!(await storageRestricted)) return null
    const saved = (await chrome.storage.local.get(['sidecarPairing']))?.sidecarPairing
    await getLocalActionGate().ready
    await syncPairingLinks(saved).catch(() => {})
    return getBrokerClient().refresh()
  }
  const next = pairingChanges.then(run, run)
  pairingChanges = next.catch(() => {})
  return next
}
async function initialize() {
  const protectedStorage = await storageRestricted
  await chrome.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: true })
  // B8: with storage open to content scripts nothing stored can be trusted: no links sync, no broker.
  if (!protectedStorage) return
  await cleanupMissingPendingTabUses(chrome).catch(() => {})
  chrome.tabs?.query?.({}, tabs => {
    if (chrome.runtime.lastError) return
    for (const tab of tabs || []) chrome.tabs.sendMessage(tab.id, { type: 'sidecar:worker-reconnected' }, () => { void chrome.runtime.lastError })
  })
  const saved = await chrome.storage.local.get(['sidecarPairing'])
  await getLocalActionGate().ready
  await syncPairingLinks(saved?.sidecarPairing).catch(() => {})
  await withBroker(client => client.start())
}
chrome.storage.onChanged?.addListener((changes, area) => {
  if (area !== 'local') return
  // Also covers panels whose sidecar:paired is refused by the sender check (e.g. opened as a tab).
  if (changes.sidecarPairing) applyPairingChange().catch(() => {})
})
// MV3: wake-up events must have listeners registered synchronously at worker load.
chrome.alarms?.onAlarm?.addListener(alarm => { withBroker(client => client.handleAlarm(alarm)).catch(() => {}) })
chrome.runtime.onStartup?.addListener(() => initialize().catch(() => {}))
chrome.runtime.onInstalled?.addListener(() => initialize().catch(() => {}))
if (!globalThis.__HERMES_SKIP_AUTO_INITIALIZE__) initialize().catch(() => {})
