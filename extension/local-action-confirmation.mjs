// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import { classifyAction, classifyForMode, APPROVAL_MODES, actionPreview, safeSite } from './action-policy.mjs'
import { createAccessControls, isProfileName, CALLERS, ATTENDED_CALLERS } from './src/access-controls.mjs'
import { grantCovers, isGrantedUrl } from './src/site-grants.mjs'
import { toolFlow, flowOrigin, isFlowOrigin, READ_TOOLS, WRITE_TOOLS, FLOW_CLIPBOARD, FLOW_UNKNOWN, FLOW_MORE } from './src/tool-classes.mjs'
import { fixIdFor, fixText, isFixId } from './src/refusal-fixes.mjs'
const STORAGE_KEY = 'hermesLocalControl'
// Fixed audit strings for local agent-access changes (cron-mode addendum); restored logs are validated.
const ACCESS_DECISIONS = ['link allowed', 'link denied', 'link timeout', 'link removed', 'site grant added', 'site grant removed', 'my tabs: on', 'my tabs: off', 'agent tabs: window', 'agent tabs: group', 'unattended only: on', 'unattended only: off', 'needs approval (cron)', 'scripts: on', 'scripts: off', 'unattended uploads: on', 'unattended uploads: off', 'site grant options changed', 'model endpoint allowed']
const SITE_GRANT_DECISION = /^auto-approved \((?:site grant|unattended upload): [A-Za-z0-9][A-Za-z0-9_.-]{0,63}\)$/
// 0.4.0: the outcome of a mail operation (a fixed result code, never content).
const MAIL_RESULT_DECISION = /^mail result: [a-z_]{1,40}$/
// 0.4.6: a refusal of a non-mail tool (its fixed broker code); the entry also carries the fix's id.
const REFUSAL_DECISION = /^refused: [a-z_]{1,40}$/
// 0.4.6 review: repeats of one refusal (same profile, tool and code) collapse into one entry with a count, and one
// profile keeps at most REFUSALS_PER_PROFILE refusal entries, so no caller can push other entries out of the log.
const REFUSALS_PER_PROFILE = 20
const REFUSALS_TOTAL = 100   // half of the routine ring (LOG_LIMIT)
const MAX_COUNT = 1000000
const isCount = value => Number.isSafeInteger(value) && value > 1 && value <= MAX_COUNT
// 0.4.6 review: the host[:port] of an endpoint allowed from the panel (audit only; validated on write and restore).
const ENDPOINT_HOST = /^(?:[a-z0-9_-]{1,63}\.){0,126}[a-z0-9_-]{1,63}(?::\d{1,5})?$|^\[[0-9a-f:.]{2,45}\](?::\d{1,5})?$/
const isEndpointHost = value => typeof value === 'string' && value.length <= 300 && ENDPOINT_HOST.test(value)
const MAIL_OPS = /^(?:ready|list|search|open|draftNew|draftReply|draftUpdate|draftSave|draftAttach|draftReadback)$/
const MSG_ID_HASH = /^[0-9a-f]{16}$/
// 0.2.0: the decision log records an upload's file name (never its folder) and size.
const logFile = file => (file && typeof file.name === 'string' && file.name && Number.isSafeInteger(file.size) && file.size >= 0
  ? { name: file.name.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}/\\]/gu, '_').slice(0, 255), size: file.size } : null)
const LOG_LIMIT = 200
// SECURITY-DECISIONS-R2 G8: decisions a person made (approvals, denials, Pause/Resume, mode and access
// changes) live in their own ring of LOG_LIMIT that routine entries (auto-approvals, cron needs-approval,
// timeouts and cancellations a caller can trigger) can never evict.
const PROTECTED_DECISIONS = new Set(['approve', 'deny', 'pause', 'resume', 'mode: everything', 'mode: risky', 'mode: yolo', 'mode: risky (migration)',
  'link allowed', 'link denied', 'link removed', 'site grant added', 'site grant removed', 'my tabs: on', 'my tabs: off', 'agent tabs: window', 'agent tabs: group',
  'unattended only: on', 'unattended only: off', 'scripts: on', 'scripts: off', 'unattended uploads: on', 'unattended uploads: off', 'model endpoint allowed',
  // 0.4.6 review: a grant's lane and mail options are a setting the person changed, like the switches above.
  'site grant options changed'])
export const isProtectedDecision = decision => PROTECTED_DECISIONS.has(decision)
const fail = (code, message = code) => Object.assign(new Error(message), { code })
const NAVIGATION_TOOLS = ['chrome.navigate', 'chrome.tabs.create']
const isWeb = raw => { try { return ['http:', 'https:'].includes(new URL(raw).protocol) } catch { return false } }
const flowSite = destination => ([FLOW_CLIPBOARD, FLOW_UNKNOWN].includes(destination) ? destination : safeSite(destination))

// SECURITY-DECISIONS-R1 B4: for caller=cron these tools run only where the target document's current
// origin is granted to the profile (grants define where a cron may operate at all). Navigation also
// needs a granted destination. Lists (tabs/windows) and closing own tabs are workspace-scoped instead.
export const CRON_SANDBOX_TOOLS = Object.freeze(['chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.findElement', 'chrome.waitForSelector',
  'chrome.clickByText', 'chrome.typeIntoField', 'chrome.click', 'chrome.clickAt', 'chrome.type', 'chrome.keypress', 'chrome.selection.get', 'chrome.selection.set',
  'chrome.clipboard.readText', 'chrome.clipboard.writeText', 'chrome.clipboard.pasteText', 'chrome.uploadFile', 'chrome.visual.cursor.move',
  'chrome.visual.highlightElement', 'chrome.visual.highlightRect', 'chrome.visual.clear', 'chrome.screenshot', 'chrome.frames.list',
  'chrome.tabs.reload', 'chrome.tabs.activate', 'chrome.navigate', 'chrome.tabs.create'])
// B3 / R2 G1: read and write sides come from the one table in src/tool-classes.mjs (derived names kept).
export const CONTENT_READ_TOOLS = READ_TOOLS
export const DATA_WRITE_TOOLS = WRITE_TOOLS
export const DOWNLOAD_TOOLS = Object.freeze(['chrome.downloads.list', 'chrome.downloads.wait', 'chrome.downloads.cancel', 'chrome.downloads.open'])

// B3: origins read per Hermes session, in chrome.storage.session (survives worker restarts, cleared with
// the browser session). Origins only, never paths. R2 G3: a sliding 24 h window (refreshed on every read);
// the broker keeps the authoritative set per (profile, session) and sends it with every command
// (`reads`), which is unioned here. If session storage cannot be read at start, every session is treated
// as having read "[unknown]"; if a write fails, that session fails closed the same way (in-memory copy kept).
export const DATA_FLOW_KEY = 'sidecarDataFlow'
export const DATA_FLOW_TTL_MS = 24 * 3600 * 1000
// Re-review N8: the second-confirmation challenge for a remote model endpoint goes to the trusted panel only.
function endpointChallenge(error) {
  if (error?.code !== 'LOCAL_ENDPOINT_CONFIRM_REQUIRED' || typeof error.confirmToken !== 'string') return {}
  const { profile, origin, endpoint, host, confirmToken } = error
  return { profile, origin, endpoint, host, confirmToken }
}

export function createDataFlowGuard(chrome, { now = () => Date.now(), ttlMs = DATA_FLOW_TTL_MS, maxSessions = 500, maxOrigins = 64 } = {}) {
  const area = chrome.storage?.session
  const sessions = new Map()
  let persistence = Promise.resolve(), loadFailed = false
  const isOrigin = value => isFlowOrigin(value)
  const ready = Promise.resolve().then(() => {
    if (typeof area?.get !== 'function' || typeof area?.set !== 'function') throw new Error('storage.session unavailable')
    return area.get([DATA_FLOW_KEY])
  }).then(result => {
    const saved = result?.[DATA_FLOW_KEY]
    for (const [key, entry] of Object.entries(saved && typeof saved === 'object' ? saved : {})) {
      if (!entry || !Number.isFinite(entry.created) || !Array.isArray(entry.read)) continue
      const sinks = {}
      for (const [sink, origins] of Object.entries(entry.sinks && typeof entry.sinks === 'object' ? entry.sinks : {})) if (isOrigin(sink) && Array.isArray(origins)) sinks[sink] = origins.filter(isOrigin)
      sessions.set(key, { created: entry.created, read: entry.read.filter(isOrigin).slice(0, maxOrigins), overflow: entry.overflow === true, unknown: entry.unknown === true, sinks })
    }
  }).catch(() => { loadFailed = true })
  function entry(key, create) {
    let current = sessions.get(key)
    if (current && now() - current.created > ttlMs) { sessions.delete(key); current = null }
    if (!current && create) {
      current = { created: now(), read: [], overflow: false, unknown: false, sinks: {} }
      sessions.set(key, current)
      while (sessions.size > maxSessions) sessions.delete(sessions.keys().next().value)
    }
    return current
  }
  function save(key) {
    const snapshot = JSON.parse(JSON.stringify(Object.fromEntries(sessions)))
    const write = persistence.then(() => area.set({ [DATA_FLOW_KEY]: snapshot }))
    // Fail closed for that session: it now also counts as having read an unknown origin.
    persistence = write.then(() => true, () => { const current = sessions.get(key); if (current) current.unknown = true; return false })
    return persistence
  }
  // Records origins (or pseudo-origins) read in a session; returns the origins it recorded.
  async function recordReads(key, urls = []) {
    await ready
    if (typeof key !== 'string') return []
    const origins = [...new Set(urls.map(flowOrigin))]
    if (!origins.length) return []
    const current = entry(key, true)
    current.created = now() // sliding window
    for (const origin of origins) {
      if (current.read.includes(origin)) continue
      if (current.read.length >= maxOrigins) current.overflow = true
      else current.read.push(origin)
    }
    if (loadFailed) current.unknown = true
    await save(key)
    return origins
  }
  const recordRead = (key, url) => recordReads(key, [url])
  // Origins whose content this session holds (locally, or per the broker's `extra` set) and that were not
  // yet approved to flow to the destination.
  async function sources(key, destinationUrl, extra = []) {
    await ready
    const current = typeof key === 'string' ? entry(key, false) : null
    const read = new Set([...(current?.read || []), ...(Array.isArray(extra) ? extra.filter(isOrigin) : [])])
    if (current?.overflow) read.add(FLOW_MORE)
    if (loadFailed || current?.unknown) read.add(FLOW_UNKNOWN)
    const destination = flowOrigin(destinationUrl), approved = current?.sinks[destination] || []
    return [...read].filter(origin => origin !== destination && !approved.includes(origin))
  }
  async function approveSink(key, destinationUrl, origins) {
    await ready
    const current = typeof key === 'string' ? entry(key, true) : null
    if (!current) return
    const destination = flowOrigin(destinationUrl)
    current.sinks[destination] = [...new Set([...(current.sinks[destination] || []), ...origins])].slice(0, 2 * maxOrigins + 4)
    await save(key)
  }
  const degraded = () => loadFailed || [...sessions.values()].some(current => current.unknown)
  return { ready, recordRead, recordReads, sources, approveSink, origin: flowOrigin, degraded }
}

export function createLocalActionGate(chrome, { timeoutMs = 60000, access = createAccessControls(chrome), flow = createDataFlowGuard(chrome) } = {}) {
  let paused = false, log = [], logDropped = 0, storageFailed = false, sequence = 0, transitioning = false
  let controlTransition = Promise.resolve(), transitionSequence = 0
  let mode = 'risky', previousMode = 'risky', yoloConfirmed = false, modeTransitions = 0, modeEpoch = 0
  // B7: policy generations. modeEpoch moves on mode change and Pause; accessEpoch on any reduction for every
  // profile (unpair); profileEpochs on a reduction for one profile (unlink, grant removal, my-tabs off).
  let accessEpoch = 0
  const profileEpochs = new Map()
  const pending = new Map(), ports = new Set(), validatingPorts = new WeakSet()
  let persistence = Promise.resolve()
  // Trust only browser-supplied runtime.connect MessageSender metadata. Real
  // Chrome non-tab side panels omit documentId/frameId (155, observed on Windows).
  // The manifest panel path has no query/hash; none are accepted here.
  const panelUrl = chrome.runtime.getURL('sidepanel/sidepanel.html')
  const trusted = sender => !!sender && sender.id === chrome.runtime.id &&
    sender.url === panelUrl && !sender.tab &&
    (sender.frameId === undefined || sender.frameId === 0) &&
    (sender.origin === undefined || sender.origin === panelUrl.slice(0, -'/sidepanel/sidepanel.html'.length))
  const assertConnected = active => { if (!active()) throw fail('LOCAL_CONTROL_FORBIDDEN', 'The local control port is closed') }
  async function assertLocal(sender) {
    if (!trusted(sender)) throw fail('LOCAL_CONTROL_FORBIDDEN', 'Only the local side panel can decide or change browser control')
    // getContexts is supplementary: Chrome sometimes omits SIDE_PANEL entirely.
    // Do not filter by documentIds: actual panel senders can omit documentId.
    let contexts = []
    try { contexts = await chrome.runtime.getContexts?.({}) || [] } catch { /* Sender + live port remain the trust basis. */ }
    const panels = contexts.filter(context => context.contextType === 'SIDE_PANEL')
    const sameDocument = context => !sender.documentId || context.documentId === sender.documentId
    if (panels.length && !panels.some(context => sameDocument(context) &&
        context.documentUrl === panelUrl && context.tabId === -1 &&
        (context.frameId === 0 || context.frameId === -1))) throw fail('LOCAL_CONTROL_FORBIDDEN', 'The local side panel context does not match')
    // An explicit contradictory document remains forbidden even if no panels are listed.
    if (sender.documentId && contexts.some(context => context.documentId === sender.documentId && context.contextType !== 'SIDE_PANEL'))
      throw fail('LOCAL_CONTROL_FORBIDDEN', 'The local control document is not a side panel')
  }
  let notificationsSuppressed = 0, decisionsDropped = 0
  const view = () => ({ type: 'local-control-state', mode, previousMode, yoloConfirmed, modeChanging: modeTransitions > 0, paused: paused || transitioning, storageFailed, pending: [...pending.values()].map(p => p.preview), log: log.map(withFix), logDropped, decisionsDropped, notificationsSuppressed, dataFlowDegraded: flow.degraded?.() === true, access: access.view() })
  // 0.4.6: a refusal's fix sentence, rebuilt from its id with the entry's own profile and site (nothing else).
  function withFix(entry) {
    return isFixId(entry.fixId) ? { ...entry, fix: fixText(entry.fixId, { profile: entry.profile, site: entry.site }) } : { ...entry }
  }
  function publish() {
    for (const port of ports) { try { port.postMessage(view()) } catch { ports.delete(port) } }
    const text = paused || transitioning ? 'STOP' : mode === 'yolo' ? 'YOLO' : pending.size ? 'ASK' : ''
    chrome.action?.setBadgeText({ text })?.catch?.(() => {})
    chrome.action?.setBadgeBackgroundColor({ color: paused ? '#ad2727' : '#875600' })?.catch?.(() => {})
  }
  // B10 / R2 G8: one chronological list, two rings. Routine entries keep the newest LOG_LIMIT (evicted ones
  // are counted in logDropped); decisions a person made keep their own newest LOG_LIMIT (decisionsDropped),
  // so no number of routine entries can push an approval, denial or setting change out.
  function capLog() {
    for (const [protectedRing, limit] of [[false, LOG_LIMIT], [true, LOG_LIMIT]]) {
      let count = log.filter(e => isProtectedDecision(e.decision) === protectedRing).length
      while (count > limit) {
        log.splice(log.findIndex(e => isProtectedDecision(e.decision) === protectedRing), 1)
        count--
        if (protectedRing) decisionsDropped++
        else logDropped++
      }
    }
  }
  function pushLog(entry) {
    log.push(entry)
    capLog()
  }
  function persist(nextPaused = paused, controls = {}) {
    // Serialize writes; a failed audit latches closed and prevents later stale writes.
    const snapshot = { paused: nextPaused, log: log.slice(), logDropped, decisionsDropped, approvalVersion: 1, mode, previousMode, yoloConfirmed, ...controls }
    const write = persistence.then(() => {
      if (storageFailed) throw fail('LOCAL_AUDIT_UNAVAILABLE')
      return chrome.storage.local.set({ [STORAGE_KEY]: snapshot })
    }).catch(error => { storageFailed = true; paused = true; publish(); throw error })
    persistence = write.catch(() => {})
    return write
  }
  async function record(tool, target, decision, context = {}) {
    // 0.4.0 (Task 3.2): on a localModelOnly grant the entry keeps only time, profile, caller, tool, operation, origin,
    // message-id hash and decision/result: no tab ids, target lists, navigation sources or file names.
    const privateLog = context.privateLog === true
    const entry = privateLog ? { time: new Date().toISOString(), tool, site: target?.site || '[unavailable]', decision, private: true }
      : { time: new Date().toISOString(), tool, tabId: target?.tabId ?? null, site: target?.site || '[unavailable]', targets: target?.targets || [], decision }
    if (!privateLog && typeof target?.source === 'string') entry.source = target.source
    if (!privateLog && logFile(target?.file)) entry.file = logFile(target.file)
    if (typeof context.op === 'string' && MAIL_OPS.test(context.op)) entry.op = context.op
    if (typeof context.msgIdHash === 'string' && MSG_ID_HASH.test(context.msgIdHash)) entry.msgIdHash = context.msgIdHash
    if (isProfileName(context.profile)) entry.profile = context.profile
    if (CALLERS.includes(context.caller)) entry.caller = context.caller
    if (isFixId(context.fixId)) entry.fixId = context.fixId
    if (isEndpointHost(target?.endpointHost)) entry.endpointHost = target.endpointHost
    if (isCount(target?.count)) entry.count = target.count
    pushLog(entry)
    try { await persist() } catch { storageFailed = true; paused = true; publish(); throw fail('LOCAL_AUDIT_UNAVAILABLE', 'Local decision log unavailable; browser control paused') }
    publish()
  }
  const ready = chrome.storage.local.get([STORAGE_KEY]).then(async result => {
    const saved = result?.[STORAGE_KEY]
    paused = saved?.paused === true
    const migrated = saved?.approvalVersion !== 1 || !APPROVAL_MODES.includes(saved?.mode)
    mode = migrated ? 'risky' : saved.mode
    previousMode = ['everything', 'risky'].includes(saved?.previousMode) ? saved.previousMode : 'risky'
    yoloConfirmed = !migrated && saved?.yoloConfirmed === true
    if (mode === 'yolo' && !yoloConfirmed) mode = 'risky'
    // B11: page scripts are enabled only through the trusted port (stored with the other local controls).
    logDropped = Number.isSafeInteger(saved?.logDropped) && saved.logDropped > 0 ? saved.logDropped : 0
    decisionsDropped = Number.isSafeInteger(saved?.decisionsDropped) && saved.decisionsDropped > 0 ? saved.decisionsDropped : 0
    // Logs are extension-owned, never caller payloads. Still validate on restoration.
    const decisions = new Set(['approve', 'deny', 'timeout', 'cancel', 'paused', 'pause', 'resume', 'auto-approved (YOLO)', 'auto-approved (policy)', 'mode: everything', 'mode: risky', 'mode: yolo', 'mode: risky (migration)'])
    for (const decision of ACCESS_DECISIONS) decisions.add(decision)
    log = Array.isArray(saved?.log) ? saved.log.filter(e => e && (decisions.has(e.decision) || SITE_GRANT_DECISION.test(e.decision) || MAIL_RESULT_DECISION.test(e.decision) || REFUSAL_DECISION.test(e.decision)) && typeof e.tool === 'string' && (classifyAction(e.tool) !== 'DENY' || e.tool === 'local.control')).slice(-2 * LOG_LIMIT).map(e => e.private === true ? ({
      time: typeof e.time === 'string' ? e.time : '', tool: e.tool, site: e.site || '[unavailable]', decision: e.decision, private: true,
      ...(typeof e.op === 'string' && MAIL_OPS.test(e.op) ? { op: e.op } : {}), ...(typeof e.msgIdHash === 'string' && MSG_ID_HASH.test(e.msgIdHash) ? { msgIdHash: e.msgIdHash } : {}),
      ...(isProfileName(e.profile) ? { profile: e.profile } : {}), ...(CALLERS.includes(e.caller) ? { caller: e.caller } : {}), ...(isFixId(e.fixId) ? { fixId: e.fixId } : {}),
      ...(isCount(e.count) ? { count: e.count } : {})
    }) : ({
      time: typeof e.time === 'string' ? e.time : '', tool: e.tool, tabId: Number.isFinite(e.tabId) ? e.tabId : null,
      site: e.site || '[unavailable]', targets: Array.isArray(e.targets) ? e.targets : [], decision: e.decision,
      ...(typeof e.op === 'string' && MAIL_OPS.test(e.op) ? { op: e.op } : {}), ...(typeof e.msgIdHash === 'string' && MSG_ID_HASH.test(e.msgIdHash) ? { msgIdHash: e.msgIdHash } : {}),
      ...(typeof e.source === 'string' && e.source.length <= 300 ? { source: e.source } : {}),
      ...(isProfileName(e.profile) ? { profile: e.profile } : {}), ...(CALLERS.includes(e.caller) ? { caller: e.caller } : {}),
      ...(logFile(e.file) ? { file: logFile(e.file) } : {}), ...(isFixId(e.fixId) ? { fixId: e.fixId } : {}),
      ...(isEndpointHost(e.endpointHost) ? { endpointHost: e.endpointHost } : {}), ...(isCount(e.count) ? { count: e.count } : {})
    })) : []
    capLog()
    if (migrated) await record('local.control', {}, 'mode: risky (migration)')
    publish()
  }).catch(() => { paused = true; storageFailed = true; publish() })
  function assertActive() { if (paused || storageFailed || transitioning || modeTransitions) throw fail('AGENT_CONTROL_PAUSED', 'Agent control of this browser is paused locally') }
  // Opaque authorization token: the policy generation an authorization was issued under.
  function generation(profile) {
    const name = isProfileName(profile) ? profile : null
    return Object.freeze({ mode: modeEpoch, access: accessEpoch, profile: name, profileEpoch: name ? profileEpochs.get(name) || 0 : 0 })
  }
  function isCurrent(token) {
    if (!token || typeof token !== 'object') return false
    const current = generation(token.profile)
    return token.mode === current.mode && token.access === current.access && token.profileEpoch === current.profileEpoch
  }
  function assertAuthorization(token) {
    assertActive()
    if (!isCurrent(token)) throw fail('LOCAL_ACTION_CANCELLED', 'Approval policy or agent access changed before dispatch')
  }
  function revoke(profile) {
    if (isProfileName(profile)) profileEpochs.set(profile, (profileEpochs.get(profile) || 0) + 1)
    else accessEpoch++
    // Held approval cards of that profile (or all) are cancelled, not left to be approved later.
    for (const [id, p] of pending) if (!isProfileName(profile) || p.preview.profile === profile) settle(id, 'cancel', 'LOCAL_ACTION_CANCELLED').catch(() => {})
  }
  async function settle(id, decision, code, active = () => true) {
    const p = pending.get(id)
    if (!p) throw fail('LOCAL_APPROVAL_STALE', 'This request expired or has already been decided')
    // Remove synchronously: cannot race a second approval/timeout/pause.
    pending.delete(id); clearTimeout(p.timer)
    chrome.notifications?.clear(id)?.catch?.(() => {})
    publish()
    try {
      await record(p.preview.tool, p.logTarget, decision, p.who)
      if (decision === 'approve') {
        assertConnected(active)
        assertActive()
        if (Date.now() >= p.expiresAt) throw fail('LOCAL_APPROVAL_TIMEOUT', 'Local approval expired; action not performed')
        assertAuthorization(p.epoch)
        // B3: the user let data from these origins flow to this destination in this session.
        if (p.flow) for (const item of p.flow.items) await flow.approveSink(p.flow.session, item.destination, item.sources)
        p.resolve({ epoch: p.epoch, autoPolicy: false })
      } else p.reject(fail(code || 'LOCAL_ACTION_DENIED', `Local action ${decision}; action not performed`))
    } catch (error) { p.reject(error) }
  }
  // Decision-log target: navigation is named by its destination origin, with the tab's origin as source.
  function logTarget(tool, parameters, target) {
    const preview = actionPreview(tool, parameters, target)
    if (!NAVIGATION_TOOLS.includes(tool) || typeof parameters.url !== 'string') return preview
    return { ...preview, site: safeSite(parameters.url), ...(preview.site !== '[unavailable]' ? { source: preview.site } : {}) }
  }
  const shortSite = site => (site.length > 80 ? `${site.slice(0, 79)}…` : site)
  // Nobody is there to answer a cron prompt: fail fast, log, notify (rate-limited), no side effects.
  async function needsApproval(tool, parameters = {}, target = {}, context = {}, { where, hint, code = 'LOCAL_ACTION_NEEDS_APPROVAL', fixId } = {}) {
    const profile = isProfileName(context.profile) ? context.profile : null
    const who = { ...context, profile, caller: 'cron' }
    const entry = { ...logTarget(tool, parameters, target), ...(['chrome.uploadFile', 'chrome.mail.draftAttach'].includes(tool) && logFile(context.upload) ? { file: logFile(context.upload) } : {}) }
    const site = where || entry.site
    // 0.4.6: the fix this refusal names (the panel log and the model see the same one); the code stays the same.
    const fix = code === 'LOCAL_ACTION_USER_WINDOW_CLOSE' ? 'run_attended' : fixIdFor('needs_approval', fixId)
    await record(tool, { ...entry, site }, 'needs approval (cron)', { ...who, fixId: fix })
    notifyCron(profile, tool, site)
    throw Object.assign(fail(code, `Approval needed for ${tool} on ${shortSite(site)}. ${hint || `Add a site grant for ${profile} in Sidecar Settings, or run this from chat.`}`),
      { action: tool, fixId: fix, ...(/^https?:\/\/[^/?#\s]+$/.test(site) ? { origin: site } : {}) })
  }
  // Default write destinations by kind when the worker did not compute them (gate-level callers).
  function flowDestinationsFor(writes, parameters, target) {
    const out = []
    for (const kind of writes) {
      if (kind === 'navigation') { if (typeof parameters.url === 'string') out.push(parameters.url) }
      else if (kind === 'document' || kind === 'tab') out.push(target.url)
      else if (kind === 'closed') out.push(...(Array.isArray(target.tabs) && target.tabs.length ? target.tabs.map(tab => tab?.url) : [target.url]))
      else if (kind === 'clipboard') out.push(FLOW_CLIPBOARD)
      // R3 E2: without the worker's view of the window, the page losing visibility is unknown (fail closed).
      else if (kind === 'visibility') out.push(target.url, FLOW_UNKNOWN)
      else out.push(FLOW_UNKNOWN)
    }
    return [...new Set(out)]
  }
  // B4: the first URL a cron command would read or act on that is not granted, else null.
  function cronOutsideGrants(tool, parameters, target, grants) {
    if (!CRON_SANDBOX_TOOLS.includes(tool)) return null
    const urls = []
    if (NAVIGATION_TOOLS.includes(tool)) {
      if (tool === 'chrome.tabs.create' && typeof parameters.url !== 'string') return null // blank tab
      urls.push(parameters.url)
      if (tool === 'chrome.navigate' && Number.isFinite(Number(parameters.tabId)) && isWeb(target.url)) urls.push(target.url)
    } else urls.push(target.url)
    const outside = urls.find(url => !(typeof url === 'string' && isWeb(url) && isGrantedUrl(url, grants)))
    return outside === undefined ? null : safeSite(outside)
  }
  // context = { profile, caller, session, generation } from the authenticated broker command frame (never tool args).
  async function authorize(tool, parameters = {}, target = {}, requestId, context = {}) {
    await ready
    await access.ready
    assertActive()
    const profile = isProfileName(context.profile) ? context.profile : null
    // R4 X4: a profile's command is attended only for the exact callers chat/panel/cli; anything else is cron.
    const caller = ATTENDED_CALLERS.includes(context.caller) ? context.caller : (profile ? 'cron' : undefined)
    const who = { profile, caller, ...(context.privateLog === true ? { privateLog: true } : {}), ...(typeof context.op === 'string' ? { op: context.op } : {}), ...(typeof context.msgIdHash === 'string' ? { msgIdHash: context.msgIdHash } : {}) }
    // Bound to the generation captured when the command's scope was resolved (B7).
    const epoch = context.generation && context.generation.profile === profile ? context.generation : generation(profile)
    assertAuthorization(epoch)
    let risk = classifyForMode(tool, mode, parameters, target)
    if (tool === 'chrome.mail.draftAttach') risk = 'ALWAYS_CONFIRM' // Upload approval is independent of YOLO/site grants.
    if (risk === 'DENY') throw fail('LOCAL_ACTION_UNCLASSIFIED', 'Unclassified browser tool is blocked locally')
    if (Number.isFinite(parameters.deadlineAt) && parameters.deadlineAt <= Date.now()) throw fail('LOCAL_APPROVAL_TIMEOUT')
    const grants = profile ? access.grantsFor(profile) : []
    if (target.closesUserWindow && caller === 'cron') return needsApproval(tool, parameters, target, who, { code: 'LOCAL_ACTION_USER_WINDOW_CLOSE', hint: 'This would close a user window. Cron cannot close a user window; use an attended chat instead.' })
    if (caller === 'cron') {
      // B4 (all modes): grants are where a cron may operate at all.
      const outside = cronOutsideGrants(tool, parameters, target, grants)
      if (outside) return needsApproval(tool, parameters, target, who, { where: outside, hint: `${outside} is not one of ${profile}'s granted sites; cron jobs only read or act on granted sites. Add a site grant in Sidecar Settings, or run this from chat.` })
    }
    // B3 / R2 G1, G3: data read in this session (locally or per the broker's `reads`) from other origins
    // flowing to an ungranted destination asks. Every tool with a write side in the table counts.
    let dataFlow = null
    const writes = toolFlow(tool, parameters).writes
    if (mode !== 'yolo' && typeof context.session === 'string' && writes.length) {
      const destinations = Array.isArray(target.flowDestinations) ? target.flowDestinations : flowDestinationsFor(writes, parameters, target)
      const items = []
      for (const destination of destinations) {
        if (typeof destination === 'string' && isWeb(destination) && isGrantedUrl(destination, grants)) continue
        const sources = await flow.sources(context.session, destination, context.reads)
        if (sources.length) items.push({ destination, sources })
      }
      if (items.length) { dataFlow = { session: context.session, items }; risk = 'ALWAYS_CONFIRM' }
    }
    if (target.userActivationRisk || target.userReadRisk) risk = 'ALWAYS_CONFIRM' // R13: YOLO and site grants never skip this card.
    if (mode !== 'yolo' && (target.closesUserWindow || target.unknownReveal)) risk = 'ALWAYS_CONFIRM'
    // Closing the profile's own agent tabs is routine hygiene (target.workspaceOwned is computed locally),
    // unless closing reveals or hides a page that data would flow to (R3 E2): then the data-flow card stands.
    if (risk === 'ALWAYS_CONFIRM' && !dataFlow && tool === 'chrome.tabs.close' && target.workspaceOwned === true && !target.unknownReveal && !target.closesUserWindow && !target.userActivationRisk && !target.userReadRisk) risk = 'LOW_RISK'
    if (risk === 'LOW_RISK') {
      await record(tool, logTarget(tool, parameters, target), mode === 'yolo' ? 'auto-approved (YOLO)' : 'auto-approved (policy)', who)
      assertAuthorization(epoch)
      return { autoPolicy: mode === 'risky', epoch }
    }
    // 0.2.0 unattended uploads: a cron (agent or script) upload of a file the broker read from the profile's
    // approved folder (context.upload, from the authenticated frame), into the profile's own agent tab
    // (target.uploadWorkspaceTab, computed locally) on a granted site, runs without a card only while the
    // user's per-profile switch is on. Everything else keeps the always-ask/refuse rules.
    if (caller === 'cron' && ['chrome.uploadFile', 'chrome.mail.draftAttach'].includes(tool) && profile && logFile(context.upload) && access.unattendedUploads(profile, context.upload.folders)
        && target.uploadWorkspaceTab === true && !dataFlow && !target.unknownReveal && !target.closesUserWindow && !target.userActivationRisk
        && !target.userReadRisk && typeof target.url === 'string' && isWeb(target.url) && isGrantedUrl(target.url, grants)) {
      await record(tool, { ...logTarget(tool, parameters, target), file: logFile(context.upload) }, `auto-approved (unattended upload: ${profile})`, who)
      assertAuthorization(epoch)
      return { autoPolicy: false, unattendedUpload: true, epoch }
    }
    // Per-profile site grants (set only in the trusted panel). Pause was checked above.
    // Download opens reach here even in YOLO; grantCovers always excludes them.
    if (profile && !dataFlow && !target.unknownReveal && !target.closesUserWindow && !target.userActivationRisk && !target.userReadRisk && grantCovers(tool, parameters, target, grants)) {
      await record(tool, logTarget(tool, parameters, target), `auto-approved (site grant: ${profile})`, who)
      assertAuthorization(epoch)
      return { autoPolicy: false, siteGrant: true, epoch }
    }
    if (caller === 'cron') {
      if (tool === 'chrome.downloads.open') return needsApproval(tool, parameters, target, who, { fixId: 'run_attended', hint: 'Opening a downloaded file needs approval for this file in the Sidecar panel, even in YOLO. Run this from an attended chat; site grants cannot approve OS handlers.' })
      // Navigation is named by its destination origin; everything else by the target page origin.
      const where = dataFlow ? flowSite(dataFlow.items[0].destination) : undefined
      // 0.4.6: an unattended upload that only the person's "Allow unattended uploads" switch would have let through
      // (every other condition of the switch's path above holds) says so. Nothing else changes: it is still refused.
      const uploadSwitchOff = !dataFlow && ['chrome.uploadFile', 'chrome.mail.draftAttach'].includes(tool) && profile && logFile(context.upload)
        && !access.unattendedUploads(profile, context.upload.folders) && target.uploadWorkspaceTab === true && !target.unknownReveal && !target.closesUserWindow
        && !target.userActivationRisk && !target.userReadRisk && typeof target.url === 'string' && isWeb(target.url) && isGrantedUrl(target.url, grants)
      return needsApproval(tool, parameters, target, { ...who, upload: context.upload }, dataFlow ? { where, hint: `This cron run read other sites first; ${where} is not granted to ${profile}.` }
        : uploadSwitchOff ? { fixId: 'allow_unattended_uploads', hint: `No one is available to approve this upload: turn on 'Allow unattended uploads' for ${profile} in Sidecar settings > Hermes profiles and cron jobs.` } : {})
    }
    if (pending.size >= 10) throw fail('LOCAL_APPROVAL_QUEUE_FULL', 'Too many local approvals pending')
    const expiresAt = Math.min(Date.now() + timeoutMs, Number.isFinite(parameters.deadlineAt) ? parameters.deadlineAt : Infinity)
    if (expiresAt <= Date.now()) throw fail('LOCAL_APPROVAL_TIMEOUT', 'Command expired before local approval')
    const id = `local-action-${Date.now()}-${++sequence}` // Local ID is NOT an authentication token.
    const preview = { ...actionPreview(tool, parameters, target), id, expiresAt, ...(profile ? { profile, caller } : {}),
      ...(dataFlow ? { dataFlow: { from: [...new Set(dataFlow.items.flatMap(item => item.sources))], to: [...new Set(dataFlow.items.map(item => flowSite(item.destination)))].join(', ') } } : {}) }
    const result = new Promise((resolve, reject) => {
      const timer = setTimeout(() => { settle(id, 'timeout', 'LOCAL_APPROVAL_TIMEOUT').catch(() => {}) }, expiresAt - Date.now())
      pending.set(id, { preview, logTarget: logTarget(tool, parameters, target), who, requestId, resolve, reject, timer, expiresAt, epoch, flow: dataFlow })
    })
    publish()
    if (!ports.size) notifyPending(id)
    return result
  }
  function notifyPending(id) {
    const p = pending.get(id)
    if (!p || p.notified) return
    p.notified = true
    // Notification never approves; it only directs the buyer to the trusted panel.
    chrome.notifications?.create(id, {
      type: 'basic', iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
      title: 'Browser action needs your approval',
      message: `${p.preview.tool} on ${shortSite(p.preview.site)}. Open the Sidecar side panel to Approve once or Deny. Timeout denies.`,
      priority: 2, requireInteraction: true
    })?.catch?.(() => {})
  }
  // B10: per profile at most 3 cron notifications per 10 minutes, then one summary without host names.
  const CRON_NOTICE_WINDOW_MS = 600000, CRON_NOTICES_PER_WINDOW = 3
  const cronNotified = new Map(), cronBudget = new Map()
  let noticeSequence = 0
  function notifyCron(profile, tool, site) {
    // No page content: profile name, canonical tool name and sanitized (punycode) origin only.
    const key = `${profile}|${tool}|${site}`
    if (Date.now() - (cronNotified.get(key) || 0) < 60000) return
    cronNotified.set(key, Date.now())
    if (cronNotified.size > 100) cronNotified.delete(cronNotified.keys().next().value)
    let budget = cronBudget.get(profile)
    if (!budget || Date.now() - budget.start >= CRON_NOTICE_WINDOW_MS) { budget = { start: Date.now(), sent: 0, summarized: false }; cronBudget.set(profile, budget) }
    if (cronBudget.size > 100) cronBudget.delete(cronBudget.keys().next().value)
    let message
    if (budget.sent < CRON_NOTICES_PER_WINDOW) { budget.sent++; message = `${profile}'s cron needed approval for ${tool} on ${shortSite(site)}` }
    else {
      notificationsSuppressed++; publish()
      if (budget.summarized) return
      budget.summarized = true
      message = `${profile}'s cron needed more approvals. Open Sidecar's decision log for details.`
    }
    chrome.notifications?.create(`sidecar-cron-${Date.now()}-${++noticeSequence}`, {
      type: 'basic', iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
      title: 'Sidecar: cron job needed approval',
      message,
      priority: 1
    })?.catch?.(() => {})
  }
  function notifyLink(request) {
    chrome.notifications?.create(`sidecar-link-${request.id}`, {
      type: 'basic', iconUrl: chrome.runtime.getURL('icons/icon-128.png'),
      title: 'Hermes profile wants to use this Chrome',
      message: `Hermes profile ${request.profile} wants to use this Chrome. Open the Sidecar side panel to Allow or Deny. No answer in 2 minutes = not linked.`,
      priority: 2, requireInteraction: true
    })?.catch?.(() => {})
  }
  access.onChange((kind, detail) => {
    if (kind === 'revoke') { revoke(detail?.profile); return }
    if (kind === 'link-request' && detail?.expiresAt && !ports.size) notifyLink(detail)
    if (kind === 'link-request' && detail?.resolved) chrome.notifications?.clear(`sidecar-link-${detail.id}`)?.catch?.(() => {})
    if (kind === 'link-request' && detail?.resolved === 'timeout') record('local.control', {}, 'link timeout', { profile: detail.profile }).catch(() => {})
    publish()
  })
  const ACCESS_LOG = {
    'link-decision': result => [result.allowed ? 'link allowed' : 'link denied', {}],
    'link-remove': () => ['link removed', {}],
    'grant-add': result => ['site grant added', { site: result.origin }],
    'grant-remove': result => ['site grant removed', { site: result.origin }],
    'grant-options': result => ['site grant options changed', { site: result.origin }],
    'grant-allow-endpoint': result => ['model endpoint allowed', { site: result.origin, endpointHost: result.host }],
    'my-tabs': result => [result.value ? 'my tabs: on' : 'my tabs: off', {}],
    'unattended-only': result => [result.value ? 'unattended only: on' : 'unattended only: off', {}],
    'scripts': result => [result.value ? 'scripts: on' : 'scripts: off', {}],
    'unattended-uploads': result => [result.value ? 'unattended uploads: on' : 'unattended uploads: off', {}],
    'tab-placement': result => [`agent tabs: ${result.value}`, {}]
  }
  async function changeAccess(message, sender, active = () => true) {
    await assertLocal(sender)
    await ready
    assertConnected(active)
    const result = await access.handle(message)
    const [decision, target] = ACCESS_LOG[result.action](result)
    await record('local.control', target, decision, { profile: result.profile })
    return result
  }
  async function decide(id, decision, sender, active = () => true) {
    await assertLocal(sender)
    await ready
    assertConnected(active)
    if (!['approve', 'deny'].includes(decision)) throw fail('LOCAL_CONTROL_INVALID_DECISION')
    return settle(id, decision, undefined, active)
  }
  function cancel(requestId) {
    for (const [id, p] of pending) if (p.requestId === requestId) settle(id, 'cancel', 'LOCAL_ACTION_CANCELLED').catch(() => {})
  }
  function cancelAll() {
    for (const id of pending.keys()) settle(id, 'cancel', 'LOCAL_ACTION_CANCELLED').catch(() => {})
  }
  async function setPaused(value, sender, active = () => true) {
    await assertLocal(sender)
    assertConnected(active)
    if (typeof value !== 'boolean') throw fail('LOCAL_CONTROL_INVALID_PAUSE')
    modeEpoch++ // Pause/resume cannot resurrect an already-issued authorization.
    const version = ++transitionSequence
    // Pause immediately, including while startup storage or an earlier resume is pending.
    transitioning = true
    if (value) {
      paused = true
      for (const id of pending.keys()) settle(id, 'paused', 'AGENT_CONTROL_PAUSED').catch(() => {})
    }
    publish()
    const task = controlTransition.catch(() => {}).then(async () => {
      await ready
      assertConnected(active)
      if (storageFailed) throw fail('LOCAL_AUDIT_UNAVAILABLE')
      pushLog({ time: new Date().toISOString(), tool: 'local.control', tabId: null, site: '[unavailable]', targets: [], decision: value ? 'pause' : 'resume' })
      try { await persist(value) } catch { throw fail('LOCAL_AUDIT_UNAVAILABLE') }
      // A later pause request wins immediately; no transient enabled window.
      if (version === transitionSequence) paused = value
    }).finally(() => {
      if (version === transitionSequence) transitioning = false
      publish()
    })
    controlTransition = task
    return task
  }
  async function setMode(value, sender, confirmed = false, active = () => true) {
    await assertLocal(sender)
    await ready
    assertConnected(active)
    if (![...APPROVAL_MODES, 'previous'].includes(value)) throw fail('LOCAL_CONTROL_INVALID_MODE')
    modeTransitions++; modeEpoch++
    cancelAll() // Switching policy never retroactively releases queued approvals.
    publish()
    const task = controlTransition.catch(() => {}).then(async () => {
      assertConnected(active)
      if (storageFailed) throw fail('LOCAL_AUDIT_UNAVAILABLE')
      const next = value === 'previous' ? (mode === 'yolo' ? previousMode : mode) : value
      if (next === 'yolo' && !yoloConfirmed && !confirmed) throw fail('LOCAL_YOLO_CONFIRM_REQUIRED')
      if (next === mode) return
      const controls = { mode: next, previousMode: next === 'yolo' ? mode : next, yoloConfirmed: yoloConfirmed || (next === 'yolo' && confirmed) }
      pushLog({ time: new Date().toISOString(), tool: 'local.control', tabId: null, site: '[unavailable]', targets: [], decision: `mode: ${next}` })
      try { await persist(paused, controls) } catch { throw fail('LOCAL_AUDIT_UNAVAILABLE') }
      mode = controls.mode; previousMode = controls.previousMode; yoloConfirmed = controls.yoloConfirmed
    }).finally(() => { modeTransitions--; publish() })
    controlTransition = task
    return task
  }
  function attachPort(port) {
    if (port.name !== 'hermes-local-control' || ports.has(port) || validatingPorts.has(port)) return
    if (!trusted(port.sender)) { port.disconnect(); return }
    validatingPorts.add(port)
    let closed = false
    port.onDisconnect.addListener(() => {
      closed = true
      ports.delete(port)
      if (!ports.size) for (const id of pending.keys()) notifyPending(id)
    })
    assertLocal(port.sender).then(() => {
      if (closed) return
      ports.add(port)
      port.onMessage.addListener(message => {
        const active = () => !closed && ports.has(port)
        if (!active()) return
        const task = message?.type === 'decision' ? decide(message.id, message.decision, port.sender, active)
          : message?.type === 'pause' ? setPaused(message.paused, port.sender, active)
          : message?.type === 'mode' ? setMode(message.mode, port.sender, message.confirmed === true, active).then(() => { if (active()) port.postMessage({ type: 'local-mode-result', mode }) })
          : message?.type === 'access' ? changeAccess(message, port.sender, active).then(result => { if (active()) port.postMessage({ type: 'local-access-result', ...result }) })
            : ready.then(() => { if (active()) publish() })
        task.catch(error => { try { port.postMessage({ type: 'local-control-error', code: error.code || 'LOCAL_CONTROL_ERROR', ...(message?.type === 'access' ? { scope: 'access', message: /^LOCAL_(GRANT|ACCESS|ENDPOINT)_/.test(error.code || '') ? error.message : undefined, ...endpointChallenge(error) } : {}) }) } catch {} })
      })
      return ready.then(publish)
    }).catch(() => { port.disconnect() })
  }
  chrome.runtime.onConnect?.addListener(attachPort)
  // 0.4.0: one entry per finished mail operation: its fixed result code, operation and message-id hash (no content).
  async function recordMail(tool, target = {}, context = {}) {
    if (!MAIL_OPS.test(String(target.op || '')) || !/^[a-z_]{1,40}$/.test(String(target.result || ''))) return
    // 0.4.6: a refused mail operation keeps the fix it named.
    const fixId = fixIdFor(target.result, target.fixId)
    await record(tool, { site: target.site }, `mail result: ${target.result}`, { ...context, op: target.op, msgIdHash: target.msgIdHash, ...(fixId ? { fixId } : {}) })
  }
  // 0.4.6: one entry per refusal of a non-mail tool: time, tool, origin, profile, caller, the fixed code and its fix (no
  // tab ids, targets, files or content), so the decision log says which setting would have allowed it. 0.4.6 review:
  // a repeat replaces the previous entry of the same profile, tool and code (with a count), and a profile keeps at most
  // REFUSALS_PER_PROFILE refusal entries (older ones are dropped and counted in logDropped).
  async function recordRefusal(tool, target = {}, context = {}) {
    const code = String(target.code || '')
    const fixId = fixIdFor(code, target.fixId)
    if (!/^[a-z_]{1,40}$/.test(code) || !fixId || typeof tool !== 'string') return
    const decision = `refused: ${code}`
    const profile = isProfileName(context.profile) ? context.profile : undefined
    const same = e => REFUSAL_DECISION.test(e.decision) && e.profile === profile
    const index = log.findLastIndex(e => same(e) && e.decision === decision && e.tool === tool)
    let count = 1
    if (index >= 0) { count = Math.min((isCount(log[index].count) ? log[index].count : 1) + 1, MAX_COUNT); log.splice(index, 1) }
    while (log.filter(same).length >= REFUSALS_PER_PROFILE) { log.splice(log.findIndex(same), 1); logDropped++ }
    const refusal = e => REFUSAL_DECISION.test(e.decision)
    while (log.filter(refusal).length >= REFUSALS_TOTAL) { log.splice(log.findIndex(refusal), 1); logDropped++ }
    await record(tool, { site: target.site, count }, decision, { profile, caller: context.caller, privateLog: true, fixId })
  }
  return { ready, authorize, decide, setPaused, setMode, assertActive, assertAuthorization, generation, needsApproval, cancel, cancelAll, view, attachPort, access, changeAccess, flow, recordMail, recordRefusal }
}
