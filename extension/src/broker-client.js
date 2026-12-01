// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Sidecar's only browser-command transport. Protocol 3 (docs/SECURITY-DECISIONS-R1.md A1/A2; 3.2 pairing,
// R3 P): the pairing secret T is derived on each side and never travels or is stored. The worker keeps only
// K = HMAC-SHA256(T, "sidecar-chrome/k1") and the public pairing id, and sends nothing but a
// secret-free `hello` until the listener has proven, for this connection and this port, that it holds K.
import { folderSets } from './access-controls.mjs'
import { fixIdFor } from './refusal-fixes.mjs'

export const KEEPALIVE_ALARM = 'sidecar-broker-keepalive'
// 0.3.0: Chrome's shortest alarm period (30 s, Chrome 120+). An MV3 worker that was stopped while the broker was
// down (gateway restart, Mac sleep) is woken by this alarm and reconnects; cron calls wait up to 45 s for it.
export const KEEPALIVE_PERIOD_MINUTES = 0.5
export const RECONNECT_MAX_MS = 5000
export const HEARTBEAT_MS = 60000
export const PROTOCOL = 3
export const PAIRING_KEY = 'sidecarPairing'
export const NOT_YOUR_BROKER = "This isn't your Hermes broker"
export const REPAIR_NEEDED = 'Sidecar was updated: pair this browser again with /sidecar-chrome pair'
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const PROFILE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
export const NONCE_PATTERN = /^[A-Za-z0-9_-]{43}$/ // 32 bytes, base64url, no padding
export const PAIRING_ID_PATTERN = /^[A-Za-z0-9_-]{22}$/ // 16 bytes, base64url, no padding
export const HEX64_PATTERN = /^[0-9a-f]{64}$/
const PREAUTH_FRAME_BYTES = 4096 // A7: the broker's own pre-auth budget; nothing legitimate is larger
const MAX_FRAME_BYTES = 16 * 1024 * 1024

// ---- Protocol 3 primitives (WebCrypto; shared with the side panel; vectors: docs/protocol3-vectors.json) ----
const encoder = new TextEncoder()
const subtle = () => globalThis.crypto.subtle
const utf8 = value => typeof value === 'string' ? encoder.encode(value) : value
export function b64url(bytes) {
  let text = ''
  for (const byte of bytes) text += String.fromCharCode(byte)
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
export const newNonce = () => b64url(globalThis.crypto.getRandomValues(new Uint8Array(32)))
export const bytesToHex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('')
export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 || /[^0-9a-f]/.test(hex)) throw new Error('Invalid hex')
  return Uint8Array.from({ length: hex.length / 2 }, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16))
}
export async function sha256Hex(data) { return bytesToHex(await subtle().digest('SHA-256', utf8(data))) }
// Non-extractable HMAC-SHA256 key from raw bytes (K) or a UTF-8 string (T, or the pairing code for A4).
export function importHmacKey(raw) { return subtle().importKey('raw', utf8(raw), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']) }
export async function hmacHex(key, message) { return bytesToHex(await subtle().sign('HMAC', key, encoder.encode(message))) }
// Constant-time (WebCrypto verify); anything that is not 64 lowercase hex characters never matches.
export async function verifyHmac(key, message, proof) {
  if (typeof proof !== 'string' || !HEX64_PATTERN.test(proof)) return false
  return subtle().verify('HMAC', key, hexToBytes(proof), encoder.encode(message))
}
export function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}
export async function deriveK(token) {
  return new Uint8Array(await subtle().sign('HMAC', await importHmacKey(token), encoder.encode('sidecar-chrome/k1')))
}
export const wsServerMessage = (nc, ns, port) => `srv|${nc}|${ns}|${port}`
export const wsClientMessage = (nc, ns, port) => `cli|${ns}|${nc}|${port}`
export const requestMessage = (method, path, query, ts, n, bodySha256, port) => [String(method).toUpperCase(), path, query, ts, n, bodySha256, port].join('|')
export const authorizationHeader = (pairingId, ts, n, mac) => `Sidecar id=${pairingId}, ts=${ts}, n=${n}, mac=${mac}`
export const responseMessage = (n, status, bodySha256) => `resp|${n}|${status}|${bodySha256}`
export const sseMessage = n => `sse|${n}`
// Protocol 3.2 pairing (docs/SECURITY-DECISIONS-R3.md P): no secret on the wire, port and pairing id bound in.
// Protocol 3.3 (docs/SECURITY-DECISIONS-R4.md K2): the request MAC also covers sha256hex of the label and Chrome profile
// sent ("" when absent); the proof also covers sha256hex of the profile and label the broker answers.
// port = the decimal port the panel connected to (the broker's listening port).
export const pairMacMessage = (extensionId, nc, port, labelSha256, chromeProfileSha256) => `pair|${extensionId}|${nc}|${port}|${labelSha256}|${chromeProfileSha256}`
export const pairProofMessage = (nc, ns, port, pairingId, profileSha256, labelSha256) => `pair-ok|${nc}|${ns}|${port}|${pairingId}|${profileSha256}|${labelSha256}`
// T = hex HMAC(PK, pairKeyMessage) on both sides; K = deriveK(T) as before. T is never sent or stored.
export const pairKeyMessage = (nc, ns, port, pairingId) => `pair-key|${nc}|${ns}|${port}|${pairingId}`

// PK (unchanged since protocol 3.1, docs/SECURITY-DECISIONS-R2.md P2): the request MAC and the broker's proof
// are keyed with PK = PBKDF2-HMAC-SHA256(normalized code, "sidecar-chrome/pair|" + extensionId + "|" + nc,
// 600000, 32), so a listener that captures one request pays 600000 HMAC iterations per guess of the 60-bit code.
export const PAIR_ITERATIONS = 600000
export const pairSalt = (extensionId, nc) => `sidecar-chrome/pair|${extensionId}|${nc}`
export async function derivePairKey(code, extensionId, nc) {
  const base = await subtle().importKey('raw', encoder.encode(code), 'PBKDF2', false, ['deriveBits'])
  return new Uint8Array(await subtle().deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode(pairSalt(extensionId, nc)), iterations: PAIR_ITERATIONS }, base, 256))
}

// Chat body confidentiality (R2 T2): AES-256-GCM under HMAC-SHA256(K, "sidecar-chrome/chat-enc"), a fresh
// 12-byte IV, AAD = "POST|/v1/chat|" + ts + "|" + n. Wire body {"v":1,"iv":<b64url>,"ct":<b64url ct||tag>};
// the request MAC covers that wire body.
export const CHAT_ENC_LABEL = 'sidecar-chrome/chat-enc'
export async function chatKeyBytes(k) {
  return new Uint8Array(await subtle().sign('HMAC', await importHmacKey(k), encoder.encode(CHAT_ENC_LABEL)))
}
export async function importChatKey(k) {
  return subtle().importKey('raw', await chatKeyBytes(k), { name: 'AES-GCM' }, false, ['encrypt'])
}
export const chatAad = (ts, n) => `POST|/v1/chat|${ts}|${n}`
export async function encryptChatBody(aesKey, plaintext, ts, n, iv = globalThis.crypto.getRandomValues(new Uint8Array(12))) {
  if (!(iv instanceof Uint8Array) || iv.length !== 12) throw new Error('Invalid IV')
  const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(chatAad(ts, n)), tagLength: 128 }, aesKey, utf8(plaintext)))
  return { v: 1, iv: b64url(iv), ct: b64url(ct) }
}

const validPort = port => Number.isInteger(port) && port >= 1 && port <= 65535
// Stored pairing (chrome.storage.local `sidecarPairing`), protocol 3:
// {pairing:<id>, key:<hex K>, profile, brokerPort, pairedAt, label}. Any record that still holds a
// protocol-2 bearer `token` (or was already marked) needs re-pairing: the broker cannot derive K from it.
export function pairingRecord(value) {
  if (!value || typeof value !== 'object') return { status: 'none' }
  if (value.needsRepair === true || Object.hasOwn(value, 'token')) return { status: 'repair' }
  const port = value.brokerPort ?? 8670
  if (!PAIRING_ID_PATTERN.test(value.pairing ?? '') || !HEX64_PATTERN.test(value.key ?? '') || !validPort(port)) return { status: 'invalid' }
  return { status: 'ok', id: value.pairing, key: value.key, port, label: pairingLabel(value.label, 'Chrome') }
}
// What survives a protocol-2 pairing: never the token; only the port and label to prefill the Pair screen.
export function repairRecord(value) {
  return { needsRepair: true, ...(validPort(value?.brokerPort) ? { brokerPort: value.brokerPort } : {}), ...(typeof value?.label === 'string' ? { label: pairingLabel(value.label, 'Chrome') } : {}) }
}

// Pairing label (docs/CONTRACT-cron-mode.md section 6): 1-40 printable chars.
export function pairingLabel(value, fallback = 'Chrome') {
  const text = typeof value === 'string' ? value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 40) : ''
  return text || fallback
}
// R2 G3: the origins a command read, from the dispatcher's non-enumerable symbol on its result or
// error, for the result frame's `flow` (the broker adds them to that session's read set). At most 64
// entries (the broker's frame limit); a longer list keeps 63 and adds "[more sites]" (fail closed).
const FLOW_SYMBOL = Symbol.for('sidecar-chrome.flow')
export const MAX_RESULT_FLOW = 64
export const LINK_FEATURES = Object.freeze(['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'])
export function resultFlow(value) {
  let list
  try { list = value && (typeof value === 'object' || typeof value === 'function') ? value[FLOW_SYMBOL] : undefined } catch { list = undefined }
  if (!Array.isArray(list)) return []
  const origins = [...new Set(list.filter(item => typeof item === 'string' && item.length > 0 && item.length <= 300))]
  return origins.length > MAX_RESULT_FLOW ? [...origins.slice(0, MAX_RESULT_FLOW - 1), '[more sites]'] : origins
}
// 0.4.1: broker codes of mail operations that may report a draft left behind.
const MAIL_ERROR_CODES = new Set(['mail_op_failed', 'mail_item_not_found', 'draft_not_found', 'account_mismatch', 'account_unknown', 'adapter_version_unknown'])
export function brokerError(error) {
  const code = error?.code
  let mapped = 'failed'
  if (code === 'AGENT_CONTROL_PAUSED' || code === 'LOCAL_AUDIT_UNAVAILABLE') mapped = 'paused'
  else if (code === 'LOCAL_ACTION_NEEDS_APPROVAL') mapped = 'needs_approval'
  else if (code === 'LOCAL_ACTION_WINDOW_SETTLING') mapped = 'window_settling'
  else if (code === 'LOCAL_ACTION_TAB_UNVERIFIABLE') mapped = 'tab_unverifiable'
  else if (code === 'LOCAL_ACTION_ACTION_DELIVERED') mapped = 'action_delivered'
  else if (code === 'LOCAL_ACTION_USER_USED_TAB') mapped = 'user_used_tab'
  else if (code === 'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS') mapped = 'cap_reached_user_used_tabs'
  else if (code === 'LOCAL_ACTION_AGENT_TABS_FULL') mapped = 'agent_tabs_full'
  else if (code === 'LOCAL_ACTION_WORKSPACE_FULL') mapped = 'workspace_full'
  else if (code === 'LOCAL_ACTION_NOT_DISPATCHED') mapped = 'not_dispatched'
  else if (code === 'LOCAL_ACTION_CLOSE_NOT_COMPLETED') mapped = 'close_not_completed'
  else if (code === 'LOCAL_ACTION_USER_WINDOW_CLOSE') mapped = 'user_window_close'
  // 0.4.0 Mail Lane (fixed broker text; never page content).
  else if (code === 'LOCAL_ACTION_LANE_REFUSED') mapped = 'lane_refused'
  else if (code === 'LOCAL_ACTION_ACCOUNT_MISMATCH' || code === 'ACCOUNT_MISMATCH') mapped = 'account_mismatch'
  else if (code === 'LOCAL_ACTION_ACCOUNT_UNKNOWN' || code === 'ACCOUNT_UNKNOWN') mapped = 'account_unknown'
  else if (code === 'LOCAL_ACTION_MODEL_NOT_ALLOWED') mapped = 'model_not_allowed'
  else if (code === 'MAIL_ADAPTER_VERSION_UNKNOWN') mapped = 'adapter_version_unknown'
  else if (code === 'MAIL_ADAPTER_NOT_AVAILABLE') mapped = 'adapter_not_available'
  else if (code === 'MAIL_ITEM_NOT_FOUND') mapped = 'mail_item_not_found'
  else if (code === 'MAIL_FOLDER_NOT_FOUND') mapped = 'mail_folder_not_found'
  else if (code === 'MAIL_DRAFT_NOT_FOUND') mapped = 'draft_not_found'
  else if (code === 'MAIL_OP_FAILED') mapped = 'mail_op_failed'
  else if (code === 'MAIL_DRAFT_EMPTY') mapped = 'invalid_args'
  // 0.4.2: a virtualised list that has not rendered its rows (background tab), and the profile's mail tab.
  else if (code === 'MAIL_LIST_NOT_READY') mapped = 'mail_list_not_ready'
  else if (code === 'MAIL_SITE_NOT_GRANTED') mapped = 'mail_site_not_granted'
  else if (code === 'MAIL_SITE_AMBIGUOUS') mapped = 'invalid_args'
  else if (code === 'NOT_LINKED') mapped = 'not_linked'
  else if (code === 'OUTSIDE_WORKSPACE') mapped = 'outside_workspace'
  else if (code === 'SCRIPTS_DISABLED') mapped = 'scripts_disabled'
  else if (['LOCAL_ACTION_DENIED', 'LOCAL_ACTION_TIMEOUT', 'LOCAL_APPROVAL_TIMEOUT', 'LOCAL_ACTION_CANCELLED', 'DEADLINE_EXCEEDED', 'COMMAND_CANCELLED'].includes(code)) mapped = 'denied'
  else if (code === 'INVALID_COMMAND') mapped = 'not_enabled'
  else if (code === 'LOCAL_ACTION_TARGET_CHANGED' || code === 'LOCAL_ACTION_TARGET_UNAVAILABLE') mapped = 'target_changed'
  else if (code === 'LOCAL_ACTION_TARGET_NOT_FOUND') mapped = 'target_not_found'
  // R28: a hidden, invisible, disabled or non-clickable click target (was invalid_args).
  else if (code === 'LOCAL_ACTION_TARGET_NOT_USABLE') mapped = 'target_not_usable'
  // R23: specific typing refusals (fixed broker text; never page content).
  else if (code === 'EDITOR_REJECTED_TEXT') mapped = 'editor_rejected_text'
  else if (code === 'TYPING_TARGET_AMBIGUOUS') mapped = 'target_ambiguous'
  else if (code === 'FORM_MUTATION_TARGET_UNUSABLE') mapped = 'target_not_editable'
  else if (code === 'LOCAL_APPROVAL_QUEUE_FULL') mapped = 'busy'
  else if (code === 'LOCAL_CONTROL_FORBIDDEN') mapped = 'forbidden'
  else if (['invalid_args', 'VALIDATION_ERROR', 'INVALID_MESSAGE', 'UNKNOWN_COMMAND', 'LOCAL_ACTION_DUPLICATE'].includes(code)) mapped = 'invalid_args'
  else if (code === 'COMMAND_TARGET_UNSUPPORTED') mapped = 'tab_restricted'
  else if (code === 'NO_TAB' || /No (active )?tab|No tab with id/i.test(error?.message || '')) mapped = 'no_tab'
  else if (/Cannot access|extensions gallery|chrome:\/\/|restricted/i.test(error?.message || '')) mapped = 'tab_restricted'
  const result = { code: mapped, message: typeof error?.message === 'string' ? error.message : 'Browser command failed' }
  if (mapped === 'mail_op_failed') {
    const stages = ['unknown', 'open_tab', 'rows', 'open', 'readback', 'new_button', 'reply_button', 'compose_wait', 'draft_id', 'fields', 'save', 'attach_target', 'attach_button', 'attach_menu', 'file_input', 'upload', 'chip']
    result.stage = stages.includes(error?.stage) ? error.stage : 'unknown'
    result.pageVisible = error?.pageVisible === true
  }
  if (Array.isArray(error?.closedTabIds)) result.closedTabIds = [...new Set(error.closedTabIds.filter(id => Number.isSafeInteger(id) && id >= 0))].slice(0, 50)
  // 0.4.0: lane_refused names the refused tool, model_not_allowed the offending route key (both validated, no page data).
  if (mapped === 'lane_refused' && typeof error.laneTool === 'string' && /^chrome\.[A-Za-z.]{1,60}$/.test(error.laneTool)) result.tool = error.laneTool
  if (mapped === 'model_not_allowed' && typeof error.routeKey === 'string' && /^[A-Za-z0-9_.:[\]-]{1,80}$/.test(error.routeKey)) result.routeKey = error.routeKey
  // 0.4.1: a failed mail draft operation that left a draft in Drafts says so (and names the draftId it was given).
  if (MAIL_ERROR_CODES.has(mapped) && error?.draftLeftBehind === true) {
    result.draftLeftBehind = true
    if (typeof error.draftId === 'string' && /^d-[0-9a-f]{24}$/.test(error.draftId)) result.draftId = error.draftId
  }
  // needs_approval may name the action and origin (protocol 2); origin only, never paths or page content.
  if (mapped === 'needs_approval') {
    if (typeof error.action === 'string' && /^chrome\.[A-Za-z.]{1,60}$/.test(error.action)) result.action = error.action
  }
  // 0.4.6: the target origin (for the fix sentence) on refusals tied to a site grant.
  if (['needs_approval', 'model_not_allowed', 'lane_refused', 'account_mismatch', 'account_unknown'].includes(mapped) &&
      typeof error.origin === 'string' && /^https?:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(error.origin)) result.origin = error.origin
  // 0.4.6 review: every failing model route by key, reason and class (local = this computer, remote = another host).
  // Never a host, endpoint path or key (the panel and doctor show hosts), and never dropped: an unknown key becomes
  // 'unnamed_route', an unknown reason 'unresolved', an unknown class null.
  if (mapped === 'model_not_allowed' && Array.isArray(error.routes)) {
    result.routes = error.routes.slice(0, 32).map(route => ({
      key: typeof route?.key === 'string' && /^[A-Za-z0-9_.:[\]-]{1,80}$/.test(route.key) ? route.key : 'unnamed_route',
      reason: ROUTE_REASONS.includes(route?.reason) ? route.reason : 'unresolved',
      class: ['local', 'remote'].includes(route?.class) ? route.class : null }))
  }
  // 0.4.6: the fix the worker chose, only when it is one allowed for this code (the broker validates it again).
  const fixId = fixIdFor(mapped, error?.fixId)
  if (fixId && fixId === error?.fixId) result.fixId = fixId
  return result
}
const ROUTE_REASONS = ['not_listed', 'unresolved', 'routes_unknown', 'auto', 'bare_model', 'no_provider', 'unknown_provider', 'no_url', 'invalid_url', 'external_memory',
  'conflicting_url', 'main_not_pinned', 'unsupported', 'dynamic_endpoint', 'provider_alias', 'conflicting_provider', 'disabled_provider', 'vision_fallback']
export function createBrokerClient({ chrome, dispatch, onDisconnect = () => {}, WebSocket: Socket = globalThis.WebSocket,
  timers = globalThis, now = () => Date.now(), getLinks = () => [], onLinkRequest = (_request, reply) => reply(false),
  onUploadFolders = () => {}, onReadiness = async () => null }) {
  let socket = null, generation = 0, reconnectTimer = null, pingTimer = null, authTimer = null
  let attempts = 0, started = false, stopped = false, state = 'unpaired', lastError = null, lastInbound = 0
  // Pairing the current socket was opened with; refresh() leaves a socket alone while it still matches.
  let socketPairing = null, refreshing = Promise.resolve(), readySocket = null, brokerLinks = []
  // R27 (review F2): each linked profile's upload folder set as this broker announced it (count + digest).
  let uploadFolders = {}
  const announceFolders = value => { try { onUploadFolders(value) } catch {} }
  const active = new Set()
  // brokerLinks: the broker-authoritative link set of this pairing from the proven `ready` frame (A6).
  const status = () => ({ state, lastError, label: socketPairing?.label ?? null, brokerLinks: brokerLinks.slice(),
    ...(Object.keys(uploadFolders).length ? { uploadFolders: JSON.parse(JSON.stringify(uploadFolders)) } : {}) })
  const clear = () => {
    if (reconnectTimer !== null) timers.clearTimeout(reconnectTimer)
    if (authTimer !== null) timers.clearTimeout(authTimer)
    if (pingTimer !== null) timers.clearInterval(pingTimer)
    reconnectTimer = authTimer = pingTimer = null
  }
  function disconnect() {
    generation++
    clear()
    const previous = socket
    socket = null; socketPairing = null; readySocket = null; brokerLinks = []
    if (Object.keys(uploadFolders).length) { uploadFolders = {}; announceFolders(null) }
    active.clear()
    onDisconnect()
    if (previous) { try { previous.close() } catch {} }
  }
  function schedule() {
    if (stopped || reconnectTimer !== null) return
    // 0.3.0: 1, 2, 4, 5, 5 ... s. A local loopback attempt is cheap, and a restarted gateway is found within 5 s.
    const delay = Math.min(RECONNECT_MAX_MS, 1000 * 2 ** Math.min(attempts++, 3))
    reconnectTimer = timers.setTimeout(() => { reconnectTimer = null; connect().catch(() => {}) }, delay)
  }
  function fail(current, error) {
    if (socket !== current) return
    disconnect()
    state = 'offline'; lastError = error
    schedule()
  }
  // The listener could not prove it holds K: close, no backoff retry storm. The one-minute keepalive
  // alarm (or a pairing/port change) tries again, so a real broker that comes back is found.
  function untrusted(current) {
    if (socket !== current) return
    disconnect()
    state = 'untrusted'; lastError = NOT_YOUR_BROKER
  }
  const send = (current, frame) => {
    if (current !== socket || current.readyState !== 1) return false
    try { current.send(JSON.stringify(frame)); return true } catch { fail(current, 'Broker send failed'); return false }
  }
  // Links are the extension's local truth; the broker routes with the latest list from this socket.
  function sendLinks() {
    const current = readySocket
    if (!current || current !== socket) return false
    const profiles = [...new Set((getLinks() || []).filter(name => typeof name === 'string' && PROFILE.test(name)))].slice(0, 64)
    // 0.2.0: what this extension understands. The broker sends script commands only to an extension that
    // announces 'scripts-v1' (it enforces the per-profile scripts switch); older brokers ignore the field.
    return send(current, { type: 'links', profiles, features: [...LINK_FEATURES] })
  }
  function linkRequest(current, message) {
    if (typeof message.id !== 'string' || !UUID.test(message.id)) return
    const { id, profile } = message
    let answered = false
    const reply = allowed => {
      if (answered) return
      answered = true
      if (current === socket) send(current, { type: 'link_result', id, profile, allowed: allowed === true })
    }
    if (typeof profile !== 'string') return // malformed frame: no reply (the broker validates link_result types)
    if (!PROFILE.test(profile)) { reply(false); return }
    try { onLinkRequest({ id, profile }, reply) } catch { reply(false) }
  }
  // 0.3.0 (ready-v1): the broker asks, for one Hermes profile, whether Sidecar could serve it now. The answer holds
  // only that profile's own switches (linked, paused, scripts allowed) and, for at most 10 origins the job named,
  // whether its cron grants cover them. No page, tab or URL of the user is read or sent.
  async function readiness(current, message) {
    const id = message.id
    if (typeof id !== 'string' || !UUID.test(id) || current !== readySocket) return
    const origins = Array.isArray(message.origins) ? message.origins.filter(o => typeof o === 'string' && o.length <= 300).slice(0, 10) : []
    let answer = null
    try { answer = await onReadiness({ profile: message.profile, client: message.client === 'script' ? 'script' : 'agent', origins }) } catch { answer = null }
    if (!answer || typeof answer !== 'object') { send(current, { type: 'readiness_result', id, linked: false, paused: true, scripts: false, grants: {} }); return }
    const grants = {}
    for (const origin of origins) grants[origin] = answer.grants?.[origin] === true
    send(current, { type: 'readiness_result', id, linked: answer.linked === true, paused: answer.paused !== false, scripts: answer.scripts === true, grants,
      ...(typeof answer.version === 'string' ? { version: answer.version } : {}) })
  }
  async function command(current, message) {
    const id = message.id
    if (typeof id !== 'string' || !UUID.test(id)) return
    if (active.has(id)) { send(current, { type: 'result', id, ok: false, error: { code: 'invalid_args', message: 'Duplicate command id' } }); return }
    if (typeof message.tool !== 'string' || !message.args || typeof message.args !== 'object' || Array.isArray(message.args) || !Number.isFinite(message.deadlineMs)) {
      send(current, { type: 'result', id, ok: false, error: { code: 'invalid_args', message: 'Invalid command frame' } }); return
    }
    active.add(id)
    const ownGeneration = generation
    let deadlineTimer
    try {
      if (message.deadlineMs <= now()) throw Object.assign(new Error('Command deadline exceeded'), { code: 'DEADLINE_EXCEEDED' })
      const timeoutMs = typeof message.args.timeoutMs === 'number' && Number.isFinite(message.args.timeoutMs) && message.args.timeoutMs > 0 ? message.args.timeoutMs : 90000
      const deadlineMs = Math.min(message.deadlineMs, now() + timeoutMs, now() + 90000)
      const data = await Promise.race([
        Promise.resolve().then(() => dispatch({ ...message, deadlineMs })),
        new Promise((_, reject) => { deadlineTimer = timers.setTimeout(() => reject(Object.assign(new Error('Command deadline exceeded'), { code: 'DEADLINE_EXCEEDED' })), Math.max(0, deadlineMs - now())) })
      ])
      if (generation === ownGeneration) send(current, { type: 'result', id, ok: true, data, flow: resultFlow(data) })
    } catch (error) {
      if (generation === ownGeneration) send(current, { type: 'result', id, ok: false, error: brokerError(error), flow: resultFlow(error) })
    } finally {
      if (deadlineTimer !== undefined) timers.clearTimeout(deadlineTimer)
      if (generation === ownGeneration) active.delete(id)
    }
  }
  // A protocol-2 record still holding the bearer: replace it with a token-free "needs re-pair" marker.
  async function scrubLegacy(saved) {
    if (!saved || !Object.hasOwn(saved, 'token')) return
    try { await chrome.storage.local.set({ [PAIRING_KEY]: repairRecord(saved) }) } catch {}
  }
  async function connect() {
    if (stopped || socket) return
    const ownGeneration = generation
    let saved
    try { saved = (await chrome.storage.local.get([PAIRING_KEY]))?.[PAIRING_KEY] } catch { state = 'offline'; lastError = 'Pairing storage unavailable'; schedule(); return }
    if (generation !== ownGeneration || stopped || socket) return
    const record = pairingRecord(saved)
    if (record.status === 'none') { state = 'unpaired'; lastError = null; return }
    if (record.status === 'repair') { state = 'unpaired'; lastError = REPAIR_NEEDED; await scrubLegacy(saved); return }
    if (record.status === 'invalid') { state = 'offline'; lastError = 'Invalid pairing settings'; return }
    // No identity permission: chromeProfile is always ''; the user names this browser on the Pair screen.
    const { id: pairingId, port, label } = record, portText = String(port)
    state = 'connecting'; lastError = null
    let current
    try { current = new Socket(`ws://127.0.0.1:${port}/v1/extension/socket`) } catch { state = 'offline'; lastError = 'Broker connection failed'; schedule(); return }
    socket = current; socketPairing = { id: pairingId, key: record.key, port, label }
    const keyReady = importHmacKey(hexToBytes(record.key))
    keyReady.catch(() => {})
    const nc = newNonce()
    // hello -> (challenge) verifying -> (proof ok, auth sent) auth -> (ready) ready
    let phase = 'hello', helloSent = false
    authTimer = timers.setTimeout(() => fail(current, 'Broker authentication timed out'), 5000)
    current.onopen = () => {
      if (socket !== current || helloSent) return
      helloSent = true
      send(current, { type: 'hello', protocol: PROTOCOL, pairing: pairingId, nc })
    }
    async function verifyChallenge(ns, proof) {
      const key = await keyReady
      const ok = await verifyHmac(key, wsServerMessage(nc, ns, portText), proof)
      if (socket !== current || phase !== 'verifying') return
      if (!ok) { untrusted(current); return }
      const mine = await hmacHex(key, wsClientMessage(nc, ns, portText))
      if (socket !== current || phase !== 'verifying') return
      phase = 'auth'
      send(current, { type: 'auth', proof: mine })
    }
    current.onmessage = event => {
      if (socket !== current) return
      let message
      try {
        const limit = phase === 'ready' ? MAX_FRAME_BYTES : PREAUTH_FRAME_BYTES
        if (typeof event.data !== 'string' || event.data.length > limit || encoder.encode(event.data).length > limit) throw new Error('Invalid frame')
        message = JSON.parse(event.data)
        if (!message || typeof message !== 'object' || Array.isArray(message)) throw new Error('Invalid frame')
      } catch { if (phase === 'ready') fail(current, 'Invalid broker message'); else untrusted(current); return }
      lastInbound = now()
      if (phase === 'hello') {
        // Only a well-formed challenge may follow hello; a bare `ready` is exactly what an impostor sends.
        if (!helloSent || message.type !== 'challenge' || !NONCE_PATTERN.test(message.ns ?? '') || !HEX64_PATTERN.test(message.proof ?? '')) { untrusted(current); return }
        phase = 'verifying'
        verifyChallenge(message.ns, message.proof).catch(() => untrusted(current))
        return
      }
      // The broker sends nothing between its challenge and our auth.
      if (phase === 'verifying') { untrusted(current); return }
      if (phase === 'auth') {
        if (message.type !== 'ready') { fail(current, 'Unsupported broker handshake'); return }
        if (message.protocol !== PROTOCOL) { fail(current, 'Sidecar plugin version mismatch: update the Hermes plugin and the extension together'); return }
        phase = 'ready'; state = 'connected'; lastError = null; attempts = 0; readySocket = current
        brokerLinks = Array.isArray(message.links) ? message.links.filter(name => typeof name === 'string' && PROFILE.test(name)).slice(0, 64) : []
        timers.clearTimeout(authTimer); authTimer = null
        pingTimer = timers.setInterval(() => {
          if (socket !== current) return
          if (now() - lastInbound >= HEARTBEAT_MS) { fail(current, 'Broker heartbeat timed out'); return }
          send(current, { type: 'ping', t: now() })
        }, 20000)
        sendLinks()
        return
      }
      if (message.type === 'ping') send(current, { type: 'pong', t: message.t })
      else if (message.type === 'command') command(current, message).catch(() => {})
      else if (message.type === 'link_request') linkRequest(current, message)
      else if (message.type === 'readiness') readiness(current, message).catch(() => {})
      else if (message.type === 'upload_folders') {
        if (!message.profiles || typeof message.profiles !== 'object' || Array.isArray(message.profiles)) return
        const sets = folderSets(message.profiles)
        uploadFolders = { ...uploadFolders, ...sets }
        announceFolders(sets)
      }
      // Decisions, Pause, policy and other remote control frames are not a protocol.
    }
    current.onerror = () => fail(current, 'Broker connection failed')
    current.onclose = event => fail(current, event?.code === 4401 ? 'Pairing authentication failed: pair this browser again if it keeps failing' : event?.code === 4409 ? 'Another extension socket replaced this connection' : 'Broker disconnected')
  }
  async function reconnect() {
    stopped = false; attempts = 0; disconnect(); await connect()
  }
  // Pairing changes arrive twice (storage.onChanged and the panel's sidecar:paired): serialize them
  // and reconnect only when the stored pairing differs from the live/connecting socket's.
  async function refreshOnce() {
    let saved
    try { saved = (await chrome.storage.local.get([PAIRING_KEY]))?.[PAIRING_KEY] } catch { saved = undefined }
    const record = pairingRecord(saved)
    if (!stopped && socket && socketPairing && record.status === 'ok' && record.id === socketPairing.id &&
      record.key === socketPairing.key && record.port === socketPairing.port) return
    await reconnect()
  }
  function refresh() {
    const next = refreshing.then(refreshOnce, refreshOnce)
    refreshing = next.catch(() => {})
    return next
  }
  // Registered by the service worker at top level (MV3 wakes it for alarms); this only acts on them.
  function handleAlarm(alarm) {
    if (alarm?.name !== KEEPALIVE_ALARM || stopped) return
    // 0.3.0: a socket that went silent while the machine slept never fired onclose: drop it and reconnect.
    if (socket && readySocket === socket && now() - lastInbound >= HEARTBEAT_MS) fail(socket, 'Broker heartbeat timed out')
    if (reconnectTimer !== null) { timers.clearTimeout(reconnectTimer); reconnectTimer = null }
    connect().catch(() => {})
  }
  async function start() {
    stopped = false
    if (!started) {
      started = true
      // Re-creating an alarm restarts its period, so a worker that starts often would postpone it: keep a live one.
      let existing = null
      try { existing = await chrome.alarms?.get?.(KEEPALIVE_ALARM) } catch { existing = null }
      if (existing?.periodInMinutes !== KEEPALIVE_PERIOD_MINUTES) await chrome.alarms?.create(KEEPALIVE_ALARM, { periodInMinutes: KEEPALIVE_PERIOD_MINUTES })
    }
    await connect()
  }
  function stop() { stopped = true; disconnect(); state = 'offline'; lastError = null }
  return { start, reconnect, refresh, handleAlarm, stop, status, sendLinks }
}
