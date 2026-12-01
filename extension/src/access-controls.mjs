// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
// Local agent-access state for this pairing (docs/CONTRACT-cron-mode.md sections 2-4):
// linked Hermes profiles, per-profile site grants and "may use my tabs", agent tab placement and
// pending link requests. The extension's store is the source of truth; the broker only receives
// the `links` list. Every mutation arrives through the local gate's trusted side-panel port
// (handle()) or from broker frames that can only ASK (requestLink), never grant.
import { normalizeGrant, GrantError, MAX_GRANTS_PER_PROFILE, multiTenantGrant, multiTenantWarning, normalizeGrantOptions, grantOptionsForUrl, normalizeModelEndpoint, urlMatchesGrant, MAX_MODEL_ENDPOINTS, isLoopbackEndpoint } from './site-grants.mjs'

export const ACCESS_KEY = 'sidecarAgentAccess'
// 0.4.6 review: how long the panel offers "Allow" for a refused model route.
export const MODEL_ISSUE_TTL_MS = 10 * 60 * 1000
// Re-review N8: how long the second confirmation for a remote model endpoint stays valid.
export const ENDPOINT_CONFIRM_TTL_MS = 2 * 60 * 1000
export const PROFILE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
export const CALLERS = Object.freeze(['chat', 'cron', 'panel', 'cli', 'unknown'])
// SECURITY-DECISIONS-R4 X4: only these exact strings are attended callers; every other value is treated as cron.
export const ATTENDED_CALLERS = Object.freeze(['chat', 'panel', 'cli'])
export const TAB_PLACEMENTS = Object.freeze(['window', 'group'])
export const LINK_TIMEOUT_MS = 120000
const MAX_LINK_REQUESTS = 5
const fail = (code, message = code) => Object.assign(new Error(message), { code })
export const isProfileName = value => typeof value === 'string' && PROFILE_NAME.test(value)

function sanitize(saved) {
  const state = { version: 1, links: [], profiles: {}, tabPlacement: 'window', initialLink: null }
  if (!saved || typeof saved !== 'object') return state
  if (Array.isArray(saved.links)) state.links = [...new Set(saved.links.filter(isProfileName))].slice(0, 64)
  if (TAB_PLACEMENTS.includes(saved.tabPlacement)) state.tabPlacement = saved.tabPlacement
  if (typeof saved.initialLink === 'string') state.initialLink = saved.initialLink.slice(0, 200)
  for (const [name, entry] of Object.entries(saved.profiles && typeof saved.profiles === 'object' ? saved.profiles : {})) {
    if (!isProfileName(name) || !entry || typeof entry !== 'object') continue
    const grants = []
    for (const grant of Array.isArray(entry.grants) ? entry.grants : []) {
      try { const value = normalizeGrant(grant); if (!grants.includes(value)) grants.push(value) } catch {}
    }
    // 0.4.0: per-grant options (lane, expectAccount, localModelOnly, allowedModelEndpoints). Absent = full lane, as in
    // 0.3.0. A stored value the current rules refuse is kept as `invalid` and enforced as the strictest lane.
    const grantOptions = {}
    const savedOptions = entry.grantOptions && typeof entry.grantOptions === 'object' ? entry.grantOptions : {}
    for (const grant of grants.slice(0, MAX_GRANTS_PER_PROFILE)) {
      if (!Object.hasOwn(savedOptions, grant)) continue
      try { const value = normalizeGrantOptions(savedOptions[grant]); if (value.lane !== 'full' || Object.keys(value).length > 1) grantOptions[grant] = value } catch { grantOptions[grant] = { invalid: true } }
    }
    state.profiles[name] = { grants: grants.slice(0, MAX_GRANTS_PER_PROFILE), mayUseMyTabs: entry.mayUseMyTabs === true,
      ...(Object.keys(grantOptions).length ? { grantOptions } : {}),
      ...(typeof entry.unattendedOnly === 'boolean' ? { unattendedOnly: entry.unattendedOnly } : {}),
      // 0.2.0 (default off): the profile's own scripts may send commands (always under the cron rules), and
      // its unattended runs may upload files from its approved folders on granted sites without a card.
      scriptsAllowed: entry.scriptsAllowed === true,
      // R27 (review F2): the switch approves one folder SET (the plugin's digest of upload_dirs). A switch
      // saved without one (0.2.1) loads as off.
      unattendedUploads: entry.unattendedUploads === true && isFolderDigest(entry.uploadFolders),
      ...(entry.unattendedUploads === true && isFolderDigest(entry.uploadFolders) ? { uploadFolders: entry.uploadFolders } : {}) }
  }
  return state
}
export const FOLDER_DIGEST = /^[0-9a-f]{64}$/
export const isFolderDigest = value => typeof value === 'string' && FOLDER_DIGEST.test(value)
// A broker announcement of each profile's upload folder set: { profile: { count, digest } }.
export function folderSets(value) {
  const out = {}
  if (!value || typeof value !== 'object' || Array.isArray(value)) return out
  for (const [name, set] of Object.entries(value).slice(0, 64)) {
    if (isProfileName(name) && set && typeof set === 'object' && Number.isSafeInteger(set.count) && set.count >= 0 && set.count <= 64 && isFolderDigest(set.digest)) {
      out[name] = { count: set.count, digest: set.digest }
    }
  }
  return out
}

export function createAccessControls(chrome, { linkTimeoutMs = LINK_TIMEOUT_MS, now = () => Date.now() } = {}) {
  let state = sanitize(null), storageFailed = false
  // R27: the folder sets the connected broker announced (memory only; unknown until it does).
  let announced = {}
  // 0.4.6: the model routes the last refusal of each profile named, per page URL (memory only; never persisted). The
  // panel offers "Allow this endpoint" only for an endpoint listed here; nothing is ever allowed automatically. 0.4.6
  // review: a record expires after MODEL_ISSUE_TTL_MS and is dropped when a check passes on a page the same grant covers,
  // on unlink, unpairing, grant removal or options change, and when the broker disconnects.
  const modelIssues = new Map()
  // Re-review N8: one-time confirmations for a model endpoint outside this computer: token -> { profile, origin,
  // endpoint, expires }. Issued with LOCAL_ENDPOINT_CONFIRM_REQUIRED, taken once by the confirmed request.
  const endpointConfirmations = new Map()
  function issueEndpointConfirmation(profile, origin, endpoint) {
    const now = Date.now()
    for (const [key, item] of endpointConfirmations) if (item.expires <= now) endpointConfirmations.delete(key)
    while (endpointConfirmations.size >= 32) endpointConfirmations.delete(endpointConfirmations.keys().next().value)
    const bytes = new Uint8Array(16)
    globalThis.crypto.getRandomValues(bytes)
    const token = [...bytes].map(b => b.toString(16).padStart(2, '0')).join('')
    endpointConfirmations.set(token, { profile, origin, endpoint, expires: now + ENDPOINT_CONFIRM_TTL_MS })
    return token
  }
  function takeEndpointConfirmation(token, profile, origin, endpoint, host, confirmHost) {
    if (typeof token !== 'string' || !/^[0-9a-f]{32}$/.test(token)) return false
    const item = endpointConfirmations.get(token)
    if (!item) return false
    endpointConfirmations.delete(token)   // spent by any attempt, including one naming the wrong host (F5)
    return confirmHost === host && item.expires > Date.now() && item.profile === profile && item.origin === origin && item.endpoint === endpoint
  }
  const dropIssues = profile => {
    // Final check F5: a profile's pending endpoint confirmations go with its refused-route record.
    for (const [token, item] of endpointConfirmations) if (item.profile === profile) endpointConfirmations.delete(token)
    if (modelIssues.delete(profile)) emit('settings')
  }
  const requests = new Map(), listeners = new Set()
  let persistence = Promise.resolve(), transaction = Promise.resolve()
  // Read-modify-write changes run one at a time, so two panels cannot restore stale access state.
  const serial = fn => { const next = transaction.then(fn, fn); transaction = next.catch(() => {}); return next }
  const ready = Promise.resolve().then(() => chrome.storage.local.get([ACCESS_KEY]))
    .then(result => { state = sanitize(result?.[ACCESS_KEY]) })
    .catch(() => { storageFailed = true })
  const emit = (kind, detail) => { for (const fn of listeners) { try { fn(kind, detail) } catch {} } }
  // Permission reductions (SECURITY-DECISIONS-R1 B7): announced before the change starts AND after it is
  // saved, so authorizations issued in between are invalidated too. profile undefined = every profile.
  async function reducing(profile, change) {
    emit('revoke', { profile })
    try { return await change() } finally { emit('revoke', { profile }) }
  }
  function persist(next) {
    const write = persistence.then(() => chrome.storage.local.set({ [ACCESS_KEY]: next }))
    persistence = write.catch(() => {})
    return write.then(() => { state = next }, () => { throw fail('LOCAL_ACCESS_UNAVAILABLE', 'Could not save agent access settings') })
  }
  const clone = () => JSON.parse(JSON.stringify(state))
  const linked = profile => state.links.includes(profile)
  const entry = profile => state.profiles[profile] || { grants: [], mayUseMyTabs: false, scriptsAllowed: false, unattendedUploads: false }
  // SECURITY-DECISIONS-R2 G5: "Unattended only" — every request from the profile is treated as caller=cron.
  // Default ON for profiles added by a link request, OFF for the pairing's creator (the initial link).
  const creator = () => (typeof state.initialLink === 'string' ? state.initialLink.split('|')[0] : null)
  const unattendedOnly = profile => {
    const saved = state.profiles[profile]?.unattendedOnly
    return typeof saved === 'boolean' ? saved : profile !== creator()
  }

  function view() {
    return {
      links: state.links.slice(),
      profiles: Object.fromEntries(state.links.map(name => [name, { grants: entry(name).grants.slice(), grantOptions: JSON.parse(JSON.stringify(entry(name).grantOptions || {})), mayUseMyTabs: entry(name).mayUseMyTabs, unattendedOnly: unattendedOnly(name),
        scriptsAllowed: entry(name).scriptsAllowed === true, unattendedUploads: entry(name).unattendedUploads === true,
        uploadFolders: announced[name] ? { ...announced[name] } : null,
        ...(Object.keys(issuesFor(name)).length ? { modelRouteIssues: issuesFor(name) } : {}) }])),
      tabPlacement: state.tabPlacement,
      linkRequests: [...requests.values()].map(({ id, profile, expiresAt }) => ({ id, profile, expiresAt })),
      storageFailed
    }
  }
  // 0.4.6: per local-model-only grant of the profile, the refused routes of a page that grant covers, minus endpoints it
  // already allows: { grant: [{ key, endpoint|null, host|null, reason }] }.
  function issuesFor(profile) {
    const issue = modelIssues.get(profile)
    if (issue && !(now() - issue.at <= MODEL_ISSUE_TTL_MS)) modelIssues.delete(profile)
    if (!modelIssues.has(profile) || !linked(profile)) return {}
    const out = {}
    for (const grant of entry(profile).grants) {
      const options = entry(profile).grantOptions?.[grant]
      if (options?.localModelOnly !== true || !urlMatchesGrant(issue.url, grant)) continue
      const routes = issue.routes.filter(route => route.endpoint === null || !options.allowedModelEndpoints.includes(route.endpoint))
      if (routes.length) out[grant] = routes.map(route => ({ ...route, at: issue.at }))
    }
    return out
  }
  // 0.4.6: the worker reports the routes a local-model-only refusal named (from the authenticated broker frame).
  function noteModelRoutes(profile, url, routes) {
    if (!isProfileName(profile) || typeof url !== 'string' || !Array.isArray(routes)) return
    const clean = []
    for (const route of routes.slice(0, 32)) {
      if (!route || typeof route.key !== 'string' || typeof route.reason !== 'string') continue
      let endpoint = null
      try { endpoint = route.endpoint === null ? null : normalizeModelEndpoint(route.endpoint) } catch { continue }
      clean.push({ key: route.key, endpoint, host: endpoint === null ? null : new URL(endpoint).host, reason: route.reason,
        class: endpoint === null ? null : isLoopbackEndpoint(endpoint) ? 'local' : 'remote' })
    }
    modelIssues.set(profile, { url, routes: clean, at: now() })
    emit('settings')
  }
  // 0.4.6 review: a passing check (profile and URL) drops the record when a grant of the profile covers both pages; no
  // profile drops every record (broker disconnect).
  function clearModelRoutes(profile, url) {
    if (profile === undefined) { if (modelIssues.size) { modelIssues.clear(); emit('settings') } return }
    const issue = modelIssues.get(profile)
    if (!issue) return
    if (typeof url !== 'string' || entry(profile).grants.some(grant => urlMatchesGrant(url, grant) && urlMatchesGrant(issue.url, grant))) dropIssues(profile)
  }

  async function setLinked(profile, value) {
    const next = clone()
    if (value) {
      if (!next.links.includes(profile)) next.links.push(profile)
      // Linked by request: unattended only unless the user turns it off.
      if (typeof next.profiles[profile]?.unattendedOnly !== 'boolean') next.profiles[profile] = { ...entry(profile), grants: entry(profile).grants.slice(), unattendedOnly: true }
    }
    else { next.links = next.links.filter(name => name !== profile); delete next.profiles[profile] }
    await persist(next)
    if (!value) dropIssues(profile)
  }

  function settleLink(id, allowed, reason) {
    const request = requests.get(id)
    if (!request) return false
    requests.delete(id); clearTimeout(request.timer)
    try { request.reply(allowed === true) } catch {}
    emit('link-request', { id, profile: request.profile, resolved: reason })
    return true
  }

  // Broker frame: may only ask. Already linked answers yes without prompting.
  function requestLink({ id, profile }, reply) {
    if (typeof id !== 'string' || !isProfileName(profile)) { reply(false); return }
    if (linked(profile)) { reply(true); return }
    if (requests.has(id) || requests.size >= MAX_LINK_REQUESTS) { reply(false); return }
    const expiresAt = now() + linkTimeoutMs
    const timer = setTimeout(() => settleLink(id, false, 'timeout'), linkTimeoutMs)
    requests.set(id, { id, profile, expiresAt, timer, reply })
    emit('link-request', { id, profile, expiresAt })
  }

  function cancelLinkRequests() {
    for (const [id, request] of requests) { clearTimeout(request.timer); requests.delete(id); emit('link-request', { id, profile: request.profile, resolved: 'cancel' }) }
  }

  // Trusted side-panel actions only (the gate checks the sender and live port first).
  function handle(message) { return serial(() => handleNow(message)) }
  async function handleNow(message) {
    await ready
    if (storageFailed) throw fail('LOCAL_ACCESS_UNAVAILABLE', 'Agent access settings are unavailable')
    const { action } = message || {}
    if (action === 'link-decision') {
      const request = requests.get(message.id)
      if (!request || typeof message.allowed !== 'boolean') throw fail('LOCAL_APPROVAL_STALE', 'This link request expired or was already answered')
      if (message.allowed) {
        await setLinked(request.profile, true)
        settleLink(message.id, true, 'allow')
        emit('links')
      } else settleLink(message.id, false, 'deny')
      return { action, profile: request.profile, allowed: message.allowed }
    }
    if (action === 'tab-placement') {
      if (!TAB_PLACEMENTS.includes(message.value)) throw fail('LOCAL_ACCESS_INVALID', 'Unknown agent tab placement')
      const next = clone(); next.tabPlacement = message.value; await persist(next); emit('settings')
      return { action, value: message.value }
    }
    const profile = message?.profile
    if (!isProfileName(profile) || !linked(profile)) throw fail('LOCAL_ACCESS_INVALID', 'That Hermes profile is not linked')
    if (action === 'link-remove') {
      await reducing(profile, () => setLinked(profile, false)); emit('links')
      return { action, profile }
    }
    if (action === 'my-tabs') {
      if (typeof message.value !== 'boolean') throw fail('LOCAL_ACCESS_INVALID')
      const next = clone(); next.profiles[profile] = { ...entry(profile), grants: entry(profile).grants.slice(), mayUseMyTabs: message.value }
      if (message.value) await persist(next); else await reducing(profile, () => persist(next))
      emit('settings')
      return { action, profile, value: message.value }
    }
    if (action === 'unattended-only') {
      if (typeof message.value !== 'boolean') throw fail('LOCAL_ACCESS_INVALID')
      const next = clone(); next.profiles[profile] = { ...entry(profile), grants: entry(profile).grants.slice(), unattendedOnly: message.value }
      // Turning it on restricts the profile (cron rules), so issued authorizations are revoked.
      if (message.value) await reducing(profile, () => persist(next)); else await persist(next)
      emit('settings')
      return { action, profile, value: message.value }
    }
    // 0.2.0: turning either switch off restricts the profile, so issued authorizations are revoked.
    if (action === 'scripts' || action === 'unattended-uploads') {
      if (typeof message.value !== 'boolean') throw fail('LOCAL_ACCESS_INVALID')
      const key = action === 'scripts' ? 'scriptsAllowed' : 'unattendedUploads'
      const next = clone(); next.profiles[profile] = { ...entry(profile), grants: entry(profile).grants.slice(), [key]: message.value }
      if (action === 'unattended-uploads') {
        // R27 (review F2): the switch approves the folder set Hermes announced for this profile, shown in the panel.
        if (message.value && !announced[profile]) throw fail('LOCAL_ACCESS_INVALID', `Sidecar does not know ${profile}'s upload folders yet: connect Hermes (plugin 0.2.1 or later), then try again.`)
        if (message.value) next.profiles[profile].uploadFolders = announced[profile].digest
        else delete next.profiles[profile].uploadFolders
      }
      if (message.value) await persist(next); else await reducing(profile, () => persist(next))
      emit('settings')
      return { action, profile, value: message.value }
    }
    if (action === 'grant-add' || action === 'grant-remove') {
      let origin
      try { origin = normalizeGrant(message.origin) } catch (error) { throw fail('LOCAL_GRANT_INVALID', error instanceof GrantError ? error.message : 'Invalid site') }
      const grants = entry(profile).grants.filter(grant => grant !== origin)
      if (action === 'grant-add') {
        if (grants.length >= MAX_GRANTS_PER_PROFILE) throw fail('LOCAL_GRANT_INVALID', `At most ${MAX_GRANTS_PER_PROFILE} sites per profile`)
        // R4 X5: a wildcard over a multi-tenant host needs a second, explicit confirmation from the trusted panel.
        const host = multiTenantGrant(origin)
        if (host && message.confirmMultiTenant !== true) throw Object.assign(fail('LOCAL_GRANT_CONFIRM_REQUIRED', multiTenantWarning(origin, host)), { origin })
        grants.push(origin)
      }
      const next = clone(); next.profiles[profile] = { ...clone().profiles[profile] || entry(profile), grants }
      // A grant added or removed starts or ends with the full lane (no options).
      if (next.profiles[profile].grantOptions) { delete next.profiles[profile].grantOptions[origin]; if (!Object.keys(next.profiles[profile].grantOptions).length) delete next.profiles[profile].grantOptions }
      if (action === 'grant-add') await persist(next); else await reducing(profile, () => persist(next))
      dropIssues(profile)
      emit('settings')
      return { action, profile, origin }
    }
    // 0.4.0 Mail Lane: lane and mail options of one existing grant. Any change revokes issued authorizations and
    // cancels pending cards of the profile (like a mode change), before and after it is saved.
    if (action === 'grant-options') {
      let origin, options
      try { origin = normalizeGrant(message.origin); options = normalizeGrantOptions(message.options) } catch (error) { throw fail('LOCAL_GRANT_INVALID', error instanceof GrantError ? error.message : 'Invalid site options') }
      if (!entry(profile).grants.includes(origin)) throw fail('LOCAL_GRANT_INVALID', 'Add the site grant first, then set its options')
      const next = clone()
      const current = next.profiles[profile] || { ...entry(profile), grants: entry(profile).grants.slice() }
      const all = { ...(current.grantOptions || {}) }
      if (options.lane === 'full' && Object.keys(options).length === 1) delete all[origin]; else all[origin] = options
      next.profiles[profile] = { ...current, ...(Object.keys(all).length ? { grantOptions: all } : {}) }
      if (!Object.keys(all).length) delete next.profiles[profile].grantOptions
      await reducing(profile, () => persist(next))
      dropIssues(profile)
      emit('settings')
      return { action, profile, origin, lane: options.lane }
    }
    // 0.4.6: "Allow this endpoint for <site>" from the trusted panel (same port, sender check and trusted press as Save
    // options). Adds exactly one endpoint, and only one that a refused route of this profile used on a page this grant
    // covers; the grant must already be local-model-only. Like any options change it revokes issued authorizations.
    if (action === 'grant-allow-endpoint') {
      let origin, endpoint
      try { origin = normalizeGrant(message.origin); endpoint = normalizeModelEndpoint(message.endpoint) } catch (error) { throw fail('LOCAL_GRANT_INVALID', error instanceof GrantError ? error.message : 'Invalid model endpoint') }
      const current = entry(profile)
      const options = current.grantOptions?.[origin]
      if (!current.grants.includes(origin) || options?.localModelOnly !== true) throw fail('LOCAL_GRANT_INVALID', 'That site grant is not local model only')
      if (!(issuesFor(profile)[origin] || []).some(route => route.endpoint === endpoint)) throw fail('LOCAL_GRANT_INVALID', 'No refused model route of this profile used that endpoint on this site')
      if (options.allowedModelEndpoints.length >= MAX_MODEL_ENDPOINTS) throw fail('LOCAL_GRANT_INVALID', `List at most ${MAX_MODEL_ENDPOINTS} model endpoints.`)
      // 0.4.6 review: an endpoint outside this computer needs a second trusted confirmation that names its host.
      // Re-review N8: the worker issues a one-time token bound to (profile, origin, endpoint) with the challenge and
      // accepts the confirmation only with that token back, within two minutes, once.
      const host = new URL(endpoint).host
      if (!isLoopbackEndpoint(endpoint) && !takeEndpointConfirmation(message.confirmToken, profile, origin, endpoint, host, message.confirmHost)) {
        const confirmToken = issueEndpointConfirmation(profile, origin, endpoint)
        throw Object.assign(fail('LOCAL_ENDPOINT_CONFIRM_REQUIRED', `Mail and page content from ${origin} would be sent to ${host}. Confirm that host first.`), { profile, origin, endpoint, host, confirmToken })
      }
      const next = clone()
      const saved = next.profiles[profile] || { ...current, grants: current.grants.slice() }
      next.profiles[profile] = { ...saved, grantOptions: { ...(saved.grantOptions || {}), [origin]: normalizeGrantOptions({ ...options, allowedModelEndpoints: [...options.allowedModelEndpoints, endpoint] }) } }
      await reducing(profile, () => persist(next))
      emit('settings')
      return { action, profile, origin, endpoint, host }
    }
    throw fail('LOCAL_ACCESS_INVALID', 'Unknown agent access change')
  }

  // A successful pair links the creating profile once (marker = pairing identity), so removing it later sticks.
  function ensureInitialLink(profile, marker) { return serial(() => ensureInitialLinkNow(profile, marker)) }
  async function ensureInitialLinkNow(profile, marker) {
    await ready
    if (!isProfileName(profile) || typeof marker !== 'string' || state.initialLink === marker) return false
    const next = clone(); next.initialLink = marker
    if (!next.links.includes(profile)) next.links.push(profile)
    // The pairing's creator is attended by default (G5).
    next.profiles[profile] = { ...entry(profile), grants: entry(profile).grants.slice(), unattendedOnly: false }
    await persist(next); emit('links')
    return true
  }
  function clearLinks() { return serial(clearLinksNow) }
  async function clearLinksNow() {
    await ready
    if (!state.links.length && state.initialLink === null && !Object.keys(state.profiles).length) return
    // Unpairing revokes everything tied to this pairing: links, grants and tab permissions.
    const next = clone(); next.links = []; next.profiles = {}; next.initialLink = null
    await reducing(undefined, () => persist(next)); modelIssues.clear(); emit('links')
  }

  // R27 (review F2): the broker announced each linked profile's upload folder set. A profile whose approved
  // set differs loses "Unattended uploads" (saved off, issued authorizations revoked). null = disconnected.
  function setUploadFolders(value) { return serial(() => setUploadFoldersNow(value)) }
  async function setUploadFoldersNow(value) {
    await ready
    if (value === null) { announced = {}; emit('settings'); return }
    const sets = folderSets(value)
    announced = { ...announced, ...sets }
    const changed = Object.keys(sets).filter(name => linked(name) && entry(name).unattendedUploads === true && entry(name).uploadFolders !== sets[name].digest)
    if (changed.length) {
      const next = clone()
      for (const name of changed) {
        next.profiles[name] = { ...entry(name), grants: entry(name).grants.slice(), unattendedUploads: false }
        delete next.profiles[name].uploadFolders
      }
      for (const name of changed) emit('revoke', { profile: name })
      try { await persist(next) } finally { for (const name of changed) emit('revoke', { profile: name }) }
    }
    emit('settings', changed.length ? { uploadFoldersChanged: changed } : undefined)
  }

  return {
    ready, view, handle, requestLink, cancelLinkRequests, ensureInitialLink, clearLinks, setUploadFolders, noteModelRoutes, clearModelRoutes,
    links: () => state.links.slice(),
    isLinked: profile => isProfileName(profile) && linked(profile),
    grantsFor: profile => (isProfileName(profile) && linked(profile) ? entry(profile).grants.slice() : []),
    // 0.4.0: the strictest options of the profile's grants covering this URL; null without a covering grant.
    grantOptionsFor: (profile, url) => (isProfileName(profile) && linked(profile) ? grantOptionsForUrl(url, entry(profile).grants, entry(profile).grantOptions || {}) : null),
    mayUseMyTabs: profile => isProfileName(profile) && linked(profile) && entry(profile).mayUseMyTabs === true,
    scriptsAllowed: profile => isProfileName(profile) && linked(profile) && entry(profile).scriptsAllowed === true,
    // R27: true only for the folder set the switch was turned on for (the upload marker's `folders`).
    unattendedUploads: (profile, folders) => isProfileName(profile) && linked(profile) && entry(profile).unattendedUploads === true
      && isFolderDigest(folders) && entry(profile).uploadFolders === folders,
    // Fail closed: an unknown or unlinked profile counts as unattended.
    unattendedOnly: profile => !(isProfileName(profile) && linked(profile)) || unattendedOnly(profile),
    tabPlacement: () => state.tabPlacement,
    onChange: fn => { listeners.add(fn); return () => listeners.delete(fn) }
  }
}
