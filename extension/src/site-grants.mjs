// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
// Per-profile site grants (docs/CONTRACT-cron-mode.md section 4). Pure functions only.
// Grants are edited ONLY from the trusted side panel; nothing here reads agent, broker or page input
// as a grant. A grant is `scheme://host[:port]` or `scheme://*.host[:port]` (no path, no userinfo).
import { PSL_DATA, PSL_LOCAL_ADDITIONS } from './public-suffix-list.mjs'

// Never covered by a grant: these keep asking (and therefore fail fast for cron).
// Clipboard write changes state outside the granted site, so a grant never covers it (B1).
export const ALWAYS_ASK_TOOLS = Object.freeze(['chrome.clipboard.readText', 'chrome.clipboard.writeText', 'chrome.uploadFile', 'chrome.mail.draftAttach', 'chrome.downloads.open'])
export const NAVIGATION_TOOLS = Object.freeze(['chrome.navigate', 'chrome.tabs.create'])
// Tools whose isolated-world preflight decides sensitivity (password/payment/OTP) and link/form destinations.
export const GRANT_PREFLIGHT_TOOLS = Object.freeze(['chrome.click', 'chrome.clickByText', 'chrome.clickAt', 'chrome.type', 'chrome.typeIntoField', 'chrome.keypress', 'chrome.clipboard.pasteText'])
export const MAX_GRANTS_PER_PROFILE = 50
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/
const DEFAULT_PORT = { http: '80', https: '443' }
// Plain HTTP is only accepted for loopback; anywhere else a network peer could inject into an auto-approved origin.
export const HTTP_GRANT_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]'])

// B1: `chrome.clipboard.pasteText` without an explicit string `text` reads the OS clipboard.
export function readsClipboard(tool, parameters = {}) {
  return tool === 'chrome.clipboard.readText' || (tool === 'chrome.clipboard.pasteText' && typeof parameters?.text !== 'string')
}

// B9 / F-16 / SECURITY-DECISIONS-R2 G7: a wildcard must not sit on a public suffix. The full Public
// Suffix List (ICANN and PRIVATE sections, generated module with source, date and sha256) decides,
// plus a few stricter-only local additions. Built once, on first use.
let suffixTables = null
function tables() {
  if (suffixTables) return suffixTables
  const exact = new Set(PSL_LOCAL_ADDITIONS), wildcard = new Set(), exception = new Set(), spans = new Set()
  for (const line of PSL_DATA.split('\n')) {
    const colon = line.indexOf(':')
    const tld = line.slice(0, colon)
    for (const rest of line.slice(colon + 1).split(' ')) {
      if (rest.startsWith('!')) exception.add(`${rest.slice(1)}.${tld}`)
      else if (rest === '*') wildcard.add(tld)
      else if (rest.startsWith('*.')) wildcard.add(`${rest.slice(2)}.${tld}`)
      else exact.add(rest ? `${rest}.${tld}` : tld)
    }
  }
  // spans: domains with a public suffix BELOW them (a wildcard there would cross a suffix boundary,
  // e.g. *.amazonaws.com covers bucket.s3.amazonaws.com of many owners; *.kawasaki.jp covers *.kawasaki.jp).
  const addAncestors = (name, includeSelf) => {
    const labels = name.split('.')
    for (let i = includeSelf ? 0 : 1; i < labels.length; i++) spans.add(labels.slice(i).join('.'))
  }
  for (const rule of exact) addAncestors(rule, false)
  for (const parent of wildcard) addAncestors(parent, true)
  suffixTables = { exact, wildcard, exception, spans }
  return suffixTables
}

// PSL semantics: a host is a public suffix if a rule names it exactly, or a wildcard rule covers it
// and no exception rule does; any single label is one (the implicit "*" rule).
export function isPublicSuffix(host) {
  const value = String(host ?? '').toLowerCase().replace(/\.$/, '')
  if (!value.includes('.')) return true
  const { exact, wildcard, exception } = tables()
  if (exception.has(value)) return false
  return exact.has(value) || wildcard.has(value.slice(value.indexOf('.') + 1))
}

// A wildcard grant is refused when its host is a public suffix or has public suffixes below it.
export function spansPublicSuffix(host) {
  const value = String(host ?? '').toLowerCase().replace(/\.$/, '')
  return isPublicSuffix(value) || tables().spans.has(value)
}

// SECURITY-DECISIONS-R4 X5: hosts where every customer, team or site owner gets its own subdomain but that are not
// in the Public Suffix List (so `*.host` is a valid grant that covers many unrelated organizations). A wildcard grant
// on exactly one of these shows a warning in the panel and needs a second trusted confirmation. Some entries (e.g.
// myshopify.com, herokuapp.com, vercel.app, netlify.app, github.io) are already public suffixes, whose wildcard is
// refused outright; they stay listed so the warning still holds if the bundled list ever changes. Not exhaustive.
export const MULTI_TENANT_HOSTS = Object.freeze([
  'sharepoint.com', 'atlassian.net', 'jira.com', 'zendesk.com', 'slack.com', 'freshdesk.com', 'freshservice.com',
  'service-now.com', 'servicenow.com', 'okta.com', 'oktapreview.com', 'force.com', 'lightning.force.com', 'my.salesforce.com',
  'zohodesk.com', 'kustomerapp.com', 'intercom.help', 'helpscoutdocs.com', 'statuspage.io', 'monday.com', 'zoom.us',
  'squarespace.com', 'substack.com', 'ghost.io', 'medium.com', 'tumblr.com', 'weebly.com', 'strikingly.com',
  'mailchimpsites.com', 'hubspotpagebuilder.com', 'bigcartel.com', 'wpengine.com', 'kinsta.cloud', 'cloudapp.azure.com',
  'myshopify.com', 'herokuapp.com', 'vercel.app', 'netlify.app', 'github.io'
])
// The listed host a wildcard grant would span, else null. Only `*.<listed host>` itself: `*.acme.sharepoint.com`
// stays within one tenant.
export function multiTenantGrant(grant) {
  const match = /^https?:\/\/\*\.([a-z0-9.-]+)(?::\d+)?$/.exec(String(grant ?? ''))
  return match && MULTI_TENANT_HOSTS.includes(match[1]) ? match[1] : null
}
export const multiTenantWarning = (grant, host) => `${grant.replace(/^https?:\/\//, '')} covers the sites of many different organizations on ${host}, not only yours. ` +
  `Prefer your own address, like https://yourname.${host}. Granting the wildcard lets agents act without asking on all of them.`

export class GrantError extends Error {
  constructor(message) { super(message); this.code = 'LOCAL_GRANT_INVALID' }
}

// Canonical text form; throws GrantError with a user-facing sentence.
export function normalizeGrant(input) {
  const text = String(input ?? '').trim()
  const match = /^(https?):\/\/(\*\.)?(\[[0-9a-f:.]+\]|[^/:?#@\s\\*[\]]+)(?::(\d{1,5}))?\/?$/i.exec(text)
  if (!match) throw new GrantError('Enter an origin like https://example.com or https://*.example.com (no path).')
  const scheme = match[1].toLowerCase(), wildcard = !!match[2]
  let host
  try { host = new URL(`${scheme}://${match[3]}`).hostname } catch { throw new GrantError('That site name is not valid.') }
  const ipv6 = host.startsWith('[')
  const labels = ipv6 ? [] : host.split('.')
  if (!ipv6 && !labels.every(label => LABEL.test(label))) throw new GrantError('That site name is not valid.')
  if (wildcard && (ipv6 || labels.length < 2 || IPV4.test(host))) throw new GrantError('A wildcard needs a site name with a dot, like *.example.com.')
  if (wildcard && spansPublicSuffix(host)) throw new GrantError(`*.${host} would cover sites owned by many different people. Grant a specific site, like https://*.yoursite.${host}.`)
  if (scheme === 'http' && !HTTP_GRANT_HOSTS.includes(host)) throw new GrantError('Plain http:// is only allowed for localhost, 127.0.0.1 and [::1]. Use https://.')
  let port = match[4] ? String(Number(match[4])) : ''
  if (port && (Number(port) < 1 || Number(port) > 65535)) throw new GrantError('Ports run from 1 to 65535.')
  if (port === DEFAULT_PORT[scheme]) port = ''
  return `${scheme}://${wildcard ? '*.' : ''}${host}${port ? ':' + port : ''}`
}

// Non-throwing form for the side panel: { ok: true, grant } or { ok: false, error, code }.
export function validateGrant(input) {
  try { return { ok: true, grant: normalizeGrant(input) } } catch (error) {
    return { ok: false, error: error instanceof GrantError ? error.message : 'That site name is not valid.', code: 'LOCAL_GRANT_INVALID' }
  }
}

export function parseGrant(grant) {
  const match = /^(https?):\/\/(\*\.)?(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::(\d+))?$/.exec(String(grant))
  if (!match) return null
  // Stored grants are re-validated: a grant that the current rules refuse (public-suffix wildcard,
  // non-loopback http) never matches, even if an older build saved it.
  let canonical
  try { canonical = normalizeGrant(grant) } catch { return null }
  if (canonical !== grant) return null
  return { scheme: match[1], wildcard: !!match[2], host: match[3], port: match[4] || '' }
}

// A wildcard covers the host itself and every subdomain (like Chrome match patterns).
// Scheme and port must match exactly; default ports are normalized away by URL.
export function urlMatchesGrant(rawUrl, grant) {
  const parsed = parseGrant(grant)
  if (!parsed) return false
  let url
  try { url = new URL(rawUrl) } catch { return false }
  if (url.protocol !== `${parsed.scheme}:` || url.port !== parsed.port || url.username || url.password) return false
  const host = url.hostname
  return host === parsed.host || (parsed.wildcard && host.endsWith('.' + parsed.host))
}

export function isGrantedUrl(rawUrl, grants = []) {
  return Array.isArray(grants) && grants.some(grant => urlMatchesGrant(rawUrl, grant))
}


// ---- 0.4.0 Mail Lane: per-grant capability options (set only from the trusted side panel) -------------------
//   lane                  'full' (default; 0.3.0 behaviour) | 'draft' (read, navigate, adapter mail tools; generic
//                         write tools off except plain adapter navigation clicks) | 'read' (as draft, no draft tools)
//   expectAccount         the account the page must be signed in to (adapter probe answers match/mismatch/unknown)
//   localModelOnly        page content goes only to a profile whose every resolved model route is listed in
//   allowedModelEndpoints exact base URLs (http(s), no userinfo/query/fragment, trailing '/' ignored)
// Absent options = { lane: 'full' }: grants saved by 0.3.0 load unchanged.
export const LANES = Object.freeze(['full', 'draft', 'read'])
export const MAX_MODEL_ENDPOINTS = 16
const ACCOUNT = /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}$/
export function normalizeModelEndpoint(input) {
  const text = String(input ?? '').trim()
  let url
  try { url = new URL(text) } catch { throw new GrantError('A model endpoint is a full URL like http://127.0.0.1:18080/v1.') }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || text.includes('?') || text.includes('#')) {
    throw new GrantError('A model endpoint is an http(s) base URL without user name, password, query or fragment.')
  }
  return `${url.protocol}//${url.host}${url.pathname.replace(/\/+$/, '')}`
}
export function normalizeGrantOptions(input = {}) {
  const value = input && typeof input === 'object' ? input : {}
  const lane = value.lane === undefined ? 'full' : value.lane
  if (!LANES.includes(lane)) throw new GrantError('Choose full, draft or read for the site lane.')
  const out = { lane }
  if (value.expectAccount !== undefined && value.expectAccount !== null && value.expectAccount !== '') {
    const account = String(value.expectAccount).trim().toLowerCase()
    if (!ACCOUNT.test(account)) throw new GrantError('The expected account must be an email address.')
    out.expectAccount = account
  }
  if (value.localModelOnly !== undefined && typeof value.localModelOnly !== 'boolean') throw new GrantError('Local model only is on or off.')
  const endpoints = value.allowedModelEndpoints === undefined ? [] : value.allowedModelEndpoints
  if (!Array.isArray(endpoints) || endpoints.length > MAX_MODEL_ENDPOINTS) throw new GrantError(`List at most ${MAX_MODEL_ENDPOINTS} model endpoints.`)
  const list = [...new Set(endpoints.map(normalizeModelEndpoint))]
  if (value.localModelOnly === true) {
    if (!list.length) throw new GrantError('Local model only needs at least one allowed model endpoint.')
    out.localModelOnly = true
    out.allowedModelEndpoints = list
  } else if (list.length) out.allowedModelEndpoints = list
  return out
}
const LANE_ORDER = { full: 0, draft: 1, read: 2 }
// Every grant that covers the URL contributes; the strictest wins (fail closed): the most restrictive lane, every
// expected account (two different ones can never all match), local-model-only if any says so, and only the
// endpoints every local-model-only grant allows. null when no grant with options covers the URL.
export function grantOptionsForUrl(rawUrl, grants = [], options = {}) {
  if (!isWeb(rawUrl) || !Array.isArray(grants)) return null
  const matching = grants.filter(grant => urlMatchesGrant(rawUrl, grant))
  if (!matching.length) return null
  let lane = 'full', localModelOnly = false, endpoints = null
  const accounts = new Set()
  for (const grant of matching) {
    let entry
    const saved = options?.[grant]
    try { if (saved?.invalid === true) throw new GrantError('invalid'); entry = normalizeGrantOptions(saved || {}) } catch { entry = { lane: 'read', localModelOnly: true, allowedModelEndpoints: [] } }
    if (LANE_ORDER[entry.lane] > LANE_ORDER[lane]) lane = entry.lane
    if (entry.expectAccount) accounts.add(entry.expectAccount)
    if (entry.localModelOnly) {
      localModelOnly = true
      endpoints = endpoints === null ? entry.allowedModelEndpoints.slice() : endpoints.filter(item => entry.allowedModelEndpoints.includes(item))
    }
  }
  return { lane, accounts: [...accounts], localModelOnly, allowedModelEndpoints: endpoints || [] }
}
// Two option sets for one command (target document and its tab): the strictest of both.
export function mergeGrantOptions(a, b) {
  if (!a) return b || null
  if (!b) return a
  const endpoints = a.localModelOnly && b.localModelOnly ? a.allowedModelEndpoints.filter(item => b.allowedModelEndpoints.includes(item)) : a.localModelOnly ? a.allowedModelEndpoints : b.allowedModelEndpoints
  return { lane: LANE_ORDER[a.lane] >= LANE_ORDER[b.lane] ? a.lane : b.lane, accounts: [...new Set([...a.accounts, ...b.accounts])],
    localModelOnly: a.localModelOnly || b.localModelOnly, allowedModelEndpoints: endpoints }
}
// The calling profile's model routes as the plugin resolved them ({ complete, routes: [{ key, endpoint }] }, from the
// authenticated broker frame). Allowed only when the list is complete and every endpoint is exactly allowed.
export function modelRoutesVerdict(models, allowed = []) {
  if (!models || models.complete !== true || !Array.isArray(models.routes) || !models.routes.length) return { ok: false, routeKey: models?.routes?.find?.(route => route?.endpoint === null)?.key ?? null, reason: 'unknown' }
  for (const route of models.routes) {
    let endpoint = null
    try { endpoint = route.endpoint === null ? null : normalizeModelEndpoint(route.endpoint) } catch { endpoint = null }
    if (endpoint === null || !allowed.includes(endpoint)) return { ok: false, routeKey: route.key, reason: 'not_allowed' }
  }
  return { ok: true }
}
// 0.4.6: every route the verdict above would refuse (same comparison), for diagnostics: key, the normalized endpoint
// and its host (kept inside the extension for the panel), why it failed, and its class: 'local' (this computer) or
// 'remote' (0.4.6 review: the class, never the host, is what the model is told). A missing or incomplete route list is
// one 'model_routes' entry. At most 32 entries; a route is never dropped for its host's spelling.
export const ROUTE_FAIL_REASONS = Object.freeze(['not_listed', 'unresolved', 'routes_unknown', 'auto', 'bare_model', 'no_provider', 'unknown_provider', 'no_url',
  'invalid_url', 'external_memory', 'conflicting_url', 'main_not_pinned', 'unsupported', 'dynamic_endpoint', 'provider_alias',
  'conflicting_provider', 'disabled_provider', 'vision_fallback'])
export const MAX_FAILING_ROUTES = 32
// localhost, 127.0.0.0/8 and ::1: an endpoint on this computer (re-review N8: not *.localhost, which only some
// resolvers map to loopback).
export function isLoopbackEndpoint(endpoint) {
  let host
  try { host = new URL(endpoint).hostname.toLowerCase() } catch { return false }
  if (host === 'localhost' || host === '[::1]') return true
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
}
export function modelRoutesFailing(models, allowed = []) {
  if (!models || models.complete !== true || !Array.isArray(models.routes) || !models.routes.length) return [{ key: 'model_routes', endpoint: null, host: null, reason: 'routes_unknown', class: null }]
  const out = []
  for (const route of models.routes) {
    let endpoint = null
    try { endpoint = route.endpoint === null ? null : normalizeModelEndpoint(route.endpoint) } catch { endpoint = null }
    if (endpoint !== null && allowed.includes(endpoint)) continue
    const reason = endpoint !== null ? 'not_listed' : ROUTE_FAIL_REASONS.slice(3).includes(route.reason) ? route.reason : 'unresolved'
    out.push({ key: route.key, endpoint, host: endpoint === null ? null : new URL(endpoint).host, reason, class: endpoint === null ? null : isLoopbackEndpoint(endpoint) ? 'local' : 'remote' })
    if (out.length >= MAX_FAILING_ROUTES) break
  }
  return out
}

const isWeb = raw => { try { return ['http:', 'https:'].includes(new URL(raw).protocol) } catch { return false } }

// Decide whether a profile's grants cover an action that would otherwise ask.
// target: { url, tabs, contentDetail: { risky, sensitive, destination, clipboardRead? } } built locally by the worker.
export function grantCovers(tool, parameters = {}, target = {}, grants = []) {
  if (!Array.isArray(grants) || !grants.length) return false
  if (ALWAYS_ASK_TOOLS.includes(tool)) return false
  // B1: paste without explicit string text is a clipboard read; never grant-covered, whatever the preflight says.
  if (readsClipboard(tool, parameters)) return false
  if (NAVIGATION_TOOLS.includes(tool)) {
    // tabs.create without a URL opens a blank tab: nothing to grant, policy decides.
    if (typeof parameters.url !== 'string') return false
    if (!isWeb(parameters.url) || !isGrantedUrl(parameters.url, grants)) return false
    // Navigating an existing tab away from a web page needs that page's origin granted too.
    if (tool === 'chrome.navigate' && Number.isFinite(Number(parameters.tabId)) && isWeb(target.url)) return isGrantedUrl(target.url, grants)
    return true
  }
  if (tool === 'chrome.tabs.close') {
    const tabs = Array.isArray(target.tabs) ? target.tabs : []
    return tabs.length > 0 && tabs.every(tab => isWeb(tab?.url) && isGrantedUrl(tab.url, grants))
  }
  if (!isWeb(target.url) || !isGrantedUrl(target.url, grants)) return false
  if (GRANT_PREFLIGHT_TOOLS.includes(tool)) {
    const detail = target.contentDetail
    // Missing or failed classification is never covered. Sensitive (password/payment/OTP target or
    // sensitive-page submit) is decided independently of the destination and is never covered (B2).
    if (!detail || typeof detail !== 'object' || detail.sensitive !== false || detail.clipboardRead === true) return false
    if (detail.destination != null && !(isWeb(detail.destination) && isGrantedUrl(detail.destination, grants))) return false
  }
  return true
}
