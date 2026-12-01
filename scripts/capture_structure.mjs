#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// 0.4.0 Mail Lane, Phase 0: a STRUCTURE-ONLY capture of a signed-in web page (Outlook on the web first), so site
// adapters can be anchored on the real DOM without page content ever reaching a model or a builder.
//
// What leaves the page: tag names, roles, attribute NAMES, open shadow roots and same-origin frames, and text as
// "len:N" only. Attribute VALUES are kept only for an allowlist the adapter anchors on (role, type, data-testid,
// data-automationid, data-automation-type, known command/toolbar ids, aria boolean/state values), and even those
// are replaced by a keyed hash when they look like data (an @, a digit run longer than 6, long or spaced values).
// Every other id, class and data-* value is HMAC-hashed with a local key (never written, never sent); text-like
// attributes (aria-label, title, placeholder, alt, value) become "len:N"; URLs become origin + route template.
// The result is leak-checked before anything is written: an email address, a digit run longer than 6, a denied
// domain or any --deny string anywhere in it stops the run and writes nothing.
//
// Run it from a terminal (no model reads the output raw), against a Chrome started with a debugging port:
//   node scripts/capture_structure.mjs --cdp http://127.0.0.1:9333 --target outlook.office.com --out <dir> \
//        --deny-domain example.com [--deny "Some Name"]...
// It only reads the DOM: no clicks, no keys, no navigation (so nothing is marked read and no draft is created).
import { createHmac, randomBytes } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

export const VALUE_ALLOWLIST = Object.freeze(['role', 'type', 'data-testid', 'data-automationid', 'data-automation-type', 'contenteditable', 'tabindex', 'aria-level'])
export const ARIA_STATE = Object.freeze(['aria-expanded', 'aria-selected', 'aria-hidden', 'aria-checked', 'aria-pressed', 'aria-disabled', 'aria-busy', 'aria-modal', 'aria-haspopup', 'aria-multiselectable', 'aria-readonly', 'aria-required'])
export const TEXT_ATTRIBUTES = Object.freeze(['aria-label', 'aria-description', 'aria-roledescription', 'aria-valuetext', 'aria-placeholder', 'title', 'placeholder', 'alt', 'value', 'label', 'summary', 'content'])
export const URL_ATTRIBUTES = Object.freeze(['href', 'src', 'action', 'formaction', 'srcset', 'poster', 'data', 'cite'])
// Known OWA command / toolbar / structure ids (Phase 0 confirms them); anything else is hashed.
export const ID_ALLOW = /^(?:mectrl_[A-Za-z_]{1,40}|topSearchInput|divRplyFwdMsg|appendonsend|O365_[A-Za-z_]{1,40}|[A-Za-z]{2,30}(?:Button|Command|Toolbar|Menu|Pane|Region))$/
const LOOKS_LIKE_DATA = value => /@|\d{7,}|\s{2,}/.test(value) || value.length > 64 || /\s/.test(value.trim())
const STATE_VALUE = /^(?:true|false|mixed|menu|listbox|tree|grid|dialog|[0-9]{1,2})$/

// Runs INSIDE the page (Runtime.evaluate on an isolated world): serializes structure; text never leaves as text.
// Must not use anything outside its own body. Returns raw attribute values only for the caller to reduce.
export function collectInPage(root, limits = { maxNodes: 60000, maxDepth: 200 }) {
  let count = 0
  const frames = []
  const walk = (node, depth) => {
    if (!node || count >= limits.maxNodes || depth > limits.maxDepth) return null
    if (node.nodeType === 3) { const length = String(node.data ?? node.textContent ?? '').trim().length; return length ? { text: length } : null }
    if (node.nodeType !== 1 && node.nodeType !== 11 && node.nodeType !== 9) return null
    count++
    if (node.nodeType === 9) return { tag: '#document', children: [...(node.childNodes || [])].map(child => walk(child, depth + 1)).filter(Boolean) }
    const out = { tag: node.nodeType === 11 ? '#shadow-root' : String(node.tagName || '').toLowerCase(), attrs: {} }
    for (const attr of node.attributes ? [...node.attributes] : []) out.attrs[attr.name] = String(attr.value)
    if (out.tag === 'input' || out.tag === 'textarea') delete out.attrs.value   // never the field value
    const children = [...(node.childNodes || [])].map(child => walk(child, depth + 1)).filter(Boolean)
    if (children.length) out.children = children
    if (node.shadowRoot) out.shadow = walk(node.shadowRoot, depth + 1)
    if (out.tag === 'iframe' || out.tag === 'frame') {
      let doc = null
      try { doc = node.contentDocument } catch { doc = null }
      if (doc) out.frame = walk(doc.documentElement || doc, depth + 1)
      else frames.push(true)
      out.sameOrigin = !!doc
    }
    return out
  }
  const tree = walk(root, 0)
  return { tree, nodes: count, truncated: count >= limits.maxNodes, crossOriginFrames: frames.length }
}

// Keyed hash written with the letters a-p only (no digits), so a hash can never look like a digit run.
export function makeHasher(key = randomBytes(32)) {
  return value => 'h:' + [...createHmac('sha256', key).update(String(value)).digest('hex').slice(0, 12)].map(c => String.fromCharCode(97 + parseInt(c, 16))).join('')
}
// origin + route template: data-looking path segments become ":id"; query and fragment are dropped.
export function routeTemplate(raw) {
  let url
  try { url = new URL(raw) } catch { return 'url:opaque' }
  if (!['http:', 'https:'].includes(url.protocol)) return `${url.protocol}[opaque]`
  const segments = url.pathname.split('/').map(segment => {
    if (!segment) return segment
    let decoded = segment
    try { decoded = decodeURIComponent(segment) } catch { decoded = segment }
    return decoded.length > 24 || /\d{4,}|@|[=+%]/.test(decoded) || !/^[A-Za-z][A-Za-z0-9_-]*$/.test(decoded) ? ':id' : decoded
  })
  return url.origin + segments.join('/')
}
// Reduce one collected element's attributes to names + allowed values.
// URLs keep their route template only on the captured page's own origin(s); any other destination is hashed.
export function reduceAttributes(attrs, hash, keepOrigins = []) {
  const out = {}
  for (const [name, raw] of Object.entries(attrs || {})) {
    const value = String(raw)
    if (VALUE_ALLOWLIST.includes(name)) out[name] = LOOKS_LIKE_DATA(value) ? hash(value) : value
    else if (ARIA_STATE.includes(name)) out[name] = STATE_VALUE.test(value) ? value : `len:${value.length}`
    else if (name === 'id') out[name] = ID_ALLOW.test(value) && !LOOKS_LIKE_DATA(value) ? value : hash(value)
    else if (TEXT_ATTRIBUTES.includes(name) || name.startsWith('on')) out[name] = `len:${value.length}`
    else if (URL_ATTRIBUTES.includes(name)) { const template = routeTemplate(value); out[name] = keepOrigins.some(origin => template === origin || template.startsWith(origin + '/')) ? template : hash(value) }
    else if (name === 'class') out[name] = value.split(/\s+/).filter(Boolean).map(hash).join(' ')
    else out[name] = value === '' ? '' : hash(value)   // data-*, name, for, aria-labelledby/controls, style ...
  }
  return out
}
export function reduceTree(node, hash, keepOrigins = []) {
  if (!node) return null
  if (Object.hasOwn(node, 'text')) return `len:${node.text}`
  const out = { tag: /^[#a-z][a-z0-9-]{0,40}$/.test(node.tag) ? node.tag : hash(node.tag) }
  if (node.attrs && Object.keys(node.attrs).length) out.attrs = reduceAttributes(node.attrs, hash, keepOrigins)
  if (node.children) out.children = node.children.map(child => reduceTree(child, hash, keepOrigins)).filter(Boolean)
  if (node.shadow) out.shadow = reduceTree(node.shadow, hash, keepOrigins)
  if (node.frame) out.frame = reduceTree(node.frame, hash, keepOrigins)
  if (typeof node.sameOrigin === 'boolean') out.sameOrigin = node.sameOrigin
  return out
}
export const DEFAULT_LEAK_PATTERNS = Object.freeze([/@/, /\d{7,}/])
// Every string that leaves: no email-like @, no digit run > 6, no denied domain, no denied string (case-insensitive).
export function leakCheck(value, { deny = [], denyDomains = [] } = {}) {
  const text = JSON.stringify(value)
  const hits = []
  for (const pattern of DEFAULT_LEAK_PATTERNS) if (pattern.test(text)) hits.push(String(pattern))
  const lower = text.toLowerCase()
  for (const domain of denyDomains) if (domain && lower.includes(String(domain).toLowerCase())) hits.push(`domain:${domain.length}`)
  for (const item of deny) if (item && lower.includes(String(item).toLowerCase())) hits.push(`deny:${String(item).length}`)
  return hits
}
export function skeleton(collected, { hash = makeHasher(), origin = null } = {}) {
  return { version: 1, origin: origin ? routeTemplate(origin) : null, nodes: collected.nodes, truncated: collected.truncated,
    crossOriginFrames: collected.crossOriginFrames, tree: reduceTree(collected.tree, hash, origin ? [new URL(origin).origin] : []) }
}

// ---- CDP runner -----------------------------------------------------------------------------------------
function args(argv) {
  const out = { deny: [], denyDomains: [] }
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i], value = argv[i + 1]
    if (key === '--cdp') { out.cdp = value; i++ } else if (key === '--target') { out.target = value; i++ } else if (key === '--out') { out.out = value; i++ }
    else if (key === '--deny') { out.deny.push(value); i++ } else if (key === '--deny-domain') { out.denyDomains.push(value); i++ }
    else throw new Error(`Unknown argument ${key}`)
  }
  if (!out.cdp || !out.target || !out.out) throw new Error('Usage: capture_structure.mjs --cdp http://127.0.0.1:PORT --target <url part> --out <dir> [--deny-domain d] [--deny s]')
  return out
}
async function cdpSession(endpoint) {
  const socket = new WebSocket(endpoint)
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = () => reject(new Error('CDP connection failed')) })
  let id = 0
  const waiting = new Map()
  socket.onmessage = event => { const message = JSON.parse(event.data); const entry = waiting.get(message.id); if (entry) { waiting.delete(message.id); message.error ? entry.reject(new Error(message.error.message)) : entry.resolve(message.result) } }
  return { send: (method, params = {}) => new Promise((resolve, reject) => { const n = ++id; waiting.set(n, { resolve, reject }); socket.send(JSON.stringify({ id: n, method, params })) }), close: () => socket.close() }
}
export async function main(argv = process.argv.slice(2)) {
  const options = args(argv)
  const list = await (await fetch(`${options.cdp.replace(/\/$/, '')}/json/list`)).json()
  const target = list.find(item => item.type === 'page' && String(item.url).includes(options.target))
  if (!target) throw new Error('No page target matches --target')
  const session = await cdpSession(target.webSocketDebuggerUrl)
  try {
    const tree = await session.send('Page.getFrameTree')
    const world = await session.send('Page.createIsolatedWorld', { frameId: tree.frameTree.frame.id, worldName: 'sidecar-structure', grantUniveralAccess: false })
    const evaluated = await session.send('Runtime.evaluate', { contextId: world.executionContextId, returnByValue: true,
      expression: `(${collectInPage.toString()})(document.documentElement)` })
    if (evaluated.exceptionDetails) throw new Error('The page serializer failed')
    const frameOrigins = new Set()
    const visit = node => { try { frameOrigins.add(new URL(node.frame.url).origin) } catch { frameOrigins.add('opaque') } for (const child of node.childFrames || []) visit(child) }
    visit(tree.frameTree)
    const result = { ...skeleton(evaluated.result.value, { origin: target.url }), frameOrigins: [...frameOrigins].sort() }
    const hits = leakCheck(result, options)
    if (hits.length) { console.error(`Leak check failed (${hits.join(', ')}); nothing was written. Fix the script, never the output.`); return 2 }
    await mkdir(options.out, { recursive: true })
    await writeFile(join(options.out, 'skeleton.json'), JSON.stringify(result, null, 1) + '\n', { mode: 0o600 })
    console.log(`Wrote structure only: ${result.nodes} nodes, ${result.crossOriginFrames} cross-origin frames, leak check clean.`)
    return 0
  } finally { session.close() }
}
if (import.meta.url === pathToFileURL(process.argv[1] || '').href) main().then(code => { process.exitCode = code }, error => { console.error(error.message); process.exitCode = 1 })
