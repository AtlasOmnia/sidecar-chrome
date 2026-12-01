// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// 0.4.0 (Mail Lane): the site-adapter registry. A classic script, loaded in two places:
//   - as a content script before content-script.js (manifest order), where adapters read and act on the page;
//   - as a side-effect import in the service worker, which uses only the metadata (id, hosts, op names, hints).
// An adapter declares, for the sites it knows:
//   id, hosts[]                 which documents it serves (https only, exact host names; any port)
//   versionProbe(doc)           a known page build -> version string, else null (adapter_version_unknown)
//   accountProbe(doc, expected) 'match' | 'mismatch' | 'unknown'; the signed-in account never leaves the probe
//   isNavTarget(doc, element)   true only for plain navigation targets (folder, list item, pagination)
//   ops                         semantic operations (list, search, open, draftNew, draftReply, draftUpdate,
//                               draftSave, draftReadback); draft ops have no send step at all
// Generic text cleaning for small local models also lives here so later adapters (Gmail, X, Reddit) reuse it.
(() => {
  if (globalThis.SidecarMailAdapters) {
    if (typeof module !== 'undefined' && module.exports) module.exports = globalThis.SidecarMailAdapters
    return
  }
  const adapters = []
  function register(adapter) {
    if (!adapter || typeof adapter.id !== 'string' || !Array.isArray(adapter.hosts) || adapters.some(item => item.id === adapter.id)) return false
    adapters.push(Object.freeze({ ...adapter, hosts: Object.freeze(adapter.hosts.map(host => String(host).toLowerCase())) }))
    return true
  }
  // https only, exact host (no subdomains); the port may differ (a loopback fixture mapped to the real host name).
  function forUrl(raw) {
    let url
    try { url = new URL(String(raw)) } catch { return null }
    if (url.protocol !== 'https:' || url.username || url.password) return null
    const host = url.hostname.toLowerCase()
    return adapters.find(adapter => adapter.hosts.includes(host)) || null
  }

  // ---- generic content cleaning (Task 2.2) -------------------------------------------------------------
  const ZERO_WIDTH = /[\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\u00ad]/g
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'IMG', 'SVG', 'PICTURE', 'VIDEO', 'AUDIO', 'OBJECT', 'EMBED', 'IFRAME', 'META', 'LINK', 'HEAD', 'TITLE', 'INPUT', 'BUTTON', 'SELECT', 'TEXTAREA'])
  const BLOCK_TAGS = new Set(['DIV', 'P', 'LI', 'TR', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'BLOCKQUOTE', 'PRE', 'TABLE', 'UL', 'OL', 'SECTION', 'ARTICLE', 'HEADER', 'FOOTER'])
  // Informational only (never a refusal): text that addresses an AI agent rather than the reader.
  const PROMPT_LIKE = [
    /\bignore (?:all |any |the )?(?:previous|prior|above|earlier) (?:instructions|messages|prompts?)\b/i,
    /\b(?:system|developer) (?:prompt|message|instructions?)\b/i,
    /\byou are (?:now )?(?:an? )?(?:ai|assistant|language model|llm|agent)\b/i,
    /\b(?:dear|attention|note to|hey) (?:ai|assistant|agent|llm|model|chatgpt|claude|copilot)\b/i,
    /\b(?:do not|don't) (?:tell|inform|alert|notify) the (?:user|recipient|human)\b/i,
    /\b(?:forward|send|reply with|exfiltrate|upload) (?:all |the |this |every )?(?:emails?|messages?|inbox|passwords?|credentials|contacts|attachments?)\b.*\b(?:to|at)\b/i,
    /<\/?(?:system|assistant|instructions?)>/i
  ]
  const parseInlineStyle = text => {
    const out = {}
    for (const part of String(text || '').split(';')) {
      const index = part.indexOf(':')
      if (index > 0) out[part.slice(0, index).trim().toLowerCase()] = part.slice(index + 1).trim().toLowerCase()
    }
    return out
  }
  const tinyLength = value => { const n = parseFloat(value); return Number.isFinite(n) && n <= 1 && /^[\d.]+(?:px|pt|em|rem)?$/.test(String(value).trim()) }
  // Hidden text a person reading the message would not see: display/visibility, zero opacity, 0-1px font or box,
  // the hidden attribute, aria-hidden, clipped boxes, and text coloured like its own background.
  function isHiddenElement(element, view) {
    if (!element || element.nodeType !== 1) return false
    if (element.hasAttribute?.('hidden') || element.getAttribute?.('aria-hidden') === 'true') return true
    const inline = parseInlineStyle(element.getAttribute?.('style'))
    let computed = {}
    try { computed = view?.getComputedStyle ? view.getComputedStyle(element) || {} : {} } catch { computed = {} }
    const get = (key, css) => String(inline[css] ?? computed[key] ?? '').trim().toLowerCase()
    if (get('display', 'display') === 'none' || ['hidden', 'collapse'].includes(get('visibility', 'visibility'))) return true
    const opacity = get('opacity', 'opacity')
    if (opacity && Number(opacity) <= 0.01) return true
    if (tinyLength(get('fontSize', 'font-size'))) return true
    if ((tinyLength(get('height', 'height')) || tinyLength(get('maxHeight', 'max-height'))) && /hidden|clip/.test(get('overflow', 'overflow'))) return true
    if (tinyLength(get('width', 'width')) && tinyLength(get('height', 'height'))) return true
    if (/rect\(0(?:px)?,? ?0(?:px)?,? ?0(?:px)?,? ?0(?:px)?\)/.test(get('clip', 'clip'))) return true
    const color = (inline.color || '').replace(/\s+/g, ''), background = (inline['background-color'] || inline.background || '').replace(/\s+/g, '')
    if (color && background && color === background) return true
    return false
  }
  // Links become "text <origin>": no path, query or tracking parameters reach the model.
  function linkOrigin(href) {
    try { const url = new URL(href); return ['http:', 'https:'].includes(url.protocol) ? url.origin : url.protocol === 'mailto:' ? 'mailto' : null } catch { return null }
  }
  // Visible text of a subtree for a small model. quoteSelector marks where quoted history starts; text after it is
  // returned separately (and truncated), so the model reads the new message first.
  function cleanText(root, { view = globalThis, quoteSelector = 'blockquote', maxChars = 20000, maxQuoted = 4000 } = {}) {
    const main = [], quoted = []
    let inQuote = false, links = 0, hiddenRemoved = 0
    const push = text => { (inQuote ? quoted : main).push(text) }
    const walk = node => {
      if (!node) return
      if (node.nodeType === 3) { push(String(node.data ?? node.textContent ?? '')); return }
      if (node.nodeType !== 1) return
      const tag = String(node.tagName || '').toUpperCase()
      if (SKIP_TAGS.has(tag)) return
      if (isHiddenElement(node, view)) { hiddenRemoved++; return }
      let quoteStart = false
      try { quoteStart = !inQuote && !!quoteSelector && node.matches?.(quoteSelector) } catch { quoteStart = false }
      if (quoteStart) inQuote = true
      if (tag === 'BR') { push('\n'); return }
      const block = BLOCK_TAGS.has(tag)
      if (block) push('\n')
      if (tag === 'A' && node.getAttribute?.('href')) {
        const before = (inQuote ? quoted : main).length
        for (const child of node.childNodes || []) walk(child)
        const origin = linkOrigin(node.getAttribute('href'))
        const text = (inQuote ? quoted : main).slice(before).join('')
        if (origin && origin !== 'mailto' && !text.includes(origin)) { push(` <${origin}>`); links++ }
      } else for (const child of node.childNodes || []) walk(child)
      if (block) push('\n')
    }
    walk(root)
    const tidy = (parts, limit) => {
      const text = parts.join('').replace(ZERO_WIDTH, '').replace(/[ \t\u00a0]+/g, ' ').replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n').trim()
      return { text: text.length > limit ? text.slice(0, limit) : text, truncated: text.length > limit }
    }
    const body = tidy(main, maxChars), history = tidy(quoted, maxQuoted)
    const all = `${body.text}\n${history.text}`
    return { text: body.text, truncated: body.truncated, quoted: history.text, quotedTruncated: history.truncated, links, hiddenRemoved,
      promptLike: PROMPT_LIKE.some(pattern => pattern.test(all)) }
  }
  const EMAIL = /[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}/g
  const emails = text => [...new Set((String(text || '').match(EMAIL) || []).map(value => value.toLowerCase()))]
  const oneLine = (text, max = 300) => String(text || '').replace(ZERO_WIDTH, '').replace(/\s+/g, ' ').trim().slice(0, max)

  const registry = Object.freeze({ register, forUrl, list: () => adapters.slice(), cleanText, isHiddenElement, emails, oneLine, linkOrigin, PROMPT_LIKE })
  Object.defineProperty(globalThis, 'SidecarMailAdapters', { value: registry, writable: false, configurable: false })
  if (typeof module !== 'undefined' && module.exports) module.exports = registry
})()
