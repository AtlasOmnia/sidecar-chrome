// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R23: a small DOM fixture with real tree semantics (text nodes, inherited contenteditable,
// Selection/Range, focus, bubbling events, document.execCommand's default editing) for rich-text
// typing. Editor simulations model what real libraries were observed to do in Chrome for Testing
// (Draft.js on React 18: claims paste, renders on a later task; Lexical: claims paste and
// beforeinput; ProseMirror/Slate-like: beforeinput only; plain contenteditable: browser default).
// Not a live browser: the real-library check is the isolated live run in the evidence receipt.
const vm = require('node:vm')
const readContentScript = require('./content-script-source')

const BLOCKS = new Set(['div', 'p', 'li', 'h1', 'h2', 'blockquote'])

function createRichTextDom({ href = 'https://fixture.invalid/compose' } = {}) {
  const documentListeners = {}
  let activeElement = null
  const selection = {
    ranges: [],
    get rangeCount() { return this.ranges.length },
    getRangeAt(index) { if (!this.ranges[index]) throw new Error('IndexSizeError'); return this.ranges[index] },
    removeAllRanges() { this.ranges = [] },
    addRange(range) { this.ranges = [range] },
    get anchorNode() { return this.ranges[0]?.startContainer || null },
    get focusNode() { return this.ranges[0]?.endContainer || null },
    get isCollapsed() { const r = this.ranges[0]; return !r || (r.startContainer === r.endContainer && r.startOffset === r.endOffset) },
    toString() { return this.ranges[0] ? this.ranges[0].toString() : '' }
  }

  class Node {
    constructor() { this.parentNode = null; this.listeners = {} }
    get parentElement() { return this.parentNode instanceof Element ? this.parentNode : null }
    // R30: open/closed shadow roots (ShadowRoot below): connected through the host; getRootNode is the shadow root.
    get isConnected() { let n = this; for (;;) { while (n.parentNode) n = n.parentNode; if (n instanceof ShadowRoot) n = n.host; else return n === root } }
    getRootNode() { let n = this; while (n.parentNode) n = n.parentNode; return n instanceof ShadowRoot ? n : doc }
    addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener) }
    removeEventListener(type, listener) { this.listeners[type] = (this.listeners[type] || []).filter(l => l !== listener) }
    dispatchEvent(event) {
      if (!event.target) event.target = this
      const path = []
      for (let n = this; n; n = n.parentNode) path.push(n)
      for (const listener of documentListeners[event.type] || []) if (listener.capture) listener.fn(event)
      for (const [index, node] of path.entries()) {
        if (index > 0 && !event.bubbles) break
        event.currentTarget = node
        for (const listener of [...(node.listeners[event.type] || [])]) listener.call(node, event)
        if (event.propagationStopped) break
      }
      if (event.bubbles && !event.propagationStopped) for (const listener of documentListeners[event.type] || []) if (!listener.capture) listener.fn(event)
      return !event.defaultPrevented
    }
  }
  class Text extends Node {
    constructor(data) { super(); this.nodeType = 3; this.data = String(data) }
    get textContent() { return this.data }
    set textContent(value) { this.data = String(value) }
    get length() { return this.data.length }
    contains(node) { return node === this }
  }
  class Element extends Node {
    constructor(tag, attrs = {}) {
      super()
      this.nodeType = 1
      this.tagName = tag.toUpperCase()
      this.attrs = { ...attrs }
      this.childNodes = []
      this.focusCalls = 0
      this.disabled = false
      this.hidden = false
      this.readOnly = false
      this.tabIndex = 0
      this.type = attrs.type || ''
    }
    get id() { return this.attrs.id || '' }
    get name() { return this.attrs.name || '' }
    get className() { return this.attrs.class || '' }
    get children() { return this.childNodes.filter(n => n instanceof Element) }
    get contentEditable() { return this.attrs.contenteditable ?? 'inherit' }
    get isContentEditable() {
      const value = this.attrs.contenteditable
      if (value !== undefined) return ['', 'true', 'plaintext-only'].includes(String(value).toLowerCase())
      return this.parentElement ? this.parentElement.isContentEditable : false
    }
    getAttribute(name) { return Object.hasOwn(this.attrs, name) ? this.attrs[name] : null }
    hasAttribute(name) { return Object.hasOwn(this.attrs, name) }
    setAttribute(name, value) { this.attrs[name] = String(value) }
    removeAttribute(name) { delete this.attrs[name] }
    get attributes() { return Object.entries(this.attrs).map(([name, value]) => ({ name, value })) }
    appendChild(child) { if (child.parentNode) child.parentNode.removeChild(child); child.parentNode = this; this.childNodes.push(child); return child }
    insertBefore(child, ref) { if (child.parentNode) child.parentNode.removeChild(child); child.parentNode = this; const i = this.childNodes.indexOf(ref); this.childNodes.splice(i < 0 ? this.childNodes.length : i, 0, child); return child }
    removeChild(child) { this.childNodes = this.childNodes.filter(n => n !== child); child.parentNode = null; return child }
    replaceWith(node) { const parent = this.parentNode; parent.insertBefore(node, this); parent.removeChild(this) }
    replaceChildren(...nodes) { for (const n of this.childNodes) n.parentNode = null; this.childNodes = []; for (const n of nodes) this.appendChild(n) }
    contains(node) { for (let n = node; n; n = n.parentNode) if (n === this) return true; return false }
    get textContent() { return this.childNodes.map(n => n.textContent).join('') }
    set textContent(value) { this.replaceChildren(...(value ? [new Text(value)] : [])) }
    get innerText() {
      const out = []
      const walk = (node, top) => {
        if (node instanceof Text) { out.push(node.data); return }
        const tag = node.tagName.toLowerCase()
        if (tag === 'br') { out.push('\n'); return }
        const block = !top && BLOCKS.has(tag)
        if (block && out.length && !out[out.length - 1].endsWith('\n')) out.push('\n')
        node.childNodes.forEach(child => walk(child, false))
        if (block && out.length && !out[out.length - 1].endsWith('\n')) out.push('\n')
      }
      walk(this, true)
      return out.join('').replace(/\n$/, '')
    }
    get value() { return this._value }
    set value(v) { this._value = v }
    getBoundingClientRect() { return { x: 0, y: 0, width: 300, height: 40, left: 0, top: 0, right: 300, bottom: 40 } }
    focus() { this.focusCalls++; activeElement = this }
    blur() { if (activeElement === this) activeElement = body }
    click() {}
    matches(selector) { return matches(this, selector) }
    closest(selector) { for (let n = this; n instanceof Element; n = n.parentElement) if (matches(n, selector)) return n; return null }
    querySelectorAll(selector) {
      const result = []
      const walk = node => { for (const child of node.children) { if (matches(child, selector)) result.push(child); walk(child) } }
      walk(this)
      return result
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null }
    cloneNode(deep) { const copy = new Element(this.tagName, this.attrs); if (deep) this.childNodes.forEach(c => copy.appendChild(c instanceof Text ? new Text(c.data) : c.cloneNode(true))); return copy }
    get outerHTML() { return `<${this.tagName.toLowerCase()}>${this.textContent}</${this.tagName.toLowerCase()}>` }
    attachShadow({ mode = 'open' } = {}) { this._shadow = new ShadowRoot(this, mode); return this._shadow }
    get shadowRoot() { return this._shadow && this._shadow.mode === 'open' ? this._shadow : null }
    set shadowRoot(value) { this._shadow = value }
  }
  // R30: a shadow root is a node, not an element: its top children have parentElement null, document
  // queries and Element.closest do not cross into or out of it, document.contains() is false for its nodes.
  class ShadowRoot extends Node {
    constructor(host, mode) { super(); this.nodeType = 11; this.host = host; this.mode = mode; this.childNodes = [] }
    get children() { return this.childNodes.filter(n => n instanceof Element) }
    get textContent() { return this.childNodes.map(n => n.textContent).join('') }
    getElementById(id) { return this.querySelector('#' + id) }
  }
  for (const m of ['appendChild', 'insertBefore', 'removeChild', 'replaceChildren', 'contains', 'querySelectorAll', 'querySelector'])
    ShadowRoot.prototype[m] = Element.prototype[m]
  // Compound selectors (tag, #id, [attr], [attr=v], R28: [attr*=v] / [attr^=v]) joined by the
  // descendant combinator (R28: `article a[href*="/status/"]`); anything else matches nothing.
  function matchesCompound(element, s) {
    if (s === '*') return true
    const m = s.match(/^([a-z0-9]*)(?:#([\w-]+))?((?:\[[^\]]+\])*)$/i)
    if (!m) return false
    if (m[1] && element.tagName.toLowerCase() !== m[1].toLowerCase()) return false
    if (m[2] && element.id !== m[2]) return false
    for (const [, attr] of (m[3] || '').matchAll(/\[([^\]]+)\]/g)) {
      const [, name, op, raw] = attr.match(/^([^*^=]+)([*^]?=)?(.*)$/)
      if (!element.hasAttribute(name)) return false
      if (!op) continue
      const actual = String(element.getAttribute(name)), wanted = raw.replace(/^["']|["']$/g, '')
      if (op === '=' ? actual !== wanted : op === '*=' ? !actual.includes(wanted) : !actual.startsWith(wanted)) return false
    }
    return true
  }
  function matches(element, selector) {
    if (selector === ':disabled') return false
    return String(selector).split(',').some(part => {
      const tokens = part.trim().match(/(?:[^\s[]+|\[[^\]]*\])+/g) || []
      if (!tokens.length || !matchesCompound(element, tokens[tokens.length - 1])) return false
      let ancestor = element.parentElement
      for (let i = tokens.length - 2; i >= 0; i--) {
        while (ancestor && !matchesCompound(ancestor, tokens[i])) ancestor = ancestor.parentElement
        if (!ancestor) return false
        ancestor = ancestor.parentElement
      }
      return true
    })
  }
  class Range {
    constructor() { this.startContainer = null; this.startOffset = 0; this.endContainer = null; this.endOffset = 0 }
    setStart(node, offset) { this.startContainer = node; this.startOffset = offset }
    setEnd(node, offset) { this.endContainer = node; this.endOffset = offset }
    selectNodeContents(node) { this.setStart(node, 0); this.setEnd(node, node instanceof Text ? node.length : node.childNodes.length) }
    collapse(toStart) { if (toStart) this.setEnd(this.startContainer, this.startOffset); else this.setStart(this.endContainer, this.endOffset) }
    get collapsed() { return this.startContainer === this.endContainer && this.startOffset === this.endOffset }
    get commonAncestorContainer() { for (let n = this.startContainer; n; n = n.parentNode) if (n.contains(this.endContainer)) return n; return null }
    cloneRange() { const r = new Range(); r.setStart(this.startContainer, this.startOffset); r.setEnd(this.endContainer, this.endOffset); return r }
    toString() { return this.collapsed ? '' : (this.commonAncestorContainer?.textContent || '') }
    getBoundingClientRect() { return { x: 0, y: 0, width: 1, height: 1, left: 0, top: 0, right: 1, bottom: 1 } }
  }
  class Event {
    constructor(type, init = {}) { this.type = type; this.bubbles = !!init.bubbles; this.cancelable = !!init.cancelable; this.composed = !!init.composed; this.defaultPrevented = false; this.isTrusted = false }
    preventDefault() { if (this.cancelable) this.defaultPrevented = true }
    stopPropagation() { this.propagationStopped = true }
  }
  class InputEvent extends Event { constructor(type, init = {}) { super(type, init); this.inputType = init.inputType || ''; this.data = init.data ?? null; this.dataTransfer = init.dataTransfer || null } }
  class DataTransfer { constructor() { this.store = {} } setData(type, value) { this.store[type] = String(value) } getData(type) { return this.store[type] ?? '' } get types() { return Object.keys(this.store) } }
  class ClipboardEvent extends Event { constructor(type, init = {}) { super(type, init); this.clipboardData = init.clipboardData || null } }
  class KeyboardEvent extends Event { constructor(type, init = {}) { super(type, init); Object.assign(this, { key: init.key, code: init.code }) } }

  const root = new Element('html')
  const body = root.appendChild(new Element('body'))
  activeElement = body
  const editingHostOf = node => {
    let el = node instanceof Element ? node : node?.parentElement
    if (!el || !el.isContentEditable) return null
    while (el.parentElement && el.parentElement.isContentEditable) el = el.parentElement
    return el
  }
  // Browser-default editing at the current selection; the beforeinput it fires is trusted.
  const trusted = (event) => { Object.defineProperty(event, 'isTrusted', { value: true }); return event }
  const lastText = host => { let found = null; const walk = n => { for (const c of n.childNodes) { if (c instanceof Text) found = c; else walk(c) } }; walk(host); return found }
  const execLog = []
  function execCommand(command, _ui, value) {
    execLog.push(command)
    const range = selection.ranges[0]
    const host = range && editingHostOf(range.startContainer)
    if (!host || !host.contains(range.endContainer) || !(activeElement === host || host.contains(activeElement))) return false
    const inputType = { insertText: 'insertText', insertParagraph: 'insertParagraph', insertLineBreak: 'insertLineBreak', delete: 'deleteContentBackward' }[command]
    if (!inputType) return false
    const before = trusted(new InputEvent('beforeinput', { inputType, data: command === 'insertText' ? value : null, bubbles: true, cancelable: true, composed: true }))
    if (!range.startContainer.dispatchEvent(before)) return true
    const fullSelection = range.startContainer === host && range.startOffset === 0 && range.endContainer === host && range.endOffset === host.childNodes.length
    if (fullSelection && command !== 'insertParagraph') host.replaceChildren()
    if (command === 'insertText') {
      const anchor = lastText(host)
      const tail = host.childNodes[host.childNodes.length - 1]
      if (tail instanceof Element && tail.tagName === 'DIV' && !tail.textContent) tail.appendChild(new Text(value)) // caret in a new paragraph
      else if (anchor) anchor.data += value
      else { const block = host.querySelector('p,div') || host; block.appendChild(new Text(value)) }
    } else if (command === 'insertParagraph' || command === 'insertLineBreak') {
      host.appendChild(command === 'insertParagraph' ? new Element('div') : new Element('br'))
    }
    const caret = new Range(); caret.selectNodeContents(host); caret.collapse(false); selection.ranges = [caret]
    host.dispatchEvent(trusted(new InputEvent('input', { inputType, data: value ?? null, bubbles: true })))
    return true
  }
  const doc = {
    nodeType: 9, documentElement: root, body, title: 'Fixture', dir: '',
    get activeElement() { return activeElement },
    contains: node => root.contains(node),
    querySelectorAll: s => root.querySelectorAll(s), querySelector: s => root.querySelector(s),
    getElementById: id => root.querySelector('#' + id),
    createRange: () => new Range(),
    execCommand,
    hasFocus: () => true,
    addEventListener: (type, fn, options) => { (documentListeners[type] ||= []).push({ fn, capture: options === true || !!options?.capture }) },
    removeEventListener: (type, fn, options) => { const capture = options === true || !!options?.capture; documentListeners[type] = (documentListeners[type] || []).filter(item => item.fn !== fn || item.capture !== capture) },
    getSelection: () => selection
  }
  const win = { location: { href }, name: '', innerWidth: 800, innerHeight: 600, getSelection: () => selection,
    // R24: per-element style via `element.css`; pointer-events and visibility inherit like CSS.
    getComputedStyle: element => {
      const inherited = key => { for (let n = element; n instanceof Element; n = n.parentElement) if (n.css?.[key]) return n.css[key]; return null }
      return { visibility: inherited('visibility') || 'visible', display: element.css?.display || 'block', opacity: element.css?.opacity || '1', pointerEvents: inherited('pointerEvents') || 'auto' }
    } }
  win.top = win; win.parent = win
  const el = (tag, attrs = {}, ...children) => { const e = new Element(tag, attrs); for (const c of children) e.appendChild(typeof c === 'string' ? new Text(c) : c); return e }
  return { Node, Text, Element, ShadowRoot, Range, Event, InputEvent, ClipboardEvent, DataTransfer, KeyboardEvent, doc, win, root, body, selection, el, execLog,
    documentListeners, setActive: element => { activeElement = element } }
}

// Editor simulations (event model only; each keeps its own model and renders it).
function renderBlocks(dom, host, lines) {
  host.replaceChildren(...(lines.length ? lines : ['']).map(line => dom.el('div', { 'data-block': 'true' }, dom.el('span', { 'data-text': 'true' }, ...(line ? [line] : [dom.el('br')])))))
  const caret = new dom.Range(); caret.selectNodeContents(host); caret.collapse(false); dom.selection.ranges = [caret]
}
function selectionCoversHost(dom, host) {
  const r = dom.selection.ranges[0]
  if (!r || r.collapsed) return false
  return host.contains(r.startContainer) && host.contains(r.endContainer) && r.toString().length >= host.textContent.length
}
function attachEditor(dom, host, kind, options = {}) {
  const state = { lines: [], paste: 0, beforeinput: 0, inputs: 0 }
  const schedule = options.async === false ? fn => fn() : fn => setImmediate(fn)
  const insert = text => {
    const incoming = String(text).replace(/\r\n?/g, '\n').split('\n')
    const replace = selectionCoversHost(dom, host)
    const lines = replace || !state.lines.length ? [] : [...state.lines]
    if (lines.length) lines[lines.length - 1] += incoming.shift()
    lines.push(...incoming)
    state.lines = lines
    schedule(() => renderBlocks(dom, host, state.lines))
  }
  host.addEventListener('paste', event => {
    if (kind === 'beforeinput-only' || kind === 'plain') return
    state.paste++
    event.preventDefault()
    if (kind === 'rejecting') return
    if (kind === 'lexical') { // Lexical rich text: paragraphs read back with blank lines between them
      insert(event.clipboardData.getData('text/plain'))
      return
    }
    insert(event.clipboardData.getData('text/plain'))
  })
  host.addEventListener('beforeinput', event => {
    if (kind === 'draft' || kind === 'plain') return
    state.beforeinput++
    event.preventDefault()
    if (kind === 'rejecting') return
    if (event.inputType === 'insertText') insert(event.data)
    else if (event.inputType === 'insertParagraph' || event.inputType === 'insertLineBreak') insert('\n')
  })
  host.addEventListener('input', () => { state.inputs++ })
  if (kind !== 'plain') renderBlocks(dom, host, [])
  return state
}

function loadRichTextHarness(build, { href } = {}) {
  const dom = createRichTextDom({ href })
  const parts = build(dom) || {}
  let listener, bindings = 0
  const sent = []
  const context = vm.createContext({
    Element: dom.Element, Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 }, Text: dom.Text, Range: dom.Range,
    Event: dom.Event, InputEvent: dom.InputEvent, ClipboardEvent: dom.ClipboardEvent, DataTransfer: dom.DataTransfer,
    KeyboardEvent: dom.KeyboardEvent, PointerEvent: dom.Event, MouseEvent: dom.Event,
    window: dom.win, document: dom.doc, location: dom.win.location, getSelection: () => dom.selection,
    CSS: { escape: v => v }, console, setTimeout, clearTimeout, setImmediate, queueMicrotask, MessageChannel, Promise,
    navigator: { userActivation: { hasBeenActive: false, isActive: false } },
    chrome: { runtime: { sendMessage: (message, cb) => { sent.push(message); cb({ ok: true }) }, onMessage: { addListener: cb => { listener = cb } } } },
    module: { exports: {} }
  })
  vm.runInContext(readContentScript(), context)
  const harness = {
    dom, context, sent, ...parts,
    message: (...args) => listener(...args),
    bind(commandId, parameters) {
      const bindingId = `r23-${++bindings}`
      const { text: _payload, ...query } = parameters
      let response
      listener({ type: 'hermes-local-bind', bindingId, commandId, parameters: query }, {}, r => { response = r })
      if (!response?.success) throw Object.assign(new Error(response?.error?.message || 'bind failed'), response?.error || {})
      return bindingId
    },
    run(commandId, parameters, { bindingId } = {}) {
      const id = bindingId === undefined ? harness.bind(commandId, parameters) : bindingId
      return new Promise((resolve, reject) => {
        listener({ type: 'hermes-command', commandId, parameters: { visual: false, ...parameters, __hermesTargetBinding: id } }, {}, response => {
          if (!response.success) reject(Object.assign(new Error(response.error.message), response.error))
          else resolve(JSON.parse(JSON.stringify(response.result)))
        })
      })
    },
    send(commandId, parameters) {
      return new Promise((resolve, reject) => {
        listener({ type: 'hermes-command', commandId, parameters: { visual: false, ...parameters } }, {}, response => {
          if (!response.success) reject(Object.assign(new Error(response.error.message), response.error))
          else resolve(JSON.parse(JSON.stringify(response.result)))
        })
      })
    },
    get userUsed() { return context.globalThis?.sidecarUserUsed ?? vm.runInContext('globalThis.sidecarUserUsed', context) }
  }
  return harness
}

module.exports = { createRichTextDom, attachEditor, loadRichTextHarness }
