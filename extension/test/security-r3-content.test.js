// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Security round 3, E1 (docs/SECURITY-DECISIONS-R3.md, R3-01): each content tool's DEFAULT arguments
// against its class. The production content script runs in an instrumented DOM; everything a page script
// could observe is counted (DOM insertions/removals/attribute and style changes in the document, scrolling,
// focus, clicks, dispatched events, value and selection changes). A tool whose class has no write to the
// document must leave every counter at zero; a tool that changes anything must be classed as a write.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const vm = require('node:vm')
const { pathToFileURL } = require('node:url')
const readContentScript = require('./fixtures/content-script-source')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const HREF = 'https://www.example.com/page'

function matchesSimple(element, selector) {
  const sel = selector.trim()
  if (sel === '*') return true
  const m = /^([a-z0-9]*)(?:#([\w-]+))?(?:\.([\w-]+))?((?:\[[^\]]+\])*)$/i.exec(sel)
  if (!m) return false
  if (m[1] && element.tagName.toLowerCase() !== m[1].toLowerCase()) return false
  if (m[2] && element.id !== m[2]) return false
  if (m[3] && !String(element.className).split(/\s+/).includes(m[3])) return false
  for (const part of m[4].match(/\[[^\]]+\]/g) || []) {
    const [, name, raw] = /^\[([^=\]]+)(?:=([^\]]+))?\]$/.exec(part)
    const actual = element.getAttribute(name)
    if (actual === null) return false
    if (raw !== undefined && String(actual).toLowerCase() !== raw.replace(/^["']|["']$/g, '').toLowerCase()) return false
  }
  return true
}
const matches = (element, selector) => selector.split(',').some(s => matchesSimple(element, s))

function fixture() {
  const effects = { inserted: 0, removed: 0, attributes: 0, styles: 0, text: 0, scroll: 0, focus: 0, click: 0, dispatch: 0, valueWrites: 0, selection: 0, clipboardRead: 0, clipboardWrite: 0 }
  let listener = null, doc, root
  const connected = node => { while (node) { if (node === root) return true; node = node.parentElement } return false }
  const bump = (node, key) => { if (connected(node)) effects[key] += 1 }
  class Element {
    constructor(tag, attrs = {}, text = '') {
      this.tagName = tag.toUpperCase(); this.nodeType = 1; this.attrs = { ...attrs }; this.children = []; this.parentElement = null
      this._text = text; this._value = attrs.value ?? ''; this.selectionStart = 0; this.selectionEnd = 0; this.tabIndex = 0
      this.hidden = false; this.disabled = false; this.isContentEditable = attrs.contenteditable === 'true'
      const self = this, styleData = {}
      this.style = new Proxy(styleData, { set(target, key, value) { bump(self, 'styles'); target[key] = value; return true } })
    }
    get isConnected() { return connected(this) }
    get id() { return this.attrs.id || '' }
    set id(value) { bump(this, 'attributes'); this.attrs.id = String(value) }
    get className() { return this.attrs.class || '' }
    set className(value) { bump(this, 'attributes'); this.attrs.class = String(value) }
    get name() { return this.attrs.name || '' }
    get type() { return this.attrs.type ? this.attrs.type.toLowerCase() : ({ button: 'submit', input: 'text', textarea: 'textarea' }[this.tagName.toLowerCase()] || '') }
    get value() { return this._value }
    set value(next) { bump(this, 'valueWrites'); this._value = next }
    get href() { return this.attrs.href == null ? '' : new URL(this.attrs.href, HREF).href }
    get form() { let node = this.parentElement; while (node && node.tagName !== 'FORM') node = node.parentElement; return node || null }
    get elements() { return this.tagName === 'FORM' ? this.querySelectorAll('input,button,select,textarea') : undefined }
    get attributes() { return Object.entries(this.attrs).map(([name, value]) => ({ name, value })) }
    get textContent() { return this._text + this.children.map(c => c.textContent).join('') }
    set textContent(value) { bump(this, 'text'); this._text = String(value); this.children = [] }
    get innerText() { return this.textContent }
    get outerHTML() { return `<${this.tagName.toLowerCase()}>${this._text}${this.children.map(c => c.outerHTML).join('')}</${this.tagName.toLowerCase()}>` }
    get childNodes() { return [...(this._text ? [{ nodeType: 3, textContent: this._text, parentElement: this }] : []), ...this.children] }
    get firstElementChild() { return this.children[0] || null }
    get ownerDocument() { return doc }
    get labels() { return [] }
    getAttribute(name) { return Object.hasOwn(this.attrs, name) ? String(this.attrs[name]) : null }
    hasAttribute(name) { return Object.hasOwn(this.attrs, name) }
    setAttribute(name, value) { bump(this, 'attributes'); this.attrs[name] = String(value) }
    removeAttribute(name) { bump(this, 'attributes'); delete this.attrs[name] }
    getBoundingClientRect() { return { x: 10, y: 20, width: 120, height: 24, left: 10, top: 20, right: 130, bottom: 44 } }
    getClientRects() { return [this.getBoundingClientRect()] }
    appendChild(child) { child.parentElement = this; this.children.push(child); bump(child, 'inserted'); return child }
    append(...children) { children.forEach(c => this.appendChild(c)); return this }
    remove() { bump(this, 'removed'); if (this.parentElement) this.parentElement.children = this.parentElement.children.filter(c => c !== this); this.parentElement = null }
    cloneNode(deep) { const copy = new Element(this.tagName, this.attrs, this._text); copy._value = this._value; if (deep) for (const c of this.children) { const cc = c.cloneNode(true); cc.parentElement = copy; copy.children.push(cc) } return copy }
    contains(node) { return node === this || this.children.some(c => c.contains(node)) }
    getRootNode() { return doc }
    matches(selector) { return matches(this, selector) }
    closest(selector) { let node = this; while (node) { if (matches(node, selector)) return node; node = node.parentElement } return null }
    querySelectorAll(selector) { const out = []; const walk = node => { for (const child of node.children) { if (matches(child, selector)) out.push(child); walk(child) } }; walk(this); return out }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null }
    focus() { bump(this, 'focus'); doc.activeElement = this }
    blur() { bump(this, 'focus') }
    click() { bump(this, 'click') }
    dispatchEvent() { bump(this, 'dispatch'); return true }
    scrollIntoView() { bump(this, 'scroll') }
    setSelectionRange(start, end) { bump(this, 'selection'); this.selectionStart = start; this.selectionEnd = end }
    select() { bump(this, 'selection') }
  }
  const el = (tag, attrs, ...children) => { const node = new Element(tag, attrs || {}); children.forEach(c => typeof c === 'string' ? (node._text += c) : node.appendChild(c)); return node }
  root = new Element('html')
  const body = root.appendChild(new Element('body'))
  doc = {
    documentElement: root, body, activeElement: body, title: 'Fixture', dir: '', readyState: 'complete', nodeType: 9,
    contains: e => root.contains(e),
    querySelectorAll: s => root.querySelectorAll(s), querySelector: s => root.querySelector(s),
    getElementById: id => root.querySelector('#' + id),
    createElement: tag => new Element(tag),
    createRange: () => ({ setStart() {}, setEnd() {}, selectNodeContents() {} }),
    createTreeWalker: node => { const nodes = node.childNodes.filter(n => n.nodeType === 3); let i = 0; return { nextNode: () => nodes[i++] || null } },
    elementFromPoint: () => body.querySelector('#go'),
    elementsFromPoint: () => [body.querySelector('#go')],
    hasFocus: () => true,
    addEventListener() {}
  }
  const location = { href: HREF, origin: 'https://www.example.com' }
  const selection = { rangeCount: 0, toString: () => '', removeAllRanges() { effects.selection += 1 }, addRange() { effects.selection += 1 }, getRangeAt() { return null } }
  const win = { location, name: '', innerWidth: 800, innerHeight: 600, scrollX: 0, scrollY: 0, devicePixelRatio: 1, origin: location.origin,
    getComputedStyle: () => ({ visibility: 'visible', display: 'block', opacity: '1', pointerEvents: 'auto', getPropertyValue: () => '' }),
    getSelection: () => selection, scrollTo() { effects.scroll += 1 }, scrollBy() { effects.scroll += 1 }, scroll() { effects.scroll += 1 } }
  win.parent = win; win.top = win; win.self = win
  class FakeEvent { constructor(type, init = {}) { this.type = type; Object.assign(this, init) } }
  const context = vm.createContext({
    Element, HTMLElement: Element, HTMLInputElement: Element, HTMLTextAreaElement: Element, HTMLSelectElement: Element, ShadowRoot: class {},
    Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 }, NodeFilter: { SHOW_TEXT: 4, SHOW_ELEMENT: 1 }, window: win, self: win, document: doc, location, URL,
    CSS: { escape: v => v }, console, setTimeout, clearTimeout, MutationObserver: class { observe() {} disconnect() {} },
    Event: FakeEvent, KeyboardEvent: FakeEvent, MouseEvent: FakeEvent, PointerEvent: FakeEvent, InputEvent: FakeEvent, FocusEvent: FakeEvent,
    DataTransfer: class { constructor() { this.items = { add() {} }; this.files = [] } }, File: class { constructor(parts, name) { this.name = name } }, atob, Blob,
    navigator: { clipboard: { readText: async () => { effects.clipboardRead += 1; return 'clip' }, writeText: async () => { effects.clipboardWrite += 1 } } },
    chrome: { runtime: { onMessage: { addListener: cb => { listener = cb } } } },
    module: { exports: {} }
  })
  vm.runInContext(readContentScript(), context)
  body.append(
    el('input', { id: 'q', name: 'q', type: 'text' }),
    el('button', { id: 'go', type: 'button' }, 'Go'),
    el('p', { id: 'para' }, 'Some page text'))
  const reset = () => { for (const key of Object.keys(effects)) effects[key] = 0 }
  const approved = tool => ({ __hermesApprovedDocumentUrl: HREF, __hermesPolicyAuto: false, __hermesPolicyTool: tool })
  // Exactly the parameters given (no injected visual:false) plus the worker's approval markers.
  let bindings = 0
  const command = (commandId, parameters) => new Promise(resolve => {
    // R19: like the worker, typing first binds its target through the gated lookup.
    const binding = ['chrome.type', 'chrome.typeIntoField'].includes(commandId) ? { __hermesTargetBinding: `r3-${++bindings}` } : {}
    if (binding.__hermesTargetBinding) listener({ type: 'hermes-local-bind', bindingId: binding.__hermesTargetBinding, commandId, parameters }, {}, () => {})
    listener({ type: 'hermes-command', commandId, parameters: { ...parameters, ...approved(commandId), ...binding } }, {}, response => resolve(JSON.parse(JSON.stringify(response))))
  })
  const pageEffects = () => Object.fromEntries(Object.entries(effects).filter(([key]) => !key.startsWith('clipboard')))
  reset() // building the fixture page is not an effect
  return { effects, pageEffects, reset, command, body }
}
const total = counters => Object.values(counters).reduce((a, b) => a + b, 0)

// The arguments a caller would naturally send: the required ones only (visual and other switches omitted).
const DEFAULTS = {
  'chrome.dom.snapshot': {}, 'chrome.accessibility.snapshot': {}, 'chrome.findElement': { selector: '#go' }, 'chrome.waitForSelector': { selector: '#go' },
  'chrome.selection.get': {}, 'chrome.selection.set': { selector: '#q', start: 0 }, 'chrome.click': { selector: '#go' }, 'chrome.clickByText': { text: 'Go' },
  'chrome.clickAt': { x: 20, y: 30 }, 'chrome.type': { selector: '#q', text: 'a' }, 'chrome.typeIntoField': { selector: '#q', text: 'a' },
  'chrome.keypress': { selector: '#q', keys: 'a' }, 'chrome.uploadFile': { selector: '#q', fileName: 'a.txt', text: 'a' }, 'chrome.clipboard.readText': {},
  'chrome.clipboard.writeText': { text: 'a' }, 'chrome.clipboard.pasteText': { selector: '#q', text: 'a' }, 'chrome.visual.highlightElement': { selector: '#go' },
  'chrome.visual.highlightRect': { x: 1, y: 2, width: 3, height: 4 }, 'chrome.visual.cursor.move': { x: 1, y: 2 }, 'chrome.visual.clear': {}
}

test('E1 contract: every content tool with its default arguments changes the page only if its class writes to the document', async () => {
  const { toolFlow } = await load('src/tool-classes.mjs')
  const { CONTENT_READ_TOOLS, CONTENT_WRITE_TOOLS, MAIL_TOOLS } = require('../content-script.js')
  // 0.4.0: the mail tools need a mail page; r31-mail-lane.test.js holds their page-effect contract.
  assert.deepEqual(Object.keys(DEFAULTS).sort(), [...new Set([...CONTENT_READ_TOOLS, ...CONTENT_WRITE_TOOLS, 'chrome.clipboard.readText', 'chrome.clipboard.writeText'])].filter(tool => !MAIL_TOOLS.includes(tool)).sort(), 'all 20 content tools')
  const report = {}
  for (const [tool, args] of Object.entries(DEFAULTS)) {
    const f = fixture()
    // visual.clear needs something to clear: draw first, then count only the clear.
    if (tool === 'chrome.visual.clear') await f.command('chrome.visual.highlightRect', { x: 1, y: 2, width: 3, height: 4 })
    f.reset()
    const response = await f.command(tool, args)
    const observed = f.pageEffects(), writes = toolFlow(tool, args).writes.includes('document')
    report[tool] = { success: response.success, changed: total(observed) > 0, writes }
    if (total(observed) > 0) assert.ok(writes, `${tool} ${JSON.stringify(args)} changed the page (${JSON.stringify(observed)}) but is not classed as a write`)
    if (!writes) {
      assert.equal(response.success, true, `${tool}: the read ran (${JSON.stringify(response.error)})`)
      assert.deepEqual(observed, Object.fromEntries(Object.keys(observed).map(key => [key, 0])), `${tool}: a read leaves the page untouched`)
    }
    // The content script's own flow report agrees with the table for these arguments.
    assert.equal(response.flow.contentWrite, writes, `${tool}: contentWrite metadata`)
  }
  // The harness really sees page changes: the default findElement and the overlay tools draw.
  for (const tool of ['chrome.findElement', 'chrome.visual.highlightElement', 'chrome.visual.highlightRect', 'chrome.visual.cursor.move', 'chrome.visual.clear', 'chrome.click', 'chrome.type'])
    assert.equal(report[tool].changed, true, `${tool} observed changing the page`)
  for (const tool of ['chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.waitForSelector', 'chrome.selection.get', 'chrome.clipboard.readText', 'chrome.clipboard.writeText'])
    assert.deepEqual([report[tool].success, report[tool].changed, report[tool].writes], [true, false, false], `${tool} is an inert read`)
})

test('E1 (R3-01): findElement with visual omitted scrolls and draws in the page; visual:false touches nothing', async () => {
  const { toolFlow } = await load('src/tool-classes.mjs')
  const f = fixture()
  const drawn = await f.command('chrome.findElement', { selector: '#go' })
  assert.equal(drawn.success, true)
  assert.ok(f.effects.scroll >= 1 && f.effects.inserted >= 1, `scrolled and inserted an overlay: ${JSON.stringify(f.effects)}`)
  assert.deepEqual(drawn.flow, { origin: 'https://www.example.com', contentRead: true, contentWrite: true })
  assert.equal(toolFlow('chrome.findElement', { selector: '#go' }).flow, 'both')
  const g = fixture()
  const quiet = await g.command('chrome.findElement', { selector: '#go', visual: false })
  assert.equal(quiet.success, true); assert.equal(quiet.result.visual, null)
  assert.equal(total(g.pageEffects()), 0, JSON.stringify(g.effects))
  assert.deepEqual(quiet.flow, { origin: 'https://www.example.com', contentRead: true, contentWrite: false })
  assert.equal(toolFlow('chrome.findElement', { selector: '#go', visual: false }).flow, 'read')
})

test('E1: tools with a visual switch keep their write class with visual:false (they still act on the page)', async () => {
  const { toolFlow } = await load('src/tool-classes.mjs')
  const { TOOL_SCHEMAS } = await load('src/tool-schemas.js')
  const withVisual = Object.entries(TOOL_SCHEMAS).filter(([, schema]) => Object.hasOwn(schema.properties || {}, 'visual')).map(([tool]) => tool).sort()
  assert.deepEqual(withVisual, ['chrome.click', 'chrome.clickAt', 'chrome.clickByText', 'chrome.findElement', 'chrome.type', 'chrome.typeIntoField'])
  for (const tool of withVisual) {
    assert.ok(toolFlow(tool, {}).writes.includes('document'), `${tool}: default draws`)
    assert.equal(toolFlow(tool, { visual: false }).writes.includes('document'), tool !== 'chrome.findElement', `${tool} visual:false`)
  }
})
