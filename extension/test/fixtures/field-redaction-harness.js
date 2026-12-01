// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const readContentScript = require('./content-script-source')
const sourcePath = process.env.F05_SOURCE || path.resolve(__dirname, '../../content-script.js')
// A DOM fixture, not a live extension. Exercise the production onMessage listener.
function harness(options = {}) {
  const listeners = {}
  class Element {
    constructor(tag = 'div', attrs = {}, text = '') {
      this.tagName = tag.toUpperCase()
      this.nodeType = 1
      this.attrs = { ...attrs }
      this.id = attrs.id || ''
      this.name = attrs.name || ''
      this.className = attrs.class || ''
      this.type = attrs.type || 'text'
      this._text = text
      this.children = []
      this.parentElement = null
      this.value = ''
      this.selectionStart = 0
      this.selectionEnd = 0
      this.tabIndex = 0
      this.isContentEditable = attrs.contenteditable === 'true'
    }
    get attributes() { return Object.entries(this.attrs).map(([name, value]) => ({ name, value })) }
    get textContent() { return this._text + this.children.map(c => c.textContent).join('') }
    set textContent(value) { this._text = value; this.children = [] }
    get childNodes() { return [...(this._text ? [{ nodeType: 3, textContent: this._text, parentElement: this }] : []), ...this.children] }
    getAttribute(name) { return this.attrs[name] ?? null }
    setAttribute(name, value) { this.attrs[name] = String(value) }
    getBoundingClientRect() { return { x: 0, y: 0, width: 120, height: 24, left: 0, top: 0, right: 120, bottom: 24 } }
    appendChild(child) { this.children.push(child); child.parentElement = this; return child }
    contains(node) { return node === this || this.children.some(c => c.contains(node)) }
    getRootNode() { return this.parentElement ? this.parentElement.getRootNode() : (this.root || doc) }
    closest(selector) { return selector === 'label' ? (this.tagName === 'LABEL' ? this : this.parentElement?.closest(selector)) || null : null }
    querySelectorAll(selector) {
      const result = []
      const match = e => selector === '*' || selector.split(',').some(s => {
        s = s.trim()
        const qualified = s.match(/^([a-z]+)\[([^=]+)="([^"]*)"\]$/)
        if (qualified) return e.tagName.toLowerCase() === qualified[1] && e.getAttribute(qualified[2]) === qualified[3]
        if (s.startsWith('#')) return e.id === s.slice(1)
        if (s.startsWith('[')) return e.getAttribute(s.slice(1, -1).split('=')[0]) !== null
        return e.tagName.toLowerCase() === s
      })
      for (const child of this.children) {
        if (match(child)) result.push(child)
        result.push(...child.querySelectorAll(selector))
      }
      return result
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null }
    cloneNode(deep) {
      const copy = new Element(this.tagName, this.attrs, this._text)
      copy.value = this.value
      if (deep) this.children.forEach(c => copy.appendChild(c.cloneNode(true)))
      return copy
    }
    get outerHTML() {
      const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;')
      return `<${this.tagName.toLowerCase()}${Object.entries(this.attrs).map(([k, v]) => ` ${k}="${esc(v)}"`).join('')}>${esc(this._text)}${this.children.map(c => c.outerHTML).join('')}</${this.tagName.toLowerCase()}>`
    }
    focus() { doc.activeElement = this }
    setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end }
    dispatchEvent() { return true }
    click() {}
  }
  const root = new Element('html')
  const body = root.appendChild(new Element('body'))
  const target = body.appendChild(new Element(options.tag || 'textarea', { id: 'target', ...(options.attrs || { autocomplete: 'one-time-code' }) }, options.text || ''))
  target.value = options.value ?? 'fixture-secret-953'
  target.selectionStart = options.start ?? 2
  target.selectionEnd = options.end ?? 9
  const doc = {
    documentElement: root, body, activeElement: target, title: 'Fixture', dir: '',
    contains: e => root.contains(e),
    querySelectorAll: s => root.querySelectorAll(s), querySelector: s => root.querySelector(s),
    getElementById: id => root.querySelector('#' + id),
    addEventListener: (name, listener) => { listeners[name] = listener }
  }
  const selection = { rangeCount: 0, toString: () => '', getRangeAt: () => { throw new Error('no range') } }
  const win = { location: { href: 'https://fixture.invalid/' }, name: '', innerWidth: 800, innerHeight: 600,
    getComputedStyle: () => ({ visibility: 'visible', display: 'block', opacity: '1' }), getSelection: () => selection }
  win.parent = options.nested ? { parent: null } : win
  if (options.nested) { win.parent.parent = win.parent; win.top = win.parent } else win.top = win
  let listener, bindings = 0
  let clipboard = options.clipboard ?? target.value.slice(target.selectionStart, target.selectionEnd)
  const context = vm.createContext({ Element, Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 }, window: win, document: doc,
    CSS: { escape: v => v }, console, setTimeout, clearTimeout, Event: class { constructor(type) { this.type = type } },
    navigator: { clipboard: { readText: async () => clipboard, writeText: async text => { clipboard = text } } },
    chrome: { runtime: { sendMessage: (_message, cb) => cb({ ok: true }), onMessage: { addListener: cb => { listener = cb } } } }, module: { exports: {} } })
  vm.runInContext(readContentScript(sourcePath), context)
  return { context, target, body, doc, selection, Element, listeners, message: (...args) => listener(...args),
    send(commandId, parameters = {}, { bind = true } = {}) {
      // Like the worker (R19): a typing command carries the id of its isolated-world target binding.
      if (bind && ['chrome.type', 'chrome.typeIntoField'].includes(commandId) && parameters.__hermesTargetBinding === undefined) {
        const bindingId = `harness-${++bindings}`
        const { text: _payload, ...query } = parameters
        let bound
        listener({ type: 'hermes-local-bind', bindingId, commandId, parameters: query }, {}, response => { bound = response })
        if (!bound?.success) return Promise.reject(Object.assign(new Error(bound?.error?.message || 'bind failed'), bound?.error || {}))
        parameters = { ...parameters, __hermesTargetBinding: bindingId }
      }
      return new Promise((resolve, reject) => {
        listener({ type: 'hermes-command', commandId, parameters: { visual: false, ...parameters } }, {}, response => {
          if (!response.success) reject(Object.assign(new Error(response.error.message), response.error))
          else resolve(JSON.parse(JSON.stringify(response.result)))
        })
      })
    }
  }
}

module.exports = harness
