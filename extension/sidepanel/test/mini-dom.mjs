// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// A minimal DOM for running the side panel's classic scripts (agent-access-ui.js, local-control-ui.js) under Node:
// elements, text, attributes, listeners and events with an explicit isTrusted flag. Unknown ids resolve to fresh
// elements so a script finds every element it looks up. Not a browser: layout, focus rules and CSS are not modelled.
import fs from 'node:fs'
import vm from 'node:vm'

class Node {
  constructor() { this.parentNode = null; this.childNodes = []; this.listeners = {} }
  get children() { return this.childNodes.filter(n => n instanceof Element) }
  addEventListener(type, fn, options) { (this.listeners[type] ||= []).push({ fn, capture: options === true || !!options?.capture }) }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter(l => l.fn !== fn) }
  contains(node) { for (let n = node; n; n = n.parentNode) if (n === this) return true; return false }
}
class Text extends Node {
  constructor(text) { super(); this.data = String(text) }
  get textContent() { return this.data }
  set textContent(value) { this.data = String(value) }
}
class Element extends Node {
  constructor(tag, doc) {
    super(); this.tagName = tag.toUpperCase(); this.ownerDocument = doc; this.attrs = {}; this.dataset = {}; this.style = {}
    this.hidden = false; this.disabled = false; this.checked = false; this.value = ''; this.type = ''; this.open = false
    const el = this
    this.classList = { add: (...c) => { el.className = [...new Set([...el.className.split(' ').filter(Boolean), ...c])].join(' ') },
      remove: (...c) => { el.className = el.className.split(' ').filter(x => x && !c.includes(x)).join(' ') },
      toggle: (c, on) => { const has = el.className.split(' ').includes(c); if (on ?? !has) el.classList.add(c); else el.classList.remove(c) },
      contains: c => el.className.split(' ').includes(c) }
  }
  get id() { return this.attrs.id || '' }
  set id(value) { this.attrs.id = String(value); this.ownerDocument?.ids.set(String(value), this) }
  get className() { return this.attrs.class || '' }
  set className(value) { this.attrs.class = String(value) }
  get textContent() { return this.childNodes.map(n => n.textContent).join('') }
  set textContent(value) { this.replaceChildren(...(value === '' || value == null ? [] : [new Text(value)])) }
  get labels() { const out = []; for (let n = this.parentNode; n; n = n.parentNode) if (n.tagName === 'LABEL') out.push(n); return out }
  setAttribute(name, value) { if (name === 'id') this.id = value; else if (name === 'hidden') this.hidden = true; else this.attrs[name] = String(value) }
  getAttribute(name) { return name === 'hidden' ? (this.hidden ? '' : null) : this.attrs[name] ?? null }
  removeAttribute(name) { if (name === 'hidden') this.hidden = false; else if (name === 'open') this.open = false; else delete this.attrs[name] }
  hasAttribute(name) { return this.getAttribute(name) !== null }
  appendChild(node) { node.parentNode?.removeChild(node); node.parentNode = this; this.childNodes.push(node); return node }
  append(...nodes) { for (const n of nodes) this.appendChild(typeof n === 'string' ? new Text(n) : n) }
  prepend(...nodes) { for (const n of nodes.reverse()) this.insertBefore(typeof n === 'string' ? new Text(n) : n, this.childNodes[0] || null) }
  insertBefore(node, ref) {
    node.parentNode?.removeChild(node)
    const index = ref ? this.childNodes.indexOf(ref) : -1
    node.parentNode = this
    if (index < 0) this.childNodes.push(node); else this.childNodes.splice(index, 0, node)
    return node
  }
  removeChild(node) { this.childNodes = this.childNodes.filter(n => n !== node); node.parentNode = null; return node }
  replaceChildren(...nodes) { for (const n of this.childNodes) n.parentNode = null; this.childNodes = []; this.append(...nodes) }
  remove() { this.parentNode?.removeChild(this) }
  focus() { if (this.ownerDocument) this.ownerDocument.activeElement = this }
  blur() {}
  click() { this.dispatch('click', { isTrusted: false }) }
  closest() { return null }
  getBoundingClientRect() { return { x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0 } }
  scrollIntoView() {}
  matches(selector) {
    if (selector.startsWith('.')) return this.classList.contains(selector.slice(1))
    if (selector.startsWith('#')) return this.id === selector.slice(1)
    const attr = selector.match(/^([a-z]*)\[([a-z-]+)(?:="([^"]*)")?\]$/)
    if (attr) return (!attr[1] || this.tagName === attr[1].toUpperCase()) && (attr[3] === undefined ? this.attrs[attr[2]] !== undefined : this.attrs[attr[2]] === attr[3])
    return this.tagName === selector.toUpperCase()
  }
  querySelectorAll(selector) {
    const out = []
    const walk = node => { for (const child of node.children) { if (selector.split(',').some(s => child.matches(s.trim()))) out.push(child); walk(child) } }
    walk(this)
    return out
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null }
  // Fire an event at this element: capture listeners on the document first, then bubbling from the target.
  dispatch(type, { isTrusted = true, key, submitter } = {}) {
    let stopped = false
    const event = { type, isTrusted, key, submitter, target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true }, stopPropagation() { stopped = true } }
    for (const l of this.ownerDocument.listeners[type] || []) if (l.capture) l.fn(event)
    for (let n = this; n && !stopped; n = n.parentNode) for (const l of n.listeners[type] || []) l.fn.call(n, event)
    for (const l of this.ownerDocument.listeners[type] || []) if (!l.capture && !stopped) l.fn(event)
    return event
  }
}

export function createDom() {
  const doc = { ids: new Map(), listeners: {}, activeElement: null }
  doc.body = new Element('body', doc)
  doc.createElement = tag => new Element(tag, doc)
  doc.createTextNode = text => new Text(text)
  doc.getElementById = id => {
    if (!doc.ids.has(id)) { const el = new Element('div', doc); el.id = id; doc.body.appendChild(el) }
    return doc.ids.get(id)
  }
  doc.querySelectorAll = selector => doc.body.querySelectorAll(selector)
  doc.querySelector = selector => doc.body.querySelector(selector)
  doc.addEventListener = (type, fn, options) => { (doc.listeners[type] ||= []).push({ fn, capture: options === true || !!options?.capture }) }
  doc.removeEventListener = () => {}
  doc.activeElement = doc.body
  return doc
}

// Run a panel script against a fresh DOM and a fake local-control port (optionally a fake performance clock). Returns the document, the messages the
// script posted and a function that delivers a message from the worker.
export function runPanelScript(file, { confirm = () => true, performance: clock = performance } = {}) {
  const document = createDom()
  const sent = [], listeners = []
  const port = { postMessage: message => sent.push(JSON.parse(JSON.stringify(message))), disconnect() {},
    onMessage: { addListener: fn => listeners.push(fn) }, onDisconnect: { addListener() {} } }
  const context = vm.createContext({ document, window: { confirm, HermesCalmView: null }, navigator: {}, performance: clock, console,
    chrome: { runtime: { connect: () => port, sendMessage() {} } }, setTimeout, clearTimeout, requestAnimationFrame: fn => setTimeout(fn, 0),
    MutationObserver: class { observe() {} disconnect() {} } })
  context.window.document = document
  vm.runInContext(fs.readFileSync(file, 'utf8'), context)
  const deliver = message => { for (const fn of listeners) fn(JSON.parse(JSON.stringify(message))) }
  return { document, sent, deliver }
}

// A trusted press on an element (what agent-access-ui's intended() requires), then a trusted click.
export function pressAndClick(element) {
  element.dispatch('pointerdown', { isTrusted: true })
  return element.dispatch('click', { isTrusted: true })
}
export const textOf = node => node.textContent
