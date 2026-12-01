// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R19 (FINAL16 F18-05 / F18-06): an approval is bound to the exact typing element, and the
// semantic target lookup is a gated, accounted content read.
const test = require('node:test')
const assert = require('node:assert/strict')
const harness = require('./fixtures/field-redaction-harness')
const { workerFixture, PANEL } = require('./fixtures/fake-chrome')

const R = 'https://www.reddit.com'
const tick = () => new Promise(resolve => setImmediate(resolve))
async function card(f) {
  for (let i = 0; i < 200 && !f.gate.view().pending.length; i++) await tick()
  assert.equal(f.gate.view().pending.length, 1)
  return f.gate.view().pending[0]
}

// The real worker wired to the real content-script listener on a DOM fixture. Every message the
// page-side script receives and every DOM query it makes is recorded (the instrumentation).
async function wired({ worker = { mode: 'everything' }, url, attrs = {}, label = true, before } = {}) {
  const f = await workerFixture(worker)
  await before?.(f)
  const h = harness({ tag: 'input', attrs, value: '', start: 0, end: 0 })
  h.target.isConnected = true
  if (label) h.label = h.body.appendChild(new h.Element('label', { for: 'target' }, 'Note'))
  h.context.window.location.href = url || f.userTab.url
  h.context.location = h.context.window.location
  h.context.URL = URL // document origin for the flow preflight
  const messages = [], queries = [], events = [], raw = []
  for (const key of ['querySelectorAll', 'querySelector', 'getElementById']) {
    const original = h.doc[key]
    h.doc[key] = (...args) => { queries.push([key, ...args]); return original(...args) }
  }
  h.Element.prototype.dispatchEvent = function (event) { events.push({ element: this, type: event?.type }); return true }
  const sendMessage = f.chrome.tabs.sendMessage
  f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
    if (typeof message?.type === 'string' && message.type.startsWith('hermes-')) {
      messages.push(message.type === 'hermes-command' ? message.commandId : message.type)
      raw.push(message)
      h.message(message, {}, cb || options)
      return
    }
    return sendMessage(tabId, message, options, cb)
  }
  const replace = (old, attrs2 = old.attrs, connected = true) => {
    const fresh = new h.Element(old.tagName.toLowerCase(), attrs2)
    fresh.isConnected = connected
    const parent = old.parentElement
    parent.children = parent.children.map(child => (child === old ? fresh : child))
    fresh.parentElement = parent
    old.isConnected = false
    old.parentElement = null
    return fresh
  }
  return { f, h, messages, queries, events, raw, replace }
}
// FINAL17 reviewer reproductions against the production worker/content listener.
const changes = {
  disabled: t => t.setAttribute('disabled', ''),
  readonly: t => t.setAttribute('readonly', ''),
  'aria-disabled': t => t.setAttribute('aria-disabled', 'true'),
  hidden: t => t.setAttribute('hidden', ''),
  inert: t => t.setAttribute('inert', ''),
  sensitive: t => t.setAttribute('autocomplete', 'cc-number'),
  detached: t => { t.isConnected = false }
}
for (const tool of ['chrome.type', 'chrome.typeIntoField']) for (const [name, change] of Object.entries(changes)) for (const timing of ['pending', 'focus']) {
  test(`R20 F19-02 ${tool}: ${name} at ${timing}, no mutation/events`, async () => {
    const w = await wired()
    const run = w.f.run(tool, { selector: '#target', text: 'APPROVED_FOR_OLD_FIELD', clear: true, visual: false }, { caller: 'chat' })
    run.catch(() => {})
    const request = await card(w.f)
    if (timing === 'focus') w.h.target.focus = () => change(w.h.target)
    else change(w.h.target)
    await w.f.gate.decide(request.id, 'approve', PANEL)
    await assert.rejects(run, e => ['LOCAL_ACTION_TARGET_CHANGED', 'FORM_MUTATION_TARGET_UNUSABLE'].includes(e.code))
    assert.equal(w.h.target.value, '')
    assert.deepEqual(w.events, [])
  })
}
const revocations = {
  pause: f => f.gate.setPaused(true, PANEL),
  'access removal': f => f.gate.changeAccess({ action: 'my-tabs', profile: 'moderation', value: false }, PANEL),
  'link removal': f => f.gate.changeAccess({ action: 'link-remove', profile: 'moderation' }, PANEL),
  disconnect: f => f.context.cancelBrokerCommands()
}
for (const [name, revoke] of Object.entries(revocations)) for (const selector of ['#target', '#absent']) for (const deferred of [false, true]) {
  test(`R20 F19-01 ${name} during held read (${selector}, deferred=${deferred}) cancels without lookup`, async () => {
    let owned
    const w = await wired({ worker: { mode: 'everything', mayUseMyTabs: true }, before: async f => {
      if (deferred) { owned = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab; await f.context.tabUseState(f.chrome, f.tabs.get(owned.id), { used: true }) }
    }, url: deferred ? R : undefined })
    let release, entered
    const held = new Promise(resolve => { entered = resolve })
    const original = w.f.context.recordCommandReads
    w.f.context.recordCommandReads = async (...args) => { w.f.context.recordCommandReads = original; entered(); await new Promise(resolve => { release = resolve }); return original(...args) }
    const run = w.f.run('chrome.type', { ...(owned ? { tabId: owned.id } : {}), selector, text: 'x', visual: false }, { caller: 'chat' })
    run.catch(() => {})
    if (deferred) { const request = await card(w.f); await w.f.gate.decide(request.id, 'approve', PANEL) }
    await held
    w.queries.length = 0
    await revoke(w.f)
    release()
    await assert.rejects(run, e => ['LOCAL_ACTION_CANCELLED', 'AGENT_CONTROL_PAUSED'].includes(e.code))
    assert.deepEqual(w.messages, [])
    assert.deepEqual(w.queries, [])
    assert.equal(w.h.target.value, '')
    assert.deepEqual(w.events, [])
  })
}
for (const mode of ['everything', 'risky', 'yolo']) for (const state of ['used', 'unknown']) for (const selector of ['#target', '#absent']) {
  test(`R20 click ${mode}/${state}/${selector}: sharing denial has no page risk query`, async () => {
    let owned
    const w = await wired({ worker: { mode, mayUseMyTabs: true }, url: R, before: async f => {
      owned = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
      if (state === 'used') await f.context.tabUseState(f.chrome, f.tabs.get(owned.id), { used: true })
      else { const execute = f.chrome.scripting.executeScript; f.chrome.scripting.executeScript = (d, cb) => d.target.allFrames && !d.args ? cb(undefined) : execute(d, cb) }
    } })
    w.queries.length = 0
    const run = w.f.run('chrome.click', { tabId: owned.id, selector, visual: false }, { caller: 'chat' })
    run.catch(() => {})
    const request = await card(w.f)
    assert.deepEqual(w.messages, [])
    assert.deepEqual(w.queries, [])
    await w.f.gate.decide(request.id, 'deny', PANEL)
    await assert.rejects(run, { code: 'LOCAL_ACTION_DENIED' })
    assert.deepEqual(w.messages, [])
    assert.deepEqual(w.events, [])
  })
}

for (const [name, revoke] of Object.entries(revocations)) for (const stage of ['retry', 'reply']) for (const miss of [false, true]) {
  test(`R20 F19-01 ${name} at bind ${stage} (miss=${miss}) withholds reply/retry`, async () => {
    const w = await wired()
    const deliver = w.f.chrome.tabs.sendMessage
    let heldReply, entered
    const held = new Promise(resolve => { entered = resolve })
    let attempts = 0
    w.f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
      if (message?.type !== 'hermes-local-bind') return deliver(tabId, message, options, cb)
      attempts++
      if (stage === 'retry') {
        heldReply = () => {
          w.f.chrome.runtime.lastError = { message: 'Receiving end does not exist' }
          try { cb(undefined) } finally { delete w.f.chrome.runtime.lastError }
        }
        entered()
      } else deliver(tabId, message, options, response => { heldReply = () => cb(response); entered() })
    }
    const run = w.f.run('chrome.type', { selector: miss ? '#absent' : '#target', text: 'x', visual: false }, { caller: 'chat' })
    run.catch(() => {})
    await held
    await revoke(w.f)
    heldReply()
    await assert.rejects(run, e => ['LOCAL_ACTION_CANCELLED', 'AGENT_CONTROL_PAUSED'].includes(e.code))
    assert.equal(attempts, 1)
    assert.equal(w.h.target.value, '')
    assert.deepEqual(w.events, [])
    assert.equal(w.f.log.executeScript.some(d => d.files?.includes('content-script.js')), false)
  })
}
