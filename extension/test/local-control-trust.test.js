// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const moduleUrl = process.env.PANEL_GATE_MODULE || pathToFileURL(path.resolve(__dirname, '../local-action-confirmation.mjs')).href
const id = 'hafdphheinkmmjdafclhbjhfdlbcojeg'
const url = `chrome-extension://${id}/sidepanel/sidepanel.html`
// Exact MessageSender shape captured on Windows Chrome for Testing 155.0.8059.84.
const realSender = { id, url, origin: `chrome-extension://${id}` }
const realContexts = [
  { contextType: 'BACKGROUND', frameId: -1, tabId: -1, windowId: -1 },
  { contextType: 'SIDE_PANEL', documentId: 'B4AB716B35FAF838105264C89643D456', documentOrigin: realSender.origin, documentUrl: url, frameId: 0, tabId: -1, windowId: -1 },
  { contextType: 'TAB', documentId: 'probe-document', documentUrl: `chrome-extension://${id}/probe.html`, tabId: 7, windowId: 1, frameId: 0 }
]
const tick = () => new Promise(resolve => setImmediate(resolve))
async function fixture(contexts = []) {
  const { createLocalActionGate } = await import(moduleUrl)
  const stored = { hermesLocalControl: { approvalVersion: 1, mode: 'risky', previousMode: 'risky', paused: false, log: [] } }
  const chrome = { runtime: { id, getURL: p => `chrome-extension://${id}/${p}`, getContexts: async filter => { assert.deepEqual(filter, {}); return contexts } }, storage: { local: { get: async () => stored, set: async v => Object.assign(stored, v) } } }
  const gate = createLocalActionGate(chrome)
  await gate.ready
  function port(sender = realSender) {
    const messages = [], handlers = [], disconnects = []
    let rejected = false
    const p = { name: 'hermes-local-control', sender, postMessage: m => messages.push(m), disconnect: () => { rejected = true }, onMessage: { addListener: fn => handlers.push(fn) }, onDisconnect: { addListener: fn => disconnects.push(fn) } }
    gate.attachPort(p)
    return { p, messages, handlers, close: () => disconnects.forEach(fn => fn()), rejected: () => rejected, send: m => handlers.forEach(fn => fn(m)) }
  }
  async function pending() {
    const result = gate.authorize('chrome.clipboard.readText', {}, {}, 'request'); result.catch(() => {})
    await tick()
    return { result, id: gate.view().pending[0].id }
  }
  return { gate, chrome, stored, port, pending }
}
for (const [shape, contexts] of [['omitted SIDE_PANEL', []], ['actual Chrome 155 contexts', realContexts], ['background only', realContexts.slice(0, 1)]]) {
  test(`regression: genuine Chrome 155 panel without documentId/frameId works with ${shape}`, async () => {
    const f = await fixture(contexts), p = f.port()
    await tick()
    assert.equal(p.rejected(), false)
    assert.ok(p.messages.some(m => m.type === 'local-control-state'))
    const pending = await f.pending()
    p.send({ type: 'decision', id: pending.id, decision: 'approve' })
    await pending.result
    p.send({ type: 'mode', mode: 'everything' }); await tick()
    assert.equal(f.gate.view().mode, 'everything')
    p.send({ type: 'pause', paused: true }); await tick()
    assert.equal(f.gate.view().paused, true)
  })
}
for (const [label, sender] of [
  ['web page', { ...realSender, url: 'https://evil.example/' }],
  ['content script', { ...realSender, tab: { id: 7 }, url: 'https://evil.example/' }],
  ['other extension', { ...realSender, id: 'other' }],
  ['sidepanel as normal tab', { ...realSender, tab: { id: 7 } }],
  ['popup', { ...realSender, url: `chrome-extension://${id}/popup.html` }],
  ['subframe', { ...realSender, frameId: 1 }],
  ['query', { ...realSender, url: url + '?x=1' }],
  ['hash', { ...realSender, url: url + '#x' }],
  ['path lookalike', { ...realSender, url: url + '/extra' }],
  ['foreign origin', { ...realSender, origin: 'https://evil.example' }]
]) test(`no contexts cannot weaken rejection: ${label}`, async () => {
  const f = await fixture(), p = f.port(sender)
  await tick()
  assert.equal(p.rejected(), true)
  assert.equal(p.handlers.length, 0)
  for (const action of [() => f.gate.setMode('yolo', sender, true), () => f.gate.setPaused(false, sender), () => f.gate.decide('forged', 'approve', sender)]) await assert.rejects(action(), { code: 'LOCAL_CONTROL_FORBIDDEN' })
})
test('SIDE_PANEL entries are checked when provided; contradictory document/type/path/frame/tab reject', async () => {
  for (const override of [{documentId:'other'}, {documentUrl:url+'?unexpected'}, {tabId:7}, {frameId:2}, {contextType:'TAB'}]) {
    const f = await fixture([{ ...realContexts[1], ...override }])
    const p = f.port({ ...realSender, documentId: realContexts[1].documentId })
    await tick(); assert.equal(p.rejected(), true)
  }
})
test('missing or throwing getContexts is supplementary, not a hard prerequisite', async () => {
  for (const getContexts of [undefined, async () => { throw Error('not available') }]) {
    const f = await fixture(); f.chrome.runtime.getContexts = getContexts
    const p = f.port(); await tick(); assert.equal(p.rejected(), false)
    assert.ok(p.messages.length)
  }
})
test('closed port rejects retained handlers for approval, resume and mode change', async () => {
  const f = await fixture(), p = f.port(); await tick()
  const pending = await f.pending()
  p.close()
  p.send({ type:'decision', id:pending.id, decision:'approve' })
  p.send({ type:'mode', mode:'yolo', confirmed:true })
  p.send({ type:'pause', paused:true }); await tick()
  assert.equal(f.gate.view().mode, 'risky'); assert.equal(f.gate.view().paused, false)
  assert.equal(f.gate.view().pending.length, 1)
  f.gate.cancelAll(); await assert.rejects(pending.result, {code:'LOCAL_ACTION_CANCELLED'})
})
test('disconnect during asynchronous context validation cannot attach or release a decision', async () => {
  const f = await fixture(); let release
  f.chrome.runtime.getContexts = () => new Promise(resolve => { release = resolve })
  const rejected = f.port(); rejected.close(); release([]); await tick()
  assert.equal(rejected.handlers.length, 0)
  f.chrome.runtime.getContexts = async () => []
  const p = f.port(); await tick(); const pending = await f.pending()
  f.chrome.runtime.getContexts = () => new Promise(resolve => { release = resolve })
  p.send({type:'decision', id:pending.id, decision:'approve'}); p.close(); release([]); await tick()
  assert.equal(f.gate.view().pending.length, 1)
  f.gate.cancelAll(); await assert.rejects(pending.result)
})
test('disconnect while approval audit is writing never releases the command', async () => {
  const f = await fixture(), p = f.port(); await tick(); const pending = await f.pending()
  let release; f.chrome.storage.local.set = () => new Promise(resolve => { release = resolve })
  p.send({type:'decision', id:pending.id, decision:'approve'}); await tick()
  p.close(); release(); await assert.rejects(pending.result, {code:'LOCAL_CONTROL_FORBIDDEN'})
})
