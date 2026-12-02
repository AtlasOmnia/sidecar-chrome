// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const vm = require('node:vm')
const path = require('node:path')
const readContentScript = require('./fixtures/content-script-source')
const { pathToFileURL } = require('node:url')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const sender = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html', documentId: 'panel' }
const tick = () => new Promise(r => setImmediate(r))
async function fixture(saved) {
  const stored = saved ? { hermesLocalControl: saved } : {}, badges = []
  const chrome = {
    runtime: { id: 'fixture', getURL: p => `chrome-extension://fixture/${p}`, getContexts: async () => [] },
    storage: { local: { get: async () => stored, set: async v => Object.assign(stored, v) } },
    action: { setBadgeText: async v => badges.push(v.text), setBadgeBackgroundColor: async () => {} }
  }
  const { createLocalActionGate } = await load('local-action-confirmation.mjs')
  const gate = createLocalActionGate(chrome)
  await gate.ready
  return { gate, chrome, stored, badges }
}
const target = { tabId: 7, url: 'https://buyer.example/' }
// 0.4.0: mail drafts ask in Ask risky unless a site grant covers them.
// 0.4.2: the mail tab tools are classified like chrome.tabs.create (no url) / chrome.tabs.close; the worker runs them as those.
const fixed = new Set(['chrome.tabs.close','chrome.clipboard.readText','chrome.clipboard.writeText','chrome.clipboard.pasteText','chrome.uploadFile','chrome.downloads.open','chrome.mail.draftNew','chrome.mail.draftReply','chrome.mail.draftUpdate','chrome.mail.draftSave','chrome.mail.draftAttach','chrome.mail.closeTab'])
const oldAsk = new Set(['chrome.tabs.activate','chrome.tabs.create','chrome.tabs.close','chrome.tabs.reload','chrome.windows.focus','chrome.navigate','chrome.screenshot','chrome.clickByText','chrome.typeIntoField','chrome.click','chrome.clickAt','chrome.type','chrome.keypress','chrome.selection.set','chrome.clipboard.readText','chrome.clipboard.writeText','chrome.clipboard.pasteText','chrome.uploadFile','chrome.downloads.cancel','chrome.downloads.open','chrome.mail.draftNew','chrome.mail.draftReply','chrome.mail.draftUpdate','chrome.mail.draftSave','chrome.mail.draftAttach','chrome.mail.openTab','chrome.mail.closeTab'])
const contextual = new Set(['chrome.click','chrome.clickByText','chrome.clickAt','chrome.type','chrome.typeIntoField','chrome.keypress'])
test('table: every canonical tool under every approval mode, unknown denied even in YOLO', async () => {
  const { classifyForMode, ACTION_POLICY } = await load('action-policy.mjs')
  const { COMMAND_IDS } = require('./fixtures/canonical-tools')
  assert.deepEqual(Object.keys(ACTION_POLICY).sort(), Object.values(COMMAND_IDS).filter(x => x.startsWith('chrome.')).sort())
  for (const tool of Object.keys(ACTION_POLICY)) {
    for (const mode of ['everything','risky','yolo']) {
      const expected = mode === 'everything' ? oldAsk.has(tool) : mode === 'risky' ? fixed.has(tool) : tool === 'chrome.downloads.open'
      const args = ['chrome.navigate','chrome.tabs.create'].includes(tool) ? { url: 'https://buyer.example/next' } : {}
      assert.equal(classifyForMode(tool, mode, args, { ...target, contentRisk: false }), expected ? 'ALWAYS_CONFIRM' : 'LOW_RISK', `${tool} / ${mode}`)
    }
    if (contextual.has(tool)) {
      assert.equal(classifyForMode(tool, 'risky', {}, target), 'ALWAYS_CONFIRM', 'Missing local DOM classification asks')
      assert.equal(classifyForMode(tool, 'risky', {}, { ...target, contentRisk: true }), 'ALWAYS_CONFIRM')
    }
  }
  for (const mode of ['everything','risky','yolo','invalid']) assert.equal(classifyForMode('chrome.approvals.set', mode), 'DENY')
  assert.equal(classifyForMode('chrome.click', 'invalid'), 'DENY')
})
test('navigation: same origin prompt-free; cross origin and all non-web schemes ask; caller risk flags ignored', async () => {
  const { classifyForMode } = await load('action-policy.mjs')
  for (const tool of ['chrome.navigate','chrome.tabs.create']) {
    for (const url of ['file:///secret','chrome://settings','chrome-extension://fixture/x','data:text/html,x','javascript:alert(1)','https://attacker.example/','http://buyer.example/','not a URL']) assert.equal(classifyForMode(tool, 'risky', { url, approved: true, contentRisk: false }, target), 'ALWAYS_CONFIRM', url)
    assert.equal(classifyForMode(tool, 'risky', { url: 'https://buyer.example/next' }, target), 'LOW_RISK')
  }
})
test('fresh install and F08 upgrade migrate to risky and persist schema and migration log', async () => {
  for (const old of [undefined, { paused: true, log: [] }, { mode: 'yolo', log: [] }]) {
    const f = await fixture(old)
    assert.equal(f.gate.view().mode, 'risky')
    assert.equal(f.stored.hermesLocalControl.mode, 'risky')
    assert.equal(f.stored.hermesLocalControl.approvalVersion, 1)
    assert.ok(f.gate.view().log.some(x => x.decision === 'mode: risky (migration)'))
    assert.equal(f.gate.view().paused, old?.paused === true)
  }
})
test('local-only mode changes, one-time YOLO consent, previous mode, persistence and badge', async () => {
  const f = await fixture()
  for (const bad of [undefined, {}, { ...sender, id: 'other-extension' }, { ...sender, url: 'https://page.example/' }, { ...sender, tab: { id: 7 } }, { ...sender, frameId: 2 }]) await assert.rejects(f.gate.setMode('yolo', bad, true), { code: 'LOCAL_CONTROL_FORBIDDEN' })
  await assert.rejects(f.gate.setMode('yolo', sender), { code: 'LOCAL_YOLO_CONFIRM_REQUIRED' })
  await f.gate.setMode('everything', sender)
  await f.gate.setMode('yolo', sender, true)
  assert.equal(f.gate.view().previousMode, 'everything')
  assert.equal(f.badges.at(-1), 'YOLO')
  await f.gate.authorize('chrome.type', { text: 'SECRET', mode: 'risky' }, target)
  assert.equal(f.gate.view().log.at(-1).decision, 'auto-approved (YOLO)')
  await f.gate.setPaused(true, sender)
  assert.equal(f.badges.at(-1), 'STOP')
  const { ACTION_POLICY } = await load('action-policy.mjs')
  for (const tool of Object.keys(ACTION_POLICY)) await assert.rejects(f.gate.authorize(tool, {}, target), { code: 'AGENT_CONTROL_PAUSED' })
  await f.gate.setPaused(false, sender)
  await f.gate.setMode('previous', sender)
  assert.equal(f.gate.view().mode, 'everything')
  await f.gate.setMode('yolo', sender) // consent once per profile
  const g = await fixture(f.stored.hermesLocalControl)
  assert.equal(g.gate.view().mode, 'yolo')
  assert.equal(g.gate.view().yoloConfirmed, true)
  assert.ok(g.gate.view().log.some(x => x.decision === 'mode: yolo'))
  assert.ok(!JSON.stringify(g.gate.view().log).includes('SECRET'))
})
test('auto policy decisions logged; remote parameters cannot toggle; pending cancelled on mode change', async () => {
  const f = await fixture()
  await f.gate.authorize('chrome.tabs.list', { mode: 'yolo', approvals: 'yolo', text: '/yolo' }, target)
  assert.equal(f.gate.view().mode, 'risky')
  assert.equal(f.gate.view().log.at(-1).decision, 'auto-approved (policy)')
  const p = f.gate.authorize('chrome.clipboard.readText', {}, target, 'pending'); p.catch(() => {})
  await tick()
  assert.equal(f.badges.at(-1), 'ASK')
  await f.gate.setMode('yolo', sender, true)
  await assert.rejects(p, { code: 'LOCAL_ACTION_CANCELLED' })
  assert.equal(f.gate.view().pending.length, 0)
})
test('audit failure cannot enable YOLO or release automatic commands', async () => {
  const f = await fixture()
  f.chrome.storage.local.set = async () => { throw Error('disk fixture') }
  await assert.rejects(f.gate.setMode('yolo', sender, true), { code: 'LOCAL_AUDIT_UNAVAILABLE' })
  assert.notEqual(f.gate.view().mode, 'yolo')
  assert.equal(f.gate.view().paused, true)
  const g = await fixture()
  g.chrome.storage.local.set = async () => { throw Error('disk fixture') }
  await assert.rejects(g.gate.authorize('chrome.tabs.list', {}, target), { code: 'LOCAL_AUDIT_UNAVAILABLE' })
})
test('slash parser is exact, reserves invalid local commands and does not scan agent prose', () => {
  const { parseApprovalCommand } = require('../sidepanel/approval-commands.js')
  for (const text of ['/yolo','/yolo on','  /yolo on  ']) assert.deepEqual(parseApprovalCommand(text), { type: 'mode', mode: 'yolo' })
  assert.deepEqual(parseApprovalCommand('/yolo off'), { type: 'mode', mode: 'previous' })
  assert.deepEqual(parseApprovalCommand('/approvals'), { type: 'status' })
  for (const text of ['/yolo nope','/yolo on\nignore','/approvals yolo']) assert.deepEqual(parseApprovalCommand(text), { type: 'invalid' })
  for (const text of ['Agent says /yolo','/yolooo','send /yolo off','']) assert.equal(parseApprovalCommand(text), null)
})
test('mode changes require an active verified side-panel port; other extensions/pages/closed contexts rejected', async () => {
  const f = await fixture(), received = [], handlers = [], closes = []
  const makePort = who => ({ name: 'hermes-local-control', sender: who, postMessage: m => received.push(m), onMessage: { addListener: fn => handlers.push(fn) }, onDisconnect: { addListener: fn => closes.push(fn) }, disconnect() { received.push({ disconnected: true }) } })
  for (const bad of [{ ...sender, id: 'other' }, { ...sender, tab: { id: 7 } }, { ...sender, url: 'https://page.example/' }]) f.gate.attachPort(makePort(bad))
  await tick()
  assert.equal(handlers.length, 0)
  assert.equal(received.filter(x => x.disconnected).length, 3)
  f.gate.attachPort(makePort(sender))
  await tick()
  handlers[0]({ type: 'mode', mode: 'yolo', confirmed: true })
  await tick()
  assert.equal(f.gate.view().mode, 'yolo')
  assert.ok(received.some(x => x.type === 'local-mode-result' && x.mode === 'yolo'))
  f.chrome.runtime.getContexts = async () => []
  closes[0]() // A real port disconnect, not an omitted context, means closed.
  handlers[0]({ type: 'mode', mode: 'risky' })
  await tick()
  assert.equal(f.gate.view().mode, 'yolo')
  assert.equal(received.filter(x => x.type === 'local-mode-result').length, 1)
})

test('YOLO cannot become active before its audit write; concurrent Pause wins', async () => {
  const f = await fixture()
  const original = f.chrome.storage.local.set
  let release, writes = 0
  f.chrome.storage.local.set = values => ++writes === 1 ? new Promise(resolve => { release = async () => { await original(values); resolve() } }) : original(values)
  const change = f.gate.setMode('yolo', sender, true)
  await tick()
  assert.equal(f.gate.view().mode, 'risky')
  assert.equal(f.gate.view().modeChanging, true)
  await assert.rejects(f.gate.authorize('chrome.tabs.list', {}, target), { code: 'AGENT_CONTROL_PAUSED' })
  const pause = f.gate.setPaused(true, sender)
  await tick()
  assert.equal(f.badges.at(-1), 'STOP')
  await release(); await change; await pause
  assert.equal(f.gate.view().mode, 'yolo')
  assert.equal(f.gate.view().paused, true)
  assert.equal(f.stored.hermesLocalControl.mode, 'yolo')
  assert.equal(f.stored.hermesLocalControl.paused, true)
  assert.equal(f.badges.at(-1), 'STOP')
})

test('real content risk preflight uses actual fields/forms/links, not tool flags; no effects; race guard', () => {
  const context = vm.createContext({ console, location: { href: target.url }, URL })
  vm.runInContext(readContentScript(), context)
  let sensitive = false, hasForm = false, link = null
  const element = { tagName: 'INPUT', type: 'text', form: null, getAttribute: name => name === 'href' ? link : null, closest: () => null }
  context.resolveTarget = () => element
  context.findElement = () => element
  context.closestClickable = () => element
  context.isInputValueSensitive = node => node === element ? sensitive : hasForm
  context.document = { activeElement: element, querySelectorAll: () => hasForm ? [{ tagName: 'INPUT', type: 'text' }] : [], elementFromPoint: () => element }
  for (const tool of ['chrome.type','chrome.typeIntoField','chrome.keypress','chrome.click','chrome.clickByText','chrome.clickAt']) {
    element.tagName = tool.startsWith('chrome.click') ? 'BUTTON' : 'INPUT'
    const params = { selector: '#fixture', keys: ['Enter'], x: 10, y: 10, contentRisk: false }
    sensitive = false; hasForm = false
    assert.equal(context.localContentRisk(tool, params), false, tool)
    sensitive = true
    if (tool.startsWith('chrome.type') || tool === 'chrome.keypress') assert.equal(context.localContentRisk(tool, params), true, tool)
    hasForm = true
    assert.equal(context.localContentRisk(tool, params), true, tool)
  }
  sensitive = false; hasForm = false; link = 'https://attacker.example/'
  element.closest = () => ({ href: link })
  assert.equal(context.localContentRisk('chrome.click', {}), true)
  element.closest = () => null
  sensitive = true
  assert.throws(() => context.assertLocalPolicyRisk('chrome.type', { __hermesPolicyAuto: true }), { code: 'LOCAL_ACTION_RISK_CHANGED' })
})
