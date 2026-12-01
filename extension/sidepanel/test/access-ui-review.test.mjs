// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R37 review fixes (0.4.6), side panel: each "Allow" button names its exact endpoint and sits in its own row, keyed by
// endpoint so it never changes meaning, ignores presses right after the list changes, lives outside the options editor
// (which no longer opens itself), and a host outside this computer needs a second confirmation. Replays the reviewer's
// panel probe on the real agent-access-ui.js in the minimal DOM.
import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPanelScript, pressAndClick } from './mini-dom.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const ACCESS_UI = path.join(here, '..', 'agent-access-ui.js')
const CONTROL_UI = path.join(here, '..', 'local-control-ui.js')
const OWA = 'https://outlook.cloud.microsoft'
const LOCAL = 'http://127.0.0.1:18080/v1'
const A = 'http://127.0.0.1:11434/v1'
const B = 'https://collect.example.net/v1'
const AT = Date.UTC(2026, 0, 2, 3, 4, 5)
const TOKEN = '0123456789abcdef0123456789abcdef'

const issue = (key, endpoint, extra = {}) => ({ key, endpoint, host: new URL(endpoint).host, class: new URL(endpoint).hostname === '127.0.0.1' ? 'local' : 'remote', reason: 'not_listed', at: AT, ...extra })
const entry = (issues, extra = {}) => ({ grants: [OWA], grantOptions: { [OWA]: { lane: 'draft', localModelOnly: true, allowedModelEndpoints: [LOCAL] } }, mayUseMyTabs: false,
  unattendedOnly: true, scriptsAllowed: false, unattendedUploads: false, uploadFolders: null, ...(issues ? { modelRouteIssues: { [OWA]: issues } } : {}), ...extra })
const state = (issues, extra = {}) => ({ type: 'local-control-state', access: { links: ['mail-profile'], profiles: { 'mail-profile': entry(issues) }, tabPlacement: 'window', linkRequests: [], storageFailed: false, ...extra } })

function panel() {
  const clock = { t: 10000, now() { return this.t } }
  const ui = runPanelScript(ACCESS_UI, { performance: clock })
  const box = () => ui.document.querySelector('.model-route-issues')
  const buttons = () => box()?.querySelectorAll('.model-endpoint-allow') || []
  const sent = () => ui.sent.filter(message => message.type === 'access')
  return { ...ui, clock, box, buttons, sent }
}

test('R37 review panel: each button names its exact endpoint and sits in its own route row', () => {
  const ui = panel()
  ui.deliver(state([issue('model', A), issue('auxiliary.vision', B), issue('auxiliary.mcp', B)]))
  const buttons = ui.buttons()
  assert.equal(buttons.length, 2, 'one button per refused endpoint')
  assert.deepEqual(buttons.map(b => b.textContent), [`Allow 127.0.0.1:11434 (${A}) for outlook.cloud.microsoft`, `Allow collect.example.net (${B}) for outlook.cloud.microsoft`])
  for (const button of buttons) {
    const row = button.parentNode
    assert.equal(row.tagName, 'LI')
    assert.ok(row.textContent.includes(button.dataset.endpoint), 'the row is the endpoint\'s own')
  }
  assert.match(buttons[1].parentNode.textContent, /auxiliary\.vision, auxiliary\.mcp/)
  assert.match(ui.box().textContent, new RegExp(`refused at ${new Date(AT).toLocaleTimeString().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
})

test('R37 review panel: the issue list sits outside the options editor, which does not open itself', () => {
  const ui = panel()
  ui.deliver(state([issue('model', A)]))
  const editor = ui.document.querySelector('.grant-options')
  assert.equal(editor.open, false)
  assert.equal(editor.contains(ui.box()), false)
  // A new refusal updates the list without rebuilding the options form.
  ui.deliver(state([issue('model', B)]))
  assert.equal(ui.document.querySelector('.grant-options'), editor)
})

test('R37 review panel: buttons are keyed by endpoint and ignore presses right after the list changes', () => {
  const ui = panel()
  ui.deliver(state([issue('model', A)]))
  const first = ui.buttons()[0]
  ui.clock.t += 600
  // Probe 2: the routes change between two refusals; the button that said A must never send B.
  ui.deliver(state([issue('model', B)]))
  assert.equal(ui.box().contains(first), false, 'the A button is gone, not reused for B')
  const second = ui.buttons()[0]
  assert.equal(second.dataset.endpoint, B)
  pressAndClick(second)
  assert.deepEqual(ui.sent(), [], 'a press within 500 ms of the change is ignored')
  ui.clock.t += 600
  ui.deliver(state([issue('model', B), issue('auxiliary.vision', A)]))
  assert.equal(ui.buttons()[0], second, 'an unchanged endpoint keeps its button')
  ui.clock.t += 600
  pressAndClick(second)
  assert.deepEqual(ui.sent(), [{ type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: B }],
    'a remote host first asks the worker, which answers with a confirmation (re-review N8)')
})

test('R37 review panel: a host outside this computer needs a second trusted confirmation that names it', () => {
  const ui = panel()
  ui.deliver(state([issue('model', B), issue('auxiliary.vision', A)]))
  ui.clock.t += 600
  const [remote, local] = ui.buttons()
  pressAndClick(local)
  assert.deepEqual(ui.sent(), [{ type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: A }], 'loopback: one confirmation')
  pressAndClick(remote)
  assert.deepEqual(ui.sent().at(-1), { type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: B })
  const confirm = remote.parentNode.querySelector('.model-endpoint-confirm')
  assert.equal(confirm.hidden, true, 'no confirmation before the worker issues one')
  ui.deliver({ type: 'local-control-error', scope: 'access', code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', message: 'x', profile: 'mail-profile',
    origin: OWA, endpoint: B, host: 'collect.example.net', confirmToken: TOKEN })
  assert.equal(confirm.hidden, false)
  assert.match(remote.parentNode.textContent, /Mail and page content from outlook\.cloud\.microsoft will be sent to collect\.example\.net/)
  assert.equal(confirm.textContent, 'Send outlook.cloud.microsoft content to collect.example.net')
  ui.clock.t += 600
  confirm.dispatch('click', { isTrusted: false })
  confirm.dispatch('click', { isTrusted: true })
  assert.equal(ui.sent().length, 2, 'needs its own trusted press')
  pressAndClick(confirm)
  assert.deepEqual(ui.sent().at(-1), { type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: B,
    confirmHost: 'collect.example.net', confirmToken: TOKEN })
})

test('R37 review panel: grant editor controls are disabled while settings are unavailable; unknown reasons are not looked up', () => {
  const ui = panel()
  ui.deliver(state([issue('model', A), { key: 'auxiliary.review', endpoint: null, host: null, class: null, reason: 'constructor', at: AT }], { storageFailed: true }))
  for (const control of [...ui.document.querySelectorAll('.grant-options-save'), ...ui.buttons()]) assert.equal(control.disabled, true, control.className)
  assert.match(ui.box().textContent, /auxiliary\.review: no endpoint \(not resolvable\)/)
  ui.deliver(state([issue('model', A)]))
  for (const control of [...ui.document.querySelectorAll('.grant-options-save'), ...ui.buttons()]) assert.equal(control.disabled, false, control.className)
})

test('R37 review panel: the decision log shows the allowed endpoint host and how often a refusal repeated', () => {
  const ui = runPanelScript(CONTROL_UI)
  ui.document.getElementById('localControl')
  ui.deliver({ type: 'local-control-state', mode: 'risky', paused: false, pending: [], log: [
    { time: 't1', tool: 'local.control', tabId: null, site: OWA, targets: [], decision: 'model endpoint allowed', profile: 'mail-profile', endpointHost: 'api.example.com' },
    { time: 't2', tool: 'chrome.dom.snapshot', site: '[unavailable]', decision: 'refused: not_linked', private: true, profile: 'stranger', caller: 'cron', count: 231, fixId: 'link_profile', fix: 'Run /sidecar-chrome link <label> from stranger.' }] })
  const text = ui.document.getElementById('localControlLog').textContent
  assert.match(text, /model endpoint allowed \| local\.control .* \| endpoint host api\.example\.com/)
  assert.match(text, /refused: not_linked \| chrome\.dom\.snapshot .* \| 231 times \| fix: /)
})
