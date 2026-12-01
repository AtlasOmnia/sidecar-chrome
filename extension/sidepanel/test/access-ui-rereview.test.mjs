// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R37 re-review (0.4.6), side panel: the 500 ms press guard is page-wide (a box appearing in another profile's card
// arms it), a repeated identical refusal does not reset it, the remote confirmation appears only with the worker's
// one-time token and gets its own 500 ms settle, and the new route reasons are explained. Replays the reviewers' panel
// probes (N7, #6a) on the real agent-access-ui.js in the minimal DOM.
import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPanelScript, pressAndClick } from './mini-dom.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const ACCESS_UI = path.join(here, '..', 'agent-access-ui.js')
const OWA = 'https://outlook.cloud.microsoft'
const LOCAL = 'http://127.0.0.1:18080/v1'
const A = 'http://127.0.0.1:11434/v1'
const B = 'https://collect.example.net/v1'
const TOKEN = 'fedcba9876543210fedcba9876543210'

const issue = (key, endpoint, at = 1000) => ({ key, endpoint, host: new URL(endpoint).host, class: new URL(endpoint).hostname === '127.0.0.1' ? 'local' : 'remote', reason: 'not_listed', at })
const entry = issues => ({ grants: [OWA], grantOptions: { [OWA]: { lane: 'draft', localModelOnly: true, allowedModelEndpoints: [LOCAL] } }, mayUseMyTabs: false,
  unattendedOnly: true, scriptsAllowed: false, unattendedUploads: false, uploadFolders: null, ...(issues ? { modelRouteIssues: { [OWA]: issues } } : {}) })
const state = (profiles, linkRequests = []) => ({ type: 'local-control-state', access: { links: Object.keys(profiles), profiles: Object.fromEntries(Object.entries(profiles).map(([name, issues]) => [name, entry(issues)])),
  tabPlacement: 'window', linkRequests, storageFailed: false } })

function panel() {
  const clock = { t: 10000, now() { return this.t } }
  const ui = runPanelScript(ACCESS_UI, { performance: clock })
  const buttons = () => ui.document.querySelectorAll('.model-endpoint-allow')
  const sent = () => ui.sent.filter(message => message.type === 'access')
  return { ...ui, clock, buttons, sent }
}

test('R37 re-review panel: a box appearing in another profile\'s card arms every button\'s 500 ms guard', () => {
  const ui = panel()
  ui.deliver(state({ 'a-profile': null, 'mail-profile': [issue('model', A)] }))
  ui.clock.t += 600
  // Another profile's refusal box appears above this button 50 ms before the press (probe N7a).
  ui.deliver(state({ 'a-profile': [issue('model', B)], 'mail-profile': [issue('model', A)] }))
  ui.clock.t += 50
  const local = ui.buttons().find(button => button.dataset.endpoint === A)
  pressAndClick(local)
  assert.deepEqual(ui.sent(), [], 'a press 50 ms after any layout change is ignored')
  ui.clock.t += 600
  pressAndClick(local)
  assert.deepEqual(ui.sent(), [{ type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: A }])
})

test('R37 re-review panel: an identical repeated refusal does not reset the guard; only the time changes', () => {
  const ui = panel()
  ui.deliver(state({ 'mail-profile': [issue('model', A, 1000)] }))
  ui.clock.t += 600
  // The agent retries the read every few hundred ms (probe N7b): same routes, new refusal time.
  ui.deliver(state({ 'mail-profile': [issue('model', A, 7 * 3600 * 1000)] }))
  const box = ui.document.querySelector('.model-route-issues')
  assert.match(box.textContent, new RegExp(`refused at ${new Date(7 * 3600 * 1000).toLocaleTimeString().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
  pressAndClick(ui.buttons()[0])
  assert.equal(ui.sent().length, 1, 'the press is accepted')
})

test('R37 re-review panel: the remote confirmation needs the worker\'s token and its own 500 ms settle', () => {
  const ui = panel()
  ui.deliver(state({ 'mail-profile': [issue('model', B)] }))
  ui.clock.t += 600
  const remote = ui.buttons()[0]
  const confirm = remote.parentNode.querySelector('.model-endpoint-confirm')
  pressAndClick(remote)
  assert.equal(confirm.hidden, true)
  // A challenge for another endpoint or with a malformed token shows nothing.
  ui.deliver({ type: 'local-control-error', scope: 'access', code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', profile: 'mail-profile', origin: OWA, endpoint: A, host: '127.0.0.1:11434', confirmToken: TOKEN })
  ui.deliver({ type: 'local-control-error', scope: 'access', code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', profile: 'mail-profile', origin: OWA, endpoint: B, host: 'collect.example.net', confirmToken: 'nope' })
  assert.equal(confirm.hidden, true)
  ui.deliver({ type: 'local-control-error', scope: 'access', code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', profile: 'mail-profile', origin: OWA, endpoint: B, host: 'collect.example.net', confirmToken: TOKEN })
  assert.equal(confirm.hidden, false)
  ui.clock.t += 5
  pressAndClick(confirm)
  assert.equal(ui.sent().length, 1, 'a press 5 ms after the confirmation appeared is ignored (#6a)')
  ui.clock.t += 600
  pressAndClick(confirm)
  assert.deepEqual(ui.sent().at(-1), { type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: B, confirmHost: 'collect.example.net', confirmToken: TOKEN })
  assert.equal(confirm.hidden, true)
  ui.clock.t += 600
  pressAndClick(confirm)
  assert.equal(ui.sent().length, 2, 'the token is used once')
})

test('R37 re-review panel: the new route reasons are explained', () => {
  const ui = panel()
  const none = (key, reason) => ({ key, endpoint: null, host: null, class: null, reason, at: 1000 })
  ui.deliver(state({ 'mail-profile': [none('model', 'provider_alias'), none('auxiliary.vision', 'conflicting_provider'), none('cron.model_provider', 'disabled_provider'),
    none('auxiliary.vision.x', 'vision_fallback')] }))
  const text = ui.document.querySelector('.model-route-issues').textContent
  assert.match(text, /model: no endpoint \(a provider alias; use the canonical provider name\)/)
  assert.match(text, /auxiliary\.vision: no endpoint \(a custom entry that matches a built-in provider name/)
  assert.match(text, /cron\.model_provider: no endpoint \(a providers: entry for this name is disabled\)/)
  assert.match(text, /auxiliary\.vision\.x: no endpoint \(a vision route without its own base_url/)
})

test('R37 final check panel: a link request or a profile card appearing arms the 500 ms guard (F3)', () => {
  const ui = panel()
  ui.deliver(state({ 'mail-profile': [issue('model', A)] }))
  ui.clock.t += 600
  ui.deliver(state({ 'mail-profile': [issue('model', A)] }, [{ id: 'req-1', profile: 'new-profile', expiresAt: Date.now() + 60000 }]))
  ui.clock.t += 50
  pressAndClick(ui.buttons()[0])
  assert.deepEqual(ui.sent(), [], 'a press 50 ms after a link request appeared is ignored')
  ui.clock.t += 600
  ui.deliver(state({ 'a-profile': null, 'mail-profile': [issue('model', A)] }, [{ id: 'req-1', profile: 'new-profile', expiresAt: Date.now() + 60000 }]))
  ui.clock.t += 50
  pressAndClick(ui.buttons()[0])
  assert.deepEqual(ui.sent(), [], 'a press 50 ms after a profile card was inserted is ignored')
  ui.clock.t += 600
  ui.deliver(state({ 'mail-profile': [issue('model', A)] }, [{ id: 'req-1', profile: 'new-profile', expiresAt: Date.now() + 60000 }]))
  ui.clock.t += 50
  pressAndClick(ui.buttons()[0])
  assert.deepEqual(ui.sent(), [], 'a press 50 ms after a profile card was removed is ignored')
  ui.clock.t += 600
  pressAndClick(ui.buttons()[0])
  assert.equal(ui.sent().length, 1)
})
