// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R37 (0.4.6): the side panel's profile card couples upload folders with "Allow unattended uploads", offers "Allow this
// endpoint" for a refused model route (a trusted press and click, exactly that endpoint), and the decision log shows
// each refusal's fix. The real panel scripts run against a minimal DOM (mini-dom.mjs).
import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { runPanelScript, pressAndClick } from './mini-dom.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const ACCESS_UI = path.join(here, '..', 'agent-access-ui.js')
const CONTROL_UI = path.join(here, '..', 'local-control-ui.js')
const OWA = 'https://outlook.cloud.microsoft'
const ENDPOINT = 'http://127.0.0.1:18080/v1'
const CLOUD = 'https://api.example.com/v1'
const DIGEST = 'b'.repeat(64)

function profileEntry(extra = {}) {
  return { grants: [OWA], grantOptions: { [OWA]: { lane: 'draft', localModelOnly: true, allowedModelEndpoints: [ENDPOINT] } }, mayUseMyTabs: false,
    unattendedOnly: true, scriptsAllowed: false, unattendedUploads: false, uploadFolders: { count: 2, digest: DIGEST }, ...extra }
}
function panel(entry = profileEntry()) {
  // A fake clock: 0.4.6 review buttons ignore presses within 500 ms of a list change.
  const clock = { t: 10000, now() { return this.t } }
  const ui = runPanelScript(ACCESS_UI, { performance: clock })
  ui.deliver({ type: 'local-control-state', access: { links: ['mail-profile'], profiles: { 'mail-profile': entry }, tabPlacement: 'window', linkRequests: [], storageFailed: false } })
  clock.t += 1000
  const card = ui.document.querySelector('.profile-card')
  const changes = () => ui.sent.filter(message => message.type === 'access')
  return { ...ui, card, changes, clock }
}

test('R37 panel: upload folders on an unattended profile show the unattended-uploads switch with why it is needed; it stays off', () => {
  const ui = panel()
  const row = ui.card.querySelector('.uploads-row')
  assert.match(row.textContent, /Allow unattended uploads/)
  assert.equal(row.querySelector('input').checked, false, 'default off: the panel never turns it on')
  const note = ui.card.querySelector('.uploads-coupling')
  assert.equal(note.hidden, false)
  assert.match(note.textContent, /no one can approve/i)
  assert.match(note.textContent, /2 folders/)
  assert.match(note.textContent, /Allow unattended uploads/)
  assert.equal(ui.changes().length, 0, 'rendering sends nothing')
  // Cron jobs of an attended profile cannot wait for approval either: same switch, its own wording.
  const attended = panel(profileEntry({ unattendedOnly: false }))
  const attendedNote = attended.card.querySelector('.uploads-coupling')
  assert.equal(attendedNote.hidden, false)
  assert.match(attendedNote.textContent, /cron jobs and scripts/)
  for (const entry of [profileEntry({ unattendedUploads: true }), profileEntry({ uploadFolders: { count: 0, digest: DIGEST } }), profileEntry({ uploadFolders: null })]) {
    assert.equal(panel(entry).card.querySelector('.uploads-coupling').hidden, true, JSON.stringify(entry.uploadFolders) + entry.unattendedUploads)
  }
})

test('R37 panel: the switch changes only with a trusted press and click on it', () => {
  const ui = panel()
  const input = ui.card.querySelector('.uploads-row').querySelector('input')
  input.checked = true
  input.dispatch('change', { isTrusted: false })
  input.dispatch('change', { isTrusted: true })
  assert.equal(ui.changes().length, 0, 'no trusted press first')
  input.dispatch('pointerdown', { isTrusted: true })
  input.checked = true   // what the real click does before Chrome fires change
  input.dispatch('change', { isTrusted: true })
  assert.deepEqual(ui.changes(), [{ type: 'access', action: 'unattended-uploads', profile: 'mail-profile', value: true }])
})

test('R37 panel: a refused model route offers "Allow" for exactly that endpoint, only on a trusted press and click', () => {
  const issues = { [OWA]: [{ key: 'model', endpoint: CLOUD, host: 'api.example.com', class: 'remote', reason: 'not_listed', at: 1 }, { key: 'auxiliary.compression', endpoint: null, host: null, class: null, reason: 'auto', at: 1 }] }
  const ui = panel(profileEntry({ modelRouteIssues: issues }))
  const box = ui.card.querySelector('.model-route-issues')
  assert.ok(box, 'shown under the grant')
  assert.match(box.textContent, /model: api\.example\.com/)
  assert.match(box.textContent, /auxiliary\.compression: no endpoint \(automatic provider selection/)
  assert.match(box.textContent, /config\.yaml/)
  const buttons = box.querySelectorAll('.model-endpoint-allow')
  assert.equal(buttons.length, 1, 'no button for a route without an endpoint')
  // 0.4.6 review: the button names the exact host and endpoint.
  assert.equal(buttons[0].textContent, 'Allow api.example.com (https://api.example.com/v1) for outlook.cloud.microsoft')
  assert.match(buttons[0].getAttribute('aria-label'), /https:\/\/api\.example\.com\/v1/)
  buttons[0].dispatch('click', { isTrusted: false })
  buttons[0].dispatch('click', { isTrusted: true })
  assert.equal(ui.changes().length, 0, 'a click without a trusted press first does nothing')
  pressAndClick(buttons[0])
  // Re-review N8: a host outside this computer: the worker answers with a one-time token, then the panel confirms.
  assert.deepEqual(ui.changes(), [{ type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: CLOUD }])
  const token = '00112233445566778899aabbccddeeff'
  ui.deliver({ type: 'local-control-error', scope: 'access', code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', message: 'x', profile: 'mail-profile', origin: OWA, endpoint: CLOUD, host: 'api.example.com', confirmToken: token })
  ui.clock.t += 600
  pressAndClick(box.querySelector('.model-endpoint-confirm'))
  assert.deepEqual(ui.changes().at(-1), { type: 'access', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: CLOUD, confirmHost: 'api.example.com', confirmToken: token })
  ui.deliver({ type: 'local-access-result', action: 'grant-allow-endpoint', profile: 'mail-profile', origin: OWA, endpoint: CLOUD })
  assert.match(ui.document.getElementById('accessStatus').textContent, /https:\/\/api\.example\.com\/v1 allowed for https:\/\/outlook\.cloud\.microsoft \(mail-profile\)/)
  assert.equal(panel().card.querySelector('.model-route-issues').hidden, true, 'nothing to show without a refusal')
})

test('R37 panel: the decision log shows each refusal with its fix', () => {
  const ui = runPanelScript(CONTROL_UI)
  ui.document.getElementById('localControl')
  ui.deliver({ type: 'local-control-state', mode: 'risky', paused: false, pending: [], log: [
    { time: 't1', tool: 'chrome.mail.draftAttach', tabId: null, site: OWA, targets: [], decision: 'needs approval (cron)', profile: 'mail-profile', caller: 'cron',
      fixId: 'allow_unattended_uploads', fix: "No one is available to approve this upload: turn on 'Allow unattended uploads' for mail-profile in Sidecar settings > Hermes profiles and cron jobs." },
    { time: 't2', tool: 'chrome.tabs.list', tabId: null, site: '[unavailable]', targets: [], decision: 'auto-approved (policy)' }] })
  const text = ui.document.getElementById('localControlLog').textContent
  assert.match(text, /needs approval \(cron\) \| chrome\.mail\.draftAttach .* \| fix: No one is available to approve this upload: turn on 'Allow unattended uploads' for mail-profile/)
  assert.ok(!/auto-approved \(policy\).*fix:/.test(text))
})
