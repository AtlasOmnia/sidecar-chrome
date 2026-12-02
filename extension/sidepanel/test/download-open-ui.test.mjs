// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'
import { runPanelScript } from './mini-dom.mjs'
import { actionPreview } from '../../action-policy.mjs'
const { workerFixture } = createRequire(import.meta.url)('../../test/fixtures/fake-chrome.js')
const script = fileURLToPath(new URL('../local-control-ui.js', import.meta.url))
const state = { type: 'local-control-state', mode: 'yolo', paused: false, pending: [], log: [] }
// YOLO copy must match the gate: cross-site read-to-write cards are skipped in YOLO (behavior pinned below),
// user-tab sharing warnings still ask, and every downloaded-file open asks. No blanket "sharing safeguards" claim.
const overclaim = /sharing safeguards|never ask|without asking/i
test('YOLO banner, confirm and both settings name what still asks and what YOLO skips', () => {
  const ui = runPanelScript(script)
  ui.deliver(state)
  const banner = ui.document.getElementById('localControlStatus').textContent
  assert.match(banner, /cross-site read-to-write prompts off/i)
  assert.match(banner, /downloaded-file opens and user-tab sharing warnings still ask/i)
  assert.doesNotMatch(banner, overclaim)
  const html = fs.readFileSync(new URL('../sidepanel.html', import.meta.url), 'utf8')
  const labels = [...html.matchAll(/value="yolo"[^\n]+/g)]
  assert.equal(labels.length, 2)
  for (const [label] of labels) {
    assert.match(label, /Skip ordinary prompts and cross-site read-to-write checks/)
    assert.match(label, /Downloaded-file opens and user-tab sharing warnings still ask/)
    assert.doesNotMatch(label, overclaim)
  }
  const confirms = [...fs.readFileSync(script, 'utf8').matchAll(/window\.confirm\('([^']+)'\)/g)].map(m => m[1])
  assert.equal(confirms.length, 1)
  assert.match(confirms[0], /cross-site read-to-write checks are off/)
  assert.match(confirms[0], /Downloaded-file opens still need approval for each file: OS handlers may run code outside the browser/)
  assert.match(confirms[0], /User-tab sharing warnings and Pause still apply/)
  assert.doesNotMatch(confirms[0], overclaim)
})
test('README YOLO safety bullet discloses skipped cross-site checks and the download-open exception', () => {
  const readme = fs.readFileSync(new URL('../../../README.md', import.meta.url), 'utf8')
  const bullet = readme.split('\n').filter(line => line.startsWith('- **Approval is not a sandbox:**'))
  assert.equal(bullet.length, 1)
  assert.match(bullet[0], /YOLO skips ordinary action prompts and cross-site read-to-write checks/)
  assert.match(bullet[0], /user-tab sharing warnings still ask/)
  assert.match(bullet[0], /opening a downloaded file always needs a fresh panel approval/)
  assert.match(bullet[0], /OS file handlers can launch local applications or run code outside the browser/)
  assert.doesNotMatch(bullet[0], /sharing safeguards/i)
})
test('YOLO gate behavior the copy describes: cross-site write unprompted, user-tab warning and download open still ask', async () => {
  const ctx = { profile: 'moderation', caller: 'chat', session: 'moderation|s:flow', reads: ['https://a.example'] }
  const flowTarget = { url: 'https://b.example/', flowDestinations: ['https://b.example/'] }
  const settle = p => p.then(() => 'ok', e => e.code)
  const tick = () => new Promise(resolve => setImmediate(resolve))
  const yolo = await workerFixture({ mode: 'yolo', grants: [] })
  assert.equal(await settle(yolo.gate.authorize('chrome.selection.set', {}, flowTarget, 'flow-yolo', ctx)), 'ok')
  assert.equal(yolo.gate.view().pending.length, 0, 'YOLO skips the cross-site read-to-write card')
  const risky = await workerFixture({ mode: 'risky', grants: [] })
  const held = settle(risky.gate.authorize('chrome.selection.set', {}, flowTarget, 'flow-risky', ctx))
  for (let n = 0; n < 100 && !risky.gate.view().pending.length; n++) await tick()
  assert.ok(risky.gate.view().pending[0]?.dataFlow, 'risky shows the cross-site read-to-write card')
  risky.gate.cancelAll(); assert.equal(await held, 'LOCAL_ACTION_CANCELLED')
  for (const [tool, target] of [['chrome.dom.snapshot', { userReadRisk: true, url: 'https://b.example/' }], ['chrome.downloads.open', {}]]) {
    const asked = settle(yolo.gate.authorize(tool, { id: 91 }, target, `ask-${tool}`, ctx))
    for (let n = 0; n < 100 && !yolo.gate.view().pending.length; n++) await tick()
    assert.equal(yolo.gate.view().pending.length, 1, `${tool} still asks in YOLO`)
    yolo.gate.cancelAll(); assert.equal(await asked, 'LOCAL_ACTION_CANCELLED')
  }
})
for (const decision of ['approve', 'deny']) test(`download card shows exact preview and only trusted ${decision} emits a decision`, () => {
  const ui = runPanelScript(script)
  const preview = actionPreview('chrome.downloads.open', { id: 91 }, { downloads: [{ id: 91, filename: 'report.txt', url: 'https://files.example/secret' }] })
  ui.deliver({ ...state, pending: [{ ...preview, id: 'request-91', expiresAt: Date.now() + 30000 }] })
  const card = ui.document.querySelector('.local-request')
  assert.match(card.textContent, /91 · report.txt · https:\/\/files.example/)
  assert.match(card.textContent, /operating-system handler.*run code outside the browser/)
  assert.doesNotMatch(card.textContent, /\/secret/)
  const button = [...card.querySelectorAll('button')].find(b => b.textContent === (decision === 'approve' ? 'Approve once' : 'Deny'))
  button.dispatch('click', { isTrusted: false })
  assert.equal(ui.sent.filter(m => m.type === 'decision').length, 0)
  button.dispatch('click', { isTrusted: true })
  assert.deepEqual(ui.sent.filter(m => m.type === 'decision'), [{ type: 'decision', id: 'request-91', decision }])
  ui.deliver(state)
  assert.equal(ui.document.querySelector('.local-request'), null)
})
