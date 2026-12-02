// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import { runPanelScript } from './mini-dom.mjs'
import { actionPreview } from '../../action-policy.mjs'
const script = fileURLToPath(new URL('../local-control-ui.js', import.meta.url))
const state = { type: 'local-control-state', mode: 'yolo', paused: false, pending: [], log: [] }
test('YOLO banner and both settings explain the download-open exception', () => {
  const ui = runPanelScript(script)
  ui.deliver(state)
  assert.match(ui.document.getElementById('localControlStatus').textContent, /downloaded-file opens.*still ask/i)
  const html = fs.readFileSync(new URL('../sidepanel.html', import.meta.url), 'utf8')
  const labels = [...html.matchAll(/value="yolo"[^\n]+/g)]
  assert.equal(labels.length, 2)
  for (const [label] of labels) { assert.match(label, /Downloaded-file opens still ask/); assert.doesNotMatch(label, /Never ask/) }
  assert.match(fs.readFileSync(script, 'utf8'), /OS handlers may run code outside the browser/)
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
