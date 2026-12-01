// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { attachmentPage } = require('./fixtures/owa-attachments')
const PDF = Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.alloc(606)])
const args = p => ({ draftId: p.draftId, fileName: 'report.pdf', mimeType: 'application/pdf', fileBase64: PDF.toString('base64'), deadlineAt: p.clock() + 120000 })
const attach = (p, extra = {}) => {
  // Advance only this fixture's wait clock: no wall-clock deadline race under the parallel suite.
  if (!p.clock) {
    let now = Date.now()
    p.clock = () => now
    p.h.context.Date = class extends Date { static now() { return now } }
    p.h.context.setTimeout = (fn, ms) => setImmediate(() => { now += Math.max(1000, ms); fn() })
  }
  return p.h.send('chrome.mail.draftAttach', { ...args(p), ...extra })
}
test('R36 direct background input upload skips image input, ribbon, menu and picker; clears FileList', async () => {
  const p = await attachmentPage()
  assert.equal(p.inputs.length, 4)
  assert.equal(p.inputs[0].getAttribute('accept'), 'image/*')
  assert.equal(p.inputs.slice(1).every(i => !i.hasAttribute('accept')), true)
  const order = []
  p.input.addEventListener('input', () => order.push('input'))
  p.input.addEventListener('change', () => order.push('change'))
  for (const input of [p.inputs[0], ...p.inputs.slice(2)]) input.addEventListener('change', () => assert.fail('wrong input'))
  p.attach.addEventListener('click', () => assert.fail('ribbon must not be clicked'))
  const r = await attach(p)
  assert.equal(r.status, 'present_after_save')
  assert.deepEqual(r.attachment, { name: 'report.pdf', sizeLabel: '615 bytes' })
  assert.deepEqual(order, ['input', 'change'])
  assert.equal(p.picker(), 0); assert.equal(p.input.files.length, 0)
  assert.equal(p.h.dom.body.querySelector('[role="menu"][aria-label="Attach file"]'), null)
  const back = await p.h.send('chrome.mail.draftReadback', { draftId: p.draftId })
  assert.deepEqual(back.attachments, [{ name: 'report.pdf', sizeLabel: '615 bytes', uploading: false }])
  assert.equal((await attach(p)).alreadyPresent, true); assert.equal(p.count(), 1)
  assert.equal(p.h.owa.events.sent, 0)
})
for (const [mode, stage] of [['no-input', 'file_input'], ['timeout', 'chip'], ['no-chip', 'chip'], ['fail', 'chip'], ['nosave', 'save']]) {
  test(`R36 ${mode} reports ${stage} and never duplicates`, async () => {
    const p = await attachmentPage(mode, false)
    const r = await attach(p)
    assert.equal(r.status, 'unverified'); assert.equal(r.stage, stage); assert.equal(typeof r.pageVisible, 'boolean')
    const n = p.count(); await attach(p); assert.equal(p.count(), n); assert.equal(p.picker(), 0)
  })
}
for (const mode of ['second-compose', 'detached']) test(`R36 ${mode} refuses at attach_target before upload`, async () => {
  const p = await attachmentPage()
  if (mode === 'second-compose') await p.h.send('chrome.mail.draftNew', { subject: 'Second fixture compose' })
  else p.root.parentElement.removeChild(p.root)
  const r = await attach(p); assert.equal(r.status, 'unverified'); assert.equal(r.stage, 'attach_target'); assert.equal(p.count(), 0)
})
test('R36 an accept-empty input is not an absent-accept candidate', async () => {
  const p = await attachmentPage()
  for (const input of p.inputs.slice(1)) input.setAttribute('accept', '')
  const r = await attach(p); assert.equal(r.stage, 'file_input'); assert.equal(p.count(), 0)
})
test('R36 body share-link and unrelated listbox never count as an attachment', async () => {
  const p = await attachmentPage('no-chip')
  p.root.querySelector('[role="textbox"]').appendChild(p.h.dom.el('a', { href: 'https://files.example/report.pdf' }, 'report.pdf'))
  const other = p.h.dom.body.appendChild(p.h.dom.el('div', { role: 'listbox', 'aria-label': 'file attachments' }))
  other.appendChild(p.h.dom.el('div', { role: 'option', 'aria-label': 'report.pdf Open 615 bytes' }))
  const r = await attach(p); assert.equal(r.status, 'unverified'); assert.equal(r.stage, 'chip'); assert.equal(p.count(), 1)
})
for (const mode of ['duplicate', 'wrong-name', 'wrong-size', 'body-listbox']) test(`R36 ${mode} chip cannot verify`, async () => {
  const p = await attachmentPage()
  p.input.addEventListener('change', () => {
    const chip = p.chips.querySelector('[role="option"]')
    if (mode === 'duplicate') p.chips.appendChild(p.h.dom.el('div', { role: 'option', 'aria-label': chip.getAttribute('aria-label') }))
    if (mode === 'wrong-name') chip.setAttribute('aria-label', 'report.pdfx Open 615 bytes')
    if (mode === 'wrong-size') chip.setAttribute('aria-label', 'report.pdf Open 616 bytes')
    if (mode === 'body-listbox') p.root.querySelector('[role="textbox"]').appendChild(p.chips)
  })
  const r = await attach(p); assert.equal(r.status, 'unverified'); assert.equal(r.stage, 'chip'); assert.equal(p.count(), 1)
})
for (const [size, label] of [[12287, '12 KB'], [1536, '1.5 KB'], [1572864, '1.5 MB']]) test(`R36 matches ${label} size and readback`, async () => {
  const p = await attachmentPage()
  const data = Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.alloc(size - 9)])
  p.input.addEventListener('change', () => p.chips.querySelector('[role="option"]').setAttribute('aria-label', `report.pdf Open ${label}`))
  const r = await attach(p, { fileBase64: data.toString('base64') })
  assert.equal(r.status, 'present_after_save'); assert.equal(r.attachment.sizeLabel, label)
  const back = await p.h.send('chrome.mail.draftReadback', { draftId: p.draftId })
  assert.equal(back.attachments[0].sizeLabel, label)
})

// Live 2026-11-30: the real chip label ends with a trailing space ('<name> Open 615 bytes ').
test('R36b real chip label with trailing whitespace is parsed (name + size), not left unverified', async () => {
  const { loadOwa } = require('./fixtures/owa-dom')
  const h = loadOwa()
  const created = await h.send('chrome.mail.draftNew', { subject: 'S', body: 'B' })
  const root = [...h.dom.doc.querySelectorAll('[data-testid="ComposeSendButton"]')].map(b => { let r = b; while (r && !r.querySelector?.('[role="textbox"][contenteditable="true"]')) r = r.parentElement; return r }).find(Boolean)
  const list = h.dom.el('div', { role: 'listbox', 'aria-label': 'file attachments' }, h.dom.el('div', { role: 'option', 'aria-label': 'report.pdf Open 615 bytes ' }, 'report.pdf'))
  root.appendChild(list)
  const back = await h.send('chrome.mail.draftReadback', { draftId: created.draftId })
  assert.deepEqual(back.attachments.map(a => [a.name, a.sizeLabel]), [['report.pdf', '615 bytes']])
})

// Live 2026-11-30: the real save evidence is plain text 'Draft saved at <time>' in the compose (minute precision).
test('R36b "Draft saved at <time>" text in the compose is save evidence (same minute after upload is accepted)', async () => {
  const { loadOwa } = require('./fixtures/owa-dom')
  const h = loadOwa()
  const created = await h.send('chrome.mail.draftNew', { subject: 'S', body: 'B' })
  const root = [...h.dom.doc.querySelectorAll('[data-testid="ComposeSendButton"]')].map(b => { let r = b; while (r && !r.querySelector?.('[role="textbox"][contenteditable="true"]')) r = r.parentElement; return r }).find(Boolean)
  for (const s of root.querySelectorAll('[role="status"]')) s.textContent = ''
  root.appendChild(h.dom.el('div', {}, 'Draft saved at 8:01 PM'))
  const saved = await h.send('chrome.mail.draftReadback', { draftId: created.draftId })
  assert.equal(saved.saved, true)
})
