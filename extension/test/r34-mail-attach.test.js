// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadOwa, linkOwaTab, ACCOUNT } = require('./fixtures/owa-dom')
const { workerFixture } = require('./fixtures/cron-worker')
const { createHash } = require('node:crypto')
const OWA = 'https://outlook.cloud.microsoft'
const PDF = Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.alloc(12279)])
const folders = 'a'.repeat(64)
const args = () => ({ fileName: 'report.pdf', mimeType: 'application/pdf', fileBase64: PDF.toString('base64') })
const upload = () => ({ source: 'approved_dir', name: 'report.pdf', size: PDF.length, type: 'application/pdf', sha256: createHash('sha256').update(PDF).digest('hex'), folders })
const { attachmentPage: page } = require('./fixtures/owa-attachments')
const attach = (p, extra = {}) => p.h.send('chrome.mail.draftAttach', { draftId: p.draftId, ...args(), deadlineAt: Date.now() + 1200, ...extra })
test('R34 attachment: upload, save, readback name/size/finished; repeated call does not duplicate', async () => {
  const p = await page()
  const result = await attach(p)
  assert.deepEqual([result.attached, result.status, result.attachment], [true, 'present_after_save', { name: 'report.pdf', sizeLabel: '12 KB' }])
  assert.equal((await attach(p)).alreadyPresent, true)
  assert.equal(p.count(), 1)
  const back = await p.h.send('chrome.mail.draftReadback', { draftId: p.draftId })
  assert.deepEqual(back.attachments, [{ name: 'report.pdf', sizeLabel: '12 KB', uploading: false }])
  assert.equal(p.h.owa.events.sent, 0)
})
test('R34 attachment: upload failure is attached false', async () => {
  const p = await page('fail'); const r = await attach(p)
  assert.equal(r.attached, false); assert.equal(r.status, 'unverified')
})
test('R34 attachment: upload timeout stays unverified; retry never creates a second chip', async () => {
  const p = await page('timeout'); const r = await attach(p)
  assert.equal(r.status, 'unverified'); assert.equal(r.attached, false)
  assert.equal((await attach(p)).status, 'unverified'); assert.equal(p.count(), 1)
  p.chips.replaceChildren() // timeout followed by a vanished chip is still uncertain, never a retry
  assert.equal((await attach(p)).status, 'unverified'); assert.equal(p.count(), 1)
})
test('R34 attachment: same filename different size is not silent success', async () => {
  const p = await page(); p.chips.appendChild(p.h.dom.el('div', { role: 'option', 'aria-label': 'report.pdf Open 2 KB' }))
  assert.equal((await attach(p)).alreadyPresent, undefined); assert.equal(p.count(), 1)
  assert.equal(p.chips.querySelectorAll('[role="option"]').length, 2)
})
test('R34 attachment: same-name same-size different bytes remain unverified without duplicate upload', async () => {
  const p = await page()
  assert.equal((await attach(p)).attached, true)
  const different = Buffer.from(PDF); different[different.length - 1] = 1
  const result = await attach(p, { fileBase64: different.toString('base64') })
  assert.equal(result.attached, false)
  assert.equal(result.status, 'unverified')
  assert.notEqual(result.alreadyPresent, true)
  assert.equal(p.count(), 1)
  assert.equal((await attach(p)).alreadyPresent, true)
})
test('R34 attachment: pre-existing same-label chip without known bytes cannot claim already present', async () => {
  const p = await page()
  p.chips.appendChild(p.h.dom.el('div', { role: 'option', 'aria-label': 'report.pdf Open 12 KB' }))
  p.status.textContent = 'Draft saved'
  const result = await attach(p)
  assert.equal(result.attached, false)
  assert.equal(result.status, 'unverified')
  assert.notEqual(result.alreadyPresent, true)
  assert.equal(p.count(), 0)
})
test('R34 attachment: autosave requires fresh saved evidence, never a stale saved status', async () => {
  const p = await page('nosave', false); p.status.textContent = 'Draft saved before upload'
  assert.equal((await attach(p)).status, 'unverified'); assert.equal((await attach(p)).status, 'unverified'); assert.equal(p.count(), 1)
  const q = await page('ok', false); assert.equal((await attach(q)).status, 'present_after_save')
})
async function worker({ lane = 'draft', expectAccount = ACCOUNT, unattended = true, local = false } = {}) {
  const p = await page()
  const f = await workerFixture({ profiles: { moderation: { grants: [OWA], grantOptions: { [OWA]: { lane, expectAccount, ...(local ? { localModelOnly: true, allowedModelEndpoints: ['http://127.0.0.1:18080/v1'] } : {}) } }, mayUseMyTabs: false, unattendedUploads: unattended, uploadFolders: folders } } })
  // The switch is tied to the broker-announced folder set, using the production access control API.
  await f.gate.access.setUploadFolders({ moderation: { count: 1, digest: folders } })
  if (unattended) await f.gate.access.handle({ action: 'unattended-uploads', profile: 'moderation', value: true })
  f.chrome.tabs.sendMessage = (_tab, msg, opts, cb) => p.h.listener(msg, {}, typeof opts === 'function' ? opts : cb)
  linkOwaTab(f, p.h)
  const tab = (await f.run('chrome.tabs.create', { url: `${OWA}/mail/inbox` })).tab
  const call = (extra = {}, overrides = {}) => f.run('chrome.mail.draftAttach', { tabId: tab.id, draftId: p.draftId, ...args(), ...overrides }, { upload: upload(), ...extra })
  return { p, f, tab, call }
}
test('R34 worker: approved PDF uses unattended upload switch in draft lane', async () => {
  const w = await worker(); assert.equal((await w.call()).status, 'present_after_save'); assert.equal(w.p.count(), 1)
  await assert.rejects(w.f.run('chrome.uploadFile', { tabId: w.tab.id, ...args() }, { upload: upload() }), { code: 'LOCAL_ACTION_LANE_REFUSED' })
})
test('R34 worker: no upload approval refuses even with a site grant', async () => {
  const w = await worker({ unattended: false }); await assert.rejects(w.call(), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' }); assert.equal(w.p.count(), 0)
})
test('R34 worker: attended upload shows a card; cancellation leaves the draft unchanged', async () => {
  const w = await worker({ unattended: false })
  const pending = w.call({ caller: 'chat' })
  const outcome = pending.then(value => ({ value }), error => ({ error }))
  for (let i = 0; i < 50 && !w.f.gate.view().pending.length; i++) await new Promise(resolve => setTimeout(resolve, 10))
  assert.equal(w.f.gate.view().pending.length, 1)
  assert.equal(w.p.count(), 0)
  w.f.gate.cancelAll()
  assert.ok((await outcome).error)
  assert.equal(w.p.count(), 0)
})
test('R34 worker: read lane and wrong account refuse before attach', async () => {
  for (const [options, code] of [[{ lane: 'read' }, 'LOCAL_ACTION_LANE_REFUSED'], [{ expectAccount: 'other@contoso.example' }, 'LOCAL_ACTION_ACCOUNT_MISMATCH']]) {
    const w = await worker(options); await assert.rejects(w.call(), { code }); assert.equal(w.p.count(), 0)
  }
})
test('R34 worker: missing approved source and disallowed model route refuse', async () => {
  const w = await worker(); await assert.rejects(w.call({ upload: undefined }), { code: 'INVALID_MESSAGE' }); assert.equal(w.p.count(), 0)
  const v = await worker({ local: true }); await assert.rejects(v.call({ modelRoutes: { complete: true, routes: [{ key: 'model', endpoint: 'https://cloud.example/v1' }] } }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' }); assert.equal(v.p.count(), 0)
})
