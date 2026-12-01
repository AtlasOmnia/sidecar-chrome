// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R27 (0.2.1 review F2, F6, F7): "Unattended uploads" approves one specific upload folder SET (the plugin
// announces its count and digest; a different set turns the switch off), the extension checks the upload
// marker's sha256 against the bytes it carries, and upload names with bidi/format/control characters are refused.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const crypto = require('node:crypto')
const { pathToFileURL } = require('node:url')
const { workerFixture } = require('./fixtures/cron-worker')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)

const PNG = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex')
const SHA = crypto.createHash('sha256').update(PNG).digest('hex')
const D1 = 'd'.repeat(64), D2 = 'e'.repeat(64)
const upload = (over = {}) => ({ source: 'approved_dir', name: 'photo.png', size: PNG.length, type: 'image/png', sha256: SHA, folders: D1, ...over })
const uploadArgs = (over = {}) => ({ selector: 'input[type=file]', fileName: 'photo.png', mimeType: 'image/png', fileBase64: PNG.toString('base64'), ...over })
const script = { client: 'script', caller: 'cron' }
const sentCommands = f => f.log.sent.filter(item => item.message.type === 'hermes-command')
const access = (over = {}) => ({ profiles: { moderation: { grants: ['https://*.reddit.com'], mayUseMyTabs: false, scriptsAllowed: true, unattendedUploads: true, uploadFolders: D1, ...over } } })

function storage(profile) {
  const stored = { sidecarAgentAccess: { version: 1, links: ['moderation'], profiles: { moderation: { grants: [], ...profile } } } }
  return { stored, chrome: { storage: { local: { get: async () => stored, set: async values => { Object.assign(stored, JSON.parse(JSON.stringify(values))) } } } } }
}

test('R27 F2 turning "Unattended uploads" on needs a known folder set and stores its digest', async () => {
  const { createAccessControls } = await load('src/access-controls.mjs')
  const { stored, chrome } = storage({})
  const controls = createAccessControls(chrome)
  await controls.ready
  await assert.rejects(controls.handle({ action: 'unattended-uploads', profile: 'moderation', value: true }), { code: 'LOCAL_ACCESS_INVALID' }, 'unknown set')
  assert.equal(stored.sidecarAgentAccess.profiles.moderation.unattendedUploads, undefined)
  await controls.setUploadFolders({ moderation: { count: 2, digest: D1 } })
  assert.deepEqual(controls.view().profiles.moderation.uploadFolders, { count: 2, digest: D1 })
  await controls.handle({ action: 'unattended-uploads', profile: 'moderation', value: true })
  assert.equal(stored.sidecarAgentAccess.profiles.moderation.uploadFolders, D1)
  assert.equal(controls.unattendedUploads('moderation', D1), true)
  assert.equal(controls.unattendedUploads('moderation', D2), false, 'another set')
  assert.equal(controls.unattendedUploads('moderation'), false, 'no set named')
  assert.equal(controls.view().profiles.moderation.unattendedUploads, true)
})

test('R27 F2 a changed folder set turns "Unattended uploads" off (persisted, authorizations revoked)', async () => {
  const { createAccessControls } = await load('src/access-controls.mjs')
  const { stored, chrome } = storage({ unattendedUploads: true, uploadFolders: D1 })
  const controls = createAccessControls(chrome)
  await controls.ready
  const revoked = []
  controls.onChange((kind, detail) => { if (kind === 'revoke') revoked.push(detail.profile) })
  await controls.setUploadFolders({ moderation: { count: 1, digest: D1 } })
  assert.equal(controls.unattendedUploads('moderation', D1), true, 'same set: unchanged')
  assert.deepEqual(revoked, [])
  await controls.setUploadFolders({ moderation: { count: 2, digest: D2 } })
  assert.equal(controls.unattendedUploads('moderation', D1), false)
  assert.equal(controls.unattendedUploads('moderation', D2), false, 'the new set is not approved either')
  assert.equal(stored.sidecarAgentAccess.profiles.moderation.unattendedUploads, false)
  assert.equal(stored.sidecarAgentAccess.profiles.moderation.uploadFolders, undefined)
  assert.ok(revoked.includes('moderation'))
  // A profile the broker does not mention keeps its switch (its set is unknown, not changed).
  await controls.setUploadFolders({ moderation: { count: 2, digest: D2 } })
  await controls.handle({ action: 'unattended-uploads', profile: 'moderation', value: true })
  await controls.setUploadFolders({})
  assert.equal(controls.unattendedUploads('moderation', D2), true)
  // Malformed announcements are ignored.
  await controls.setUploadFolders({ moderation: { count: 'x', digest: 'zz' } })
  assert.equal(controls.unattendedUploads('moderation', D2), true)
})

test('R27 F2 a switch saved without a folder set (0.2.1) loads as off', async () => {
  const { createAccessControls } = await load('src/access-controls.mjs')
  const controls = createAccessControls(storage({ unattendedUploads: true }).chrome)
  await controls.ready
  assert.equal(controls.view().profiles.moderation.unattendedUploads, false)
  assert.equal(controls.unattendedUploads('moderation', D1), false)
})

test('R27 F2 worker: an unattended upload runs only when the marker names the approved folder set', async () => {
  const f = await workerFixture(access())
  const tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' }, script)).tab
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: upload({ folders: D2 }) }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  const { folders: _omit, ...noFolders } = upload()
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: noFolders }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' }, 'older plugin: asks')
  assert.equal(sentCommands(f).length, 0)
  await f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: upload() })
  assert.equal(sentCommands(f).length, 1)
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: upload({ folders: 'not-a-digest' }) }), { code: 'INVALID_MESSAGE' })
})

test('R27 F6 the marker sha256 must match the bytes', async () => {
  const f = await workerFixture(access())
  const tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' }, script)).tab
  for (const sha256 of ['a'.repeat(64), SHA.toUpperCase(), undefined, 5]) {
    await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: upload({ sha256 }) }), { code: 'INVALID_MESSAGE' }, String(sha256))
  }
  const other = Buffer.from(PNG); other[15] ^= 1
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs({ fileBase64: other.toString('base64') }) }, { ...script, upload: upload() }), { code: 'INVALID_MESSAGE' }, 'same length, other bytes')
  assert.equal(sentCommands(f).length, 0)
})

test('R27 F7 upload names with bidi, format, line-separator or C1 control characters are refused', async () => {
  const f = await workerFixture(access())
  const tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' }, script)).tab
  for (const name of ['report\u202egnp.png', 'a\u200b.png', 'b\u2066.png', 'c\u0085.png', 'd\u2028.png', 'e\ufeff.png']) {
    await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs({ fileName: name }) }, { ...script, upload: upload({ name }) }), { code: 'INVALID_MESSAGE' }, JSON.stringify(name))
  }
  assert.equal(sentCommands(f).length, 0)
})

test('R27 F7 the decision log never shows bidi/format characters of a file name', async () => {
  const f = await workerFixture(access({ unattendedUploads: false, uploadFolders: undefined }))
  const tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' }, script)).tab
  // Bytes given by the agent (no marker): the card's log entry names the file from the arguments.
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs({ fileName: 'x\u202egnp.png' }) }, { ...script }))
  const text = JSON.stringify(f.gate.view().log)
  assert.ok(!/[\u202a-\u202e\u2066-\u2069\u200b-\u200f]/.test(text), text)
})
