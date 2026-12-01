// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// 0.2.0 (R25): the script client (caller cron + client script from the plugin) and unattended uploads from
// a profile's approved folders. Real worker and local gate in a VM with the cron-mode fake Chrome.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { workerFixture } = require('./fixtures/cron-worker')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)

const PNG = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex')
// R27: the marker's sha256 is checked against the bytes, and it names the approved folder set (F2/F6).
const FOLDERS = 'f'.repeat(64)
const upload = (over = {}) => ({ source: 'approved_dir', name: 'photo.png', size: PNG.length, type: 'image/png',
  sha256: require('node:crypto').createHash('sha256').update(PNG).digest('hex'), folders: FOLDERS, ...over })
const uploadArgs = (over = {}) => ({ selector: 'input[type=file]', fileName: 'photo.png', mimeType: 'image/png', fileBase64: PNG.toString('base64'), ...over })
const profile = (over = {}) => ({ profiles: { moderation: { grants: ['https://*.reddit.com'], mayUseMyTabs: false, ...over } } })
const script = { client: 'script', caller: 'cron' }
const sentCommands = f => f.log.sent.filter(item => item.message.type === 'hermes-command')

test('R25 scripts: refused with SCRIPTS_DISABLED while the per-profile switch is off (default), before any browser effect', async () => {
  const f = await workerFixture()
  for (const tool of ['chrome.tabs.list', 'chrome.tabs.create', 'chrome.dom.snapshot']) {
    await assert.rejects(f.run(tool, tool === 'chrome.tabs.create' ? { url: 'https://www.reddit.com/' } : {}, script), { code: 'SCRIPTS_DISABLED' }, tool)
  }
  // Any client other than the plain agent marker is a script (fail closed).
  for (const client of ['SCRIPT', 'robot', 5, null]) await assert.rejects(f.run('chrome.tabs.list', {}, { client }), { code: 'SCRIPTS_DISABLED' }, String(client))
  assert.deepEqual([f.log.tabsCreate.length, f.log.windowsCreate.length, f.log.sent.length], [0, 0, 0])
  // The same profile's agent commands are unaffected.
  assert.ok(Array.isArray((await f.run('chrome.tabs.list')).tabs))
  assert.ok(Array.isArray((await f.run('chrome.tabs.list', {}, { client: 'agent' })).tabs))
  const { brokerError } = await load('src/broker-client.js')
  assert.equal(brokerError({ code: 'SCRIPTS_DISABLED', message: 'x' }).code, 'scripts_disabled')
})

test('R25 scripts: always the cron rules whatever the frame claims, even with "May use my tabs" and an attended profile', async () => {
  const f = await workerFixture(profile({ grants: ['https://*.reddit.com', 'https://mail.example'], mayUseMyTabs: true, scriptsAllowed: true }))
  // moderation is the pairing creator (attended for chat); the script still gets cron rules.
  for (const caller of ['chat', 'panel', 'cli', 'cron']) {
    const listed = await f.run('chrome.tabs.list', {}, { client: 'script', caller })
    assert.deepEqual(listed.tabs, [], `${caller}: the user's tab is never listed to a script`)
    await assert.rejects(f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, { client: 'script', caller }), { code: 'OUTSIDE_WORKSPACE' }, caller)
  }
  // Fast-fail instead of a card: an ungranted navigation never waits for approval.
  const started = Date.now()
  await assert.rejects(f.run('chrome.tabs.create', { url: 'https://evil.example/' }, { client: 'script', caller: 'chat' }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.ok(Date.now() - started < 2000)
  assert.equal(f.gate.view().pending.length, 0)
  // Its own workspace tab on a granted site works (background, in the agent window).
  const created = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/', active: true, windowId: 1 }, { client: 'script', caller: 'chat' })
  assert.equal(created.workspace, true)
  assert.notEqual(created.tab.windowId, 1)
  await f.run('chrome.dom.snapshot', { tabId: created.tab.id }, script)
  assert.equal(sentCommands(f).at(-1).tabId, created.tab.id)
  // The decision log names the profile with caller cron for the script's navigation.
  assert.ok(f.gate.view().log.some(entry => entry.tool === 'chrome.tabs.create' && entry.caller === 'cron' && entry.profile === 'moderation'))
})

test("R25 scripts: never another profile's tabs, user tabs or ungranted origins", async () => {
  const f = await workerFixture({
    links: ['moderation', 'social'],
    profiles: { moderation: { grants: ['https://*.reddit.com'], scriptsAllowed: true }, social: { grants: ['https://*.facebook.com'], scriptsAllowed: true } }
  })
  const social = await f.run('chrome.tabs.create', { url: 'https://business.facebook.com/' }, { ...script, profile: 'social' })
  const mine = await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/' }, script)
  assert.deepEqual((await f.run('chrome.tabs.list', {}, script)).tabs.map(t => t.id), [mine.tab.id])
  for (const [tool, args] of [['chrome.dom.snapshot', { tabId: social.tab.id }], ['chrome.typeIntoField', { tabId: social.tab.id, selector: 'textarea', text: 'x' }],
    ['chrome.uploadFile', { tabId: social.tab.id, ...uploadArgs() }], ['chrome.tabs.close', { tabIds: [social.tab.id] }], ['chrome.dom.snapshot', { tabId: f.userTab.id }]]) {
    await assert.rejects(f.run(tool, args, tool === 'chrome.uploadFile' ? { ...script, upload: upload() } : script), { code: 'OUTSIDE_WORKSPACE' }, `${tool} ${args.tabId}`)
  }
  assert.equal(f.tabs.has(social.tab.id), true)
  // A granted site of another profile is not this profile's grant.
  await assert.rejects(f.run('chrome.navigate', { tabId: mine.tab.id, url: 'https://business.facebook.com/' }, script), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  // Its own tab moved to an ungranted origin: reads refuse.
  Object.assign(f.tabs.get(mine.tab.id), { url: 'https://evil.example/' })
  await assert.rejects(f.run('chrome.dom.snapshot', { tabId: mine.tab.id }, script), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
})

test('R25 scripts and uploads switches change only through the trusted panel port and default off', async () => {
  const { createAccessControls } = await load('src/access-controls.mjs')
  const stored = { sidecarAgentAccess: { version: 1, links: ['moderation'], profiles: { moderation: { grants: [], scriptsAllowed: 'yes', unattendedUploads: 1 } } } }
  const chrome = { storage: { local: { get: async () => stored, set: async values => { Object.assign(stored, JSON.parse(JSON.stringify(values))) } } } }
  const access = createAccessControls(chrome)
  await access.ready
  assert.deepEqual([access.scriptsAllowed('moderation'), access.unattendedUploads('moderation')], [false, false], 'only literal true counts')
  assert.deepEqual([access.scriptsAllowed('nobody'), access.unattendedUploads('nobody')], [false, false])
  const revoked = []
  access.onChange((kind, detail) => { if (kind === 'revoke') revoked.push(detail.profile) })
  assert.deepEqual(await access.handle({ action: 'scripts', profile: 'moderation', value: true }), { action: 'scripts', profile: 'moderation', value: true })
  await access.setUploadFolders({ moderation: { count: 1, digest: FOLDERS } })   // R27: the broker announced the set
  assert.deepEqual(await access.handle({ action: 'unattended-uploads', profile: 'moderation', value: true }), { action: 'unattended-uploads', profile: 'moderation', value: true })
  assert.deepEqual([access.scriptsAllowed('moderation'), access.unattendedUploads('moderation', FOLDERS)], [true, true])
  assert.deepEqual(revoked, [], 'turning on revokes nothing')
  assert.equal(access.view().profiles.moderation.scriptsAllowed, true)
  await access.handle({ action: 'unattended-uploads', profile: 'moderation', value: false })
  await access.handle({ action: 'scripts', profile: 'moderation', value: false })
  assert.deepEqual(revoked, ['moderation', 'moderation', 'moderation', 'moderation'], 'turning off revokes issued authorizations (before and after)')
  await assert.rejects(access.handle({ action: 'scripts', profile: 'moderation', value: 'on' }), { code: 'LOCAL_ACCESS_INVALID' })
  await assert.rejects(access.handle({ action: 'scripts', profile: 'other', value: true }), { code: 'LOCAL_ACCESS_INVALID' })
  // The worker's gate accepts the change only from the genuine panel sender.
  const f = await workerFixture()
  await assert.rejects(f.gate.changeAccess({ action: 'scripts', profile: 'moderation', value: true }, { id: 'fixture', url: 'https://evil.example/', tab: { id: 1 } }))
  assert.equal(f.gate.access.scriptsAllowed('moderation'), false)
})

test('R25 uploads: a cron upload asks (fails fast) unless the switch is on, the file is from the approved folder, the site is granted and the tab is its own', async () => {
  // Switch off (default): needs_approval, nothing delivered.
  let f = await workerFixture(profile({ scriptsAllowed: true }))
  let tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' }, script)).tab
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: upload() }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { upload: upload() }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' }, 'agent cron too')
  assert.equal(sentCommands(f).length, 0)
  const asked = f.gate.view().log.filter(entry => entry.tool === 'chrome.uploadFile')
  assert.ok(asked.length && asked.every(entry => entry.decision === 'needs approval (cron)' && entry.file?.name === 'photo.png' && entry.file.size === PNG.length))

  // Switch on: the agent's own bytes (no approved-folder marker) still ask.
  f = await workerFixture(profile({ scriptsAllowed: true, unattendedUploads: true, uploadFolders: FOLDERS }))
  tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' }, script)).tab
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, script), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  // Ungranted origin: refused even from the approved folder.
  Object.assign(f.tabs.get(tab.id), { url: 'https://evil.example/upload' })
  await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: upload() }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  Object.assign(f.tabs.get(tab.id), { url: 'https://www.reddit.com/submit' })
  assert.equal(sentCommands(f).length, 0)

  // Both on, granted site, own agent tab, approved-folder file: runs without a card and is logged with name and size.
  const result = await f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { ...script, upload: upload() })
  assert.ok(result)
  const delivered = sentCommands(f)
  assert.equal(delivered.length, 1)
  assert.equal(delivered[0].tabId, tab.id)
  assert.equal(delivered[0].message.commandId, 'chrome.uploadFile')
  assert.equal(delivered[0].message.parameters.fileName, 'photo.png')
  assert.equal(f.gate.view().pending.length, 0)
  const entry = f.gate.view().log.find(item => item.decision === 'auto-approved (unattended upload: moderation)')
  assert.deepEqual([entry.tool, entry.file, entry.caller, entry.profile], ['chrome.uploadFile', { name: 'photo.png', size: PNG.length }, 'cron', 'moderation'])
  // The agent cron path (same profile, approved-folder file) works the same way.
  await f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { upload: upload() })
  assert.equal(sentCommands(f).length, 2)
})

test("R25 uploads: never into a user tab (also with \"May use my tabs\"), never with a card's worth of risk, and attended chats still ask", async () => {
  const f = await workerFixture(profile({ grants: ['https://*.reddit.com', 'https://mail.example'], mayUseMyTabs: true, scriptsAllowed: true, unattendedUploads: true, uploadFolders: FOLDERS }))
  // Script: the user tab is outside its workspace.
  await assert.rejects(f.run('chrome.uploadFile', { tabId: f.userTab.id, ...uploadArgs() }, { ...script, upload: upload() }), { code: 'OUTSIDE_WORKSPACE' })
  // Agent cron with "May use my tabs": the granted user tab is not the profile's own agent tab, so it asks.
  await assert.rejects(f.run('chrome.uploadFile', { tabId: f.userTab.id, ...uploadArgs() }, { upload: upload() }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.equal(sentCommands(f).length, 0)
  // Attended chat (moderation is the creator, attended): the approved-folder upload still shows a card.
  const tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' })).tab
  const pending = f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs() }, { caller: 'chat', upload: upload() })
  for (let i = 0; i < 50 && !f.gate.view().pending.length; i++) await new Promise(resolve => setTimeout(resolve, 10))
  assert.equal(f.gate.view().pending.length, 1)
  assert.equal(sentCommands(f).length, 0)
  f.gate.cancelAll()
  await assert.rejects(pending)
})

test('R25 uploads: the upload marker must describe exactly the bytes it carries', async () => {
  const f = await workerFixture(profile({ scriptsAllowed: true, unattendedUploads: true, uploadFolders: FOLDERS }))
  const tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' }, script)).tab
  const bad = [
    [{}, upload({ size: PNG.length + 1 })], [{}, upload({ name: 'other.png' })], [{}, upload({ type: 'image/jpeg' })],
    [{}, upload({ source: 'model' })], [{}, upload({ name: '../x.png' })], [{ fileName: '../x.png' }, upload({ name: '../x.png' })],
    [{}, upload({ type: 'text/html' })], [{ text: 'x' }, upload()], [{ fileBase64: 'not base64!' }, upload()],
    [{}, upload({ size: 11 * 1024 * 1024 })], [{}, 'approved_dir'], [{}, null]
  ]
  for (const [args, marker] of bad) {
    await assert.rejects(f.run('chrome.uploadFile', { tabId: tab.id, ...uploadArgs(args) }, { ...script, upload: marker }), { code: 'INVALID_MESSAGE' }, JSON.stringify(marker))
  }
  await assert.rejects(f.run('chrome.dom.snapshot', { tabId: tab.id }, { ...script, upload: upload() }), { code: 'INVALID_MESSAGE' }, 'only uploads carry a marker')
  assert.equal(sentCommands(f).length, 0)
})
