// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R37 (0.4.6 friction fixes), worker side: the failing-route list of model_not_allowed (names, hosts, reasons; the
// security rule itself unchanged), the trusted "Allow this endpoint" access action, the unattended-upload refusal that
// names its switch, and a fix (fixId + sentence) on every refusal and in the decision log. Synthetic data only.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { createHash } = require('node:crypto')
const { workerFixture } = require('./fixtures/cron-worker')
const { loadOwa, linkOwaTab, ACCOUNT } = require('./fixtures/owa-dom')
const { attachmentPage } = require('./fixtures/owa-attachments')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)

const OWA = 'https://outlook.cloud.microsoft'
const ENDPOINT = 'http://127.0.0.1:18080/v1'
const CLOUD = 'https://api.example.com/v1'
const plain = value => JSON.parse(JSON.stringify(value))   // worker (vm realm) objects
const route = (key, endpoint, reason) => ({ key, endpoint, ...(reason ? { reason } : {}) })
const LOCAL = { complete: true, routes: [route('model', ENDPOINT), route('auxiliary.compression', ENDPOINT), route('auxiliary.vision', ENDPOINT)] }
const local = (patch = {}) => ({ complete: true, routes: LOCAL.routes.map(r => (Object.hasOwn(patch, r.key) ? patch[r.key] : r)) })
const panelSender = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html' }

async function mailWorker({ options = { lane: 'draft', expectAccount: ACCOUNT, localModelOnly: true, allowedModelEndpoints: [ENDPOINT] } } = {}) {
  const page = loadOwa({ href: `${OWA}/mail/inbox` })
  const f = await workerFixture({ profiles: { moderation: { grants: [OWA], grantOptions: { [OWA]: options }, mayUseMyTabs: false } } })
  f.chrome.tabs.sendMessage = (tabId, message, opts, cb) => page.listener(message, {}, typeof opts === 'function' ? opts : cb)
  linkOwaTab(f, page)
  const tab = (await f.run('chrome.tabs.create', { url: `${OWA}/mail/inbox` })).tab
  const call = (tool, args = {}, extra = {}) => f.run(tool, { tabId: tab.id, ...args }, extra)
  return { f, page, tab, call }
}

// ---------- 1. model check: failing routes named, rule unchanged ----------
test('R37 modelRoutesFailing lists every failing route with host and reason; the verdict stays the same', async () => {
  const { modelRoutesFailing, modelRoutesVerdict } = await load('src/site-grants.mjs')
  const models = { complete: true, routes: [route('model', 'https://api.example.com/backend/v1'), route('auxiliary.compression', null, 'auto'),
    route('auxiliary.vision', ENDPOINT), route('auxiliary.title_generation', null)] }
  // 0.4.6 review: each entry also carries its class (local = this computer, remote = another host).
  assert.deepEqual(modelRoutesFailing(models, [ENDPOINT]), [
    { key: 'model', endpoint: 'https://api.example.com/backend/v1', host: 'api.example.com', reason: 'not_listed', class: 'remote' },
    { key: 'auxiliary.compression', endpoint: null, host: null, reason: 'auto', class: null },
    { key: 'auxiliary.title_generation', endpoint: null, host: null, reason: 'unresolved', class: null }])
  assert.deepEqual(modelRoutesVerdict(models, [ENDPOINT]), { ok: false, routeKey: 'model', reason: 'not_allowed' })
  assert.deepEqual(modelRoutesFailing(LOCAL, [ENDPOINT]), [])
  assert.deepEqual(modelRoutesFailing({ complete: false, routes: LOCAL.routes }, [ENDPOINT]), [{ key: 'model_routes', endpoint: null, host: null, reason: 'routes_unknown', class: null }])
  assert.deepEqual(modelRoutesFailing(null, [ENDPOINT]), [{ key: 'model_routes', endpoint: null, host: null, reason: 'routes_unknown', class: null }])
  assert.deepEqual(modelRoutesFailing({ complete: true, routes: [route('model', 'http://[::1]:8080/v1')] }, []), [{ key: 'model', endpoint: 'http://[::1]:8080/v1', host: '[::1]:8080', reason: 'not_listed', class: 'local' }])
  assert.equal(modelRoutesFailing({ complete: true, routes: Array.from({ length: 40 }, (_, i) => route(`auxiliary.t${i}`, null, 'auto')) }, []).length, 32)
})

test('R37 security regression: a content-receiving aux route on a disallowed endpoint still refuses page content', async () => {
  const w = await mailWorker()
  assert.equal((await w.call('chrome.mail.list', {}, { modelRoutes: LOCAL })).items.length, 2)
  for (const key of ['auxiliary.compression', 'auxiliary.vision']) {
    const error = await w.call('chrome.mail.list', {}, { modelRoutes: local({ [key]: route(key, CLOUD) }) }).catch(e => e)
    assert.equal(error.code, 'LOCAL_ACTION_MODEL_NOT_ALLOWED', key)
    assert.deepEqual(plain(error.routes), [{ key, reason: 'not_listed', class: 'remote' }])
    await assert.rejects(w.call('chrome.dom.snapshot', {}, { modelRoutes: local({ [key]: route(key, CLOUD) }) }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
    await assert.rejects(w.call('chrome.screenshot', {}, { modelRoutes: local({ [key]: route(key, CLOUD) }) }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  }
})

test('R37 model_not_allowed names every failing route by key, reason and class only, with the fix to use', async () => {
  const w = await mailWorker()
  const models = local({ model: route('model', 'https://api.example.com/backend/v2'), 'auxiliary.compression': route('auxiliary.compression', null, 'auto') })
  const error = await w.call('chrome.mail.list', {}, { modelRoutes: models }).catch(e => e)
  assert.equal(error.routeKey, 'model', 'the first route, as before')
  assert.deepEqual(plain(error.routes), [{ key: 'model', reason: 'not_listed', class: 'remote' }, { key: 'auxiliary.compression', reason: 'auto', class: null }])
  assert.equal(error.fixId, 'pin_model_route', 'a route without an endpoint can only be fixed in config.yaml')
  assert.equal(error.origin, OWA)
  const { brokerError } = await load('src/broker-client.js')
  const mapped = brokerError(error)
  assert.deepEqual([mapped.code, mapped.routeKey, mapped.fixId, mapped.origin], ['model_not_allowed', 'model', 'pin_model_route', OWA])
  assert.deepEqual(plain(mapped.routes), plain(error.routes))
  assert.ok(!JSON.stringify(mapped).includes('backend/v2') && !JSON.stringify(mapped).includes('api.example.com'), 'no endpoint paths or hosts')
  const only = await w.call('chrome.mail.list', {}, { modelRoutes: local({ model: route('model', CLOUD) }) }).catch(e => e)
  assert.equal(only.fixId, 'allow_model_endpoint')
  const ready = await w.call('chrome.mail.ready', {}, { modelRoutes: models })
  assert.deepEqual([ready.ready, ready.reason, ready.modelRouteKey], [false, 'model_not_allowed', 'model'])
  assert.deepEqual(plain(ready.modelRoutes), plain(error.routes))
})

// ---------- 1b. "Allow this endpoint for <site>": trusted panel only, adds exactly that endpoint ----------
test('R37 allow-endpoint: offered only for a refused route, needs the trusted panel, adds exactly that endpoint', async () => {
  const w = await mailWorker()
  const models = local({ model: route('model', CLOUD), 'auxiliary.compression': route('auxiliary.compression', null, 'auto') })
  await w.call('chrome.mail.list', {}, { modelRoutes: models }).catch(() => {})
  const issues = plain(w.f.gate.view().access.profiles.moderation.modelRouteIssues)
  const at = issues[OWA][0].at
  assert.ok(Number.isFinite(at))
  assert.deepEqual(issues, { [OWA]: [{ key: 'model', endpoint: CLOUD, host: 'api.example.com', reason: 'not_listed', class: 'remote', at },
    { key: 'auxiliary.compression', endpoint: null, host: null, reason: 'auto', class: null, at }] })
  // 0.4.6 review: CLOUD is not on this computer, so the trusted panel also confirms its host.
  const change = { type: 'access', action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, endpoint: CLOUD, confirmHost: 'api.example.com' }
  // Not from the side panel: refused. A broker frame cannot ask for it at all.
  await assert.rejects(w.f.gate.changeAccess(change, { id: 'fixture', url: `${OWA}/mail/`, tab: { id: 1 } }))
  await assert.rejects(w.f.context.dispatchBrokerCommand({ id: 'a1', tool: 'grant-allow-endpoint', args: { origin: OWA, endpoint: CLOUD }, deadlineMs: Date.now() + 5000, profile: 'moderation', caller: 'chat' }), { code: 'invalid_args' })
  // Only an endpoint a refused route used; never a route without one; never another grant.
  for (const endpoint of ['https://other.example.com/v1', null, '']) {
    await assert.rejects(w.f.gate.access.handle({ ...change, endpoint }), { code: 'LOCAL_GRANT_INVALID' }, String(endpoint))
  }
  await assert.rejects(w.f.gate.access.handle({ ...change, origin: 'https://www.example.com' }), { code: 'LOCAL_GRANT_INVALID' })
  assert.deepEqual(w.f.stored.sidecarAgentAccess.profiles.moderation.grantOptions[OWA].allowedModelEndpoints, [ENDPOINT])
  // Re-review N8: the host confirmation needs the one-time token the worker issues with its challenge.
  await assert.rejects(w.f.gate.changeAccess(change, panelSender), { code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED' })
  const { confirmToken } = await w.f.gate.changeAccess({ ...change, confirmHost: undefined }, panelSender).catch(error => error)
  const result = await w.f.gate.changeAccess({ ...change, confirmToken }, panelSender)
  assert.deepEqual(result, { action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, endpoint: CLOUD, host: 'api.example.com' })
  assert.deepEqual(w.f.stored.sidecarAgentAccess.profiles.moderation.grantOptions[OWA],
    { lane: 'draft', expectAccount: ACCOUNT, localModelOnly: true, allowedModelEndpoints: [ENDPOINT, CLOUD] }, 'only that endpoint; lane and account unchanged')
  assert.equal(w.f.gate.view().log.at(-1).decision, 'model endpoint allowed')
  assert.deepEqual(plain(w.f.gate.view().access.profiles.moderation.modelRouteIssues[OWA]), [{ key: 'auxiliary.compression', endpoint: null, host: null, reason: 'auto', class: null, at }])
  // The automatic route still refuses: nothing was auto-allowed.
  await assert.rejects(w.call('chrome.mail.list', {}, { modelRoutes: models }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  assert.equal((await w.call('chrome.mail.list', {}, { modelRoutes: local({ model: route('model', CLOUD) }) })).items.length, 2)
  await assert.rejects(w.f.gate.access.handle(change), { code: 'LOCAL_GRANT_INVALID' }, 'already allowed: nothing to add')
})

// ---------- 2. unattended uploads ----------
const PDF = Buffer.concat([Buffer.from('%PDF-1.7\n'), Buffer.alloc(12279)])
const folders = 'a'.repeat(64)
const upload = () => ({ source: 'approved_dir', name: 'report.pdf', size: PDF.length, type: 'application/pdf', sha256: createHash('sha256').update(PDF).digest('hex'), folders })
async function attachWorker({ unattended = false, unattendedOnly } = {}) {
  const p = await attachmentPage()
  const f = await workerFixture({ profiles: { moderation: { grants: [OWA], grantOptions: { [OWA]: { lane: 'draft', expectAccount: ACCOUNT } }, mayUseMyTabs: false, ...(unattendedOnly === undefined ? {} : { unattendedOnly }) } } })
  await f.gate.access.setUploadFolders({ moderation: { count: 1, digest: folders } })
  if (unattended) await f.gate.access.handle({ action: 'unattended-uploads', profile: 'moderation', value: true })
  f.chrome.tabs.sendMessage = (_tab, msg, opts, cb) => p.h.listener(msg, {}, typeof opts === 'function' ? opts : cb)
  linkOwaTab(f, p.h)
  const tab = (await f.run('chrome.tabs.create', { url: `${OWA}/mail/inbox` })).tab
  const call = (extra = {}) => f.run('chrome.mail.draftAttach', { tabId: tab.id, draftId: p.draftId, fileName: 'report.pdf', mimeType: 'application/pdf', fileBase64: PDF.toString('base64') }, { upload: upload(), ...extra })
  return { p, f, call }
}
test('R37 an unattended attach with the switch off says nobody can approve and names the switch; nothing is uploaded', async () => {
  for (const unattendedOnly of [true, undefined]) {
    const w = await attachWorker({ unattendedOnly })
    const error = await w.call().catch(e => e)
    assert.equal(error.code, 'LOCAL_ACTION_NEEDS_APPROVAL', 'same code as before')
    assert.equal(error.fixId, 'allow_unattended_uploads')
    assert.match(error.message, /No one is available to approve this upload: turn on 'Allow unattended uploads' for moderation in Sidecar settings > Hermes profiles and cron jobs\./)
    assert.equal(w.p.count(), 0)
    const { brokerError } = await load('src/broker-client.js')
    assert.deepEqual([brokerError(error).code, brokerError(error).fixId], ['needs_approval', 'allow_unattended_uploads'])
    const entry = w.f.gate.view().log.findLast(item => item.decision === 'needs approval (cron)')
    assert.equal(w.f.gate.view().log.at(-1).decision, 'mail result: needs_approval')
    assert.equal(w.f.gate.view().log.at(-1).fixId, 'allow_unattended_uploads')
    assert.equal(entry.fixId, 'allow_unattended_uploads')
    assert.match(entry.fix, /^No one is available to approve this upload: turn on 'Allow unattended uploads' for moderation/)
  }
  const on = await attachWorker({ unattended: true })
  assert.equal((await on.call()).status, 'present_after_save', 'the switch, once the person turns it on, still works')
})

test('R37 an upload refused for another reason keeps its own fix (no switch is suggested where it would not help)', async () => {
  const w = await attachWorker({ unattended: false })
  // A chat (attended) caller gets a card, never this refusal.
  const pending = w.call({ caller: 'chat' }).then(() => null, e => e)
  for (let i = 0; i < 50 && !w.f.gate.view().pending.length; i++) await new Promise(resolve => setTimeout(resolve, 10))
  assert.equal(w.f.gate.view().pending.length, 1)
  w.f.gate.cancelAll()
  assert.notEqual((await pending)?.fixId, 'allow_unattended_uploads')
  // A cron upload outside the granted sites asks for a site grant.
  const f = await workerFixture({ profiles: { moderation: { grants: ['https://*.reddit.com'], mayUseMyTabs: false } } })
  await f.gate.access.setUploadFolders({ moderation: { count: 1, digest: folders } })
  const tab = (await f.run('chrome.tabs.create', { url: 'https://www.reddit.com/submit' })).tab
  f.tabs.get(tab.id).url = 'https://upload.example.com/form'
  const error = await f.run('chrome.uploadFile', { tabId: tab.id, selector: 'input[type=file]', fileName: 'report.pdf', mimeType: 'application/pdf', fileBase64: PDF.toString('base64') }, { upload: upload() }).catch(e => e)
  assert.deepEqual([error.code, error.fixId], ['LOCAL_ACTION_NEEDS_APPROVAL', 'add_site_grant'])
})

// ---------- 3. every refusal names its fix ----------
test('R37 every refusal code the worker can return maps to a fix; codes are unchanged', async () => {
  const { brokerError } = await load('src/broker-client.js')
  const { CODE_FIXES, ALT_FIXES, FIXES, fixIdFor, fixText } = await load('src/refusal-fixes.mjs')
  const local = { LOCAL_ACTION_NEEDS_APPROVAL: 'needs_approval', LOCAL_ACTION_MODEL_NOT_ALLOWED: 'model_not_allowed', MAIL_SITE_NOT_GRANTED: 'mail_site_not_granted',
    LOCAL_ACTION_LANE_REFUSED: 'lane_refused', LOCAL_ACTION_ACCOUNT_MISMATCH: 'account_mismatch', LOCAL_ACTION_ACCOUNT_UNKNOWN: 'account_unknown',
    SCRIPTS_DISABLED: 'scripts_disabled', OUTSIDE_WORKSPACE: 'outside_workspace', NOT_LINKED: 'not_linked', AGENT_CONTROL_PAUSED: 'paused',
    LOCAL_ACTION_USER_WINDOW_CLOSE: 'user_window_close', LOCAL_ACTION_USER_USED_TAB: 'user_used_tab', LOCAL_ACTION_TAB_UNVERIFIABLE: 'tab_unverifiable',
    LOCAL_ACTION_AGENT_TABS_FULL: 'agent_tabs_full', LOCAL_ACTION_WORKSPACE_FULL: 'workspace_full', LOCAL_ACTION_CAP_REACHED_USER_USED_TABS: 'cap_reached_user_used_tabs',
    MAIL_ADAPTER_VERSION_UNKNOWN: 'adapter_version_unknown', MAIL_ADAPTER_NOT_AVAILABLE: 'adapter_not_available' }
  for (const [code, mapped] of Object.entries(local)) {
    const result = brokerError(Object.assign(new Error('x'), { code }))
    assert.equal(result.code, mapped, code)
    const id = fixIdFor(result.code, result.fixId)
    assert.ok(FIXES[id], `${mapped} -> ${id}`)
    assert.ok(fixText(id, { profile: 'mail-profile', site: OWA }).length > 20)
  }
  for (const id of [...Object.values(CODE_FIXES), ...Object.values(ALT_FIXES).flat()]) assert.ok(FIXES[id], id)
  assert.equal(fixIdFor('needs_approval', 'allow_scripts'), 'add_site_grant', 'only a fix allowed for the code')
  assert.equal(fixIdFor('failed'), null)
  assert.equal(brokerError(Object.assign(new Error('x'), { code: 'LOCAL_ACTION_NEEDS_APPROVAL', fixId: 'not_a_fix' })).fixId, undefined)
  assert.equal(fixText('add_site_grant', { profile: '../x', site: 'https://a.example/path' }).includes('../x'), false)
})

test('R37 refusals appear in the decision log with their fix; stored fix ids are validated on restore', async () => {
  const w = await mailWorker({ options: { lane: 'draft' } })
  await assert.rejects(w.call('chrome.keypress', { selector: 'body', keys: 'Enter' }), { code: 'LOCAL_ACTION_LANE_REFUSED' })
  const lane = w.f.gate.view().log.at(-1)
  assert.deepEqual([lane.decision, lane.tool, lane.site, lane.fixId], ['refused: lane_refused', 'chrome.keypress', OWA, 'use_mail_tools'])
  assert.match(lane.fix, /Lane and mail options/)
  await w.call('chrome.mail.open', { id: 'NOPE' }).catch(() => {})
  const mail = w.f.gate.view().log.at(-1)
  assert.equal(mail.decision, 'mail result: mail_item_not_found')
  assert.equal(mail.fix, undefined, 'not a refusal: no fix')
  // A restored log keeps known fix ids only.
  const saved = JSON.parse(JSON.stringify(w.f.stored.hermesLocalControl))
  saved.log.push({ ...saved.log.at(-1), decision: 'refused: lane_refused', fixId: 'made_up' })
  const g = await workerFixture({ before: f => { f.stored.hermesLocalControl = saved } })
  const restored = g.gate.view().log.filter(entry => entry.decision === 'refused: lane_refused')
  assert.deepEqual(restored.map(entry => entry.fixId), ['use_mail_tools', undefined])
})
