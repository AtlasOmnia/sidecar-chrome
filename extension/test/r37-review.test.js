// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R37 review fixes (0.4.6), worker side. Each test replays a reviewer's probe: the model gets route keys, reasons and a
// local/remote class only (never a host, and never a dropped route); refused-route records are cleared and expire; a
// remote endpoint needs a second confirmation naming its host; refusal logging never resolves a caller's tab id and
// cannot flood the decision log; the audit entry names the allowed host. Synthetic data only.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { workerFixture } = require('./fixtures/cron-worker')
const { loadOwa, linkOwaTab, ACCOUNT } = require('./fixtures/owa-dom')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)

const OWA = 'https://outlook.cloud.microsoft'
const ENDPOINT = 'http://127.0.0.1:18080/v1'
const OTHER_LOCAL = 'http://127.0.0.1:11434/v1'
const CLOUD = 'https://api.example.com/v1'
const plain = value => JSON.parse(JSON.stringify(value))
const route = (key, endpoint, reason) => ({ key, endpoint, ...(reason ? { reason } : {}) })
const models = main => ({ complete: true, routes: [route('model', main), route('auxiliary.vision', ENDPOINT)] })
const panelSender = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html' }

async function mailWorker(options = { lane: 'draft', expectAccount: ACCOUNT, localModelOnly: true, allowedModelEndpoints: [ENDPOINT] }) {
  const page = loadOwa({ href: `${OWA}/mail/inbox` })
  const f = await workerFixture({ profiles: { moderation: { grants: [OWA], grantOptions: { [OWA]: options }, mayUseMyTabs: false } } })
  f.chrome.tabs.sendMessage = (tabId, message, opts, cb) => page.listener(message, {}, typeof opts === 'function' ? opts : cb)
  linkOwaTab(f, page)
  const tab = (await f.run('chrome.tabs.create', { url: `${OWA}/mail/inbox` })).tab
  const call = (tool, args = {}, extra = {}) => f.run(tool, { tabId: tab.id, ...args }, extra)
  const issues = () => f.gate.view().access.profiles.moderation?.modelRouteIssues
  return { f, page, tab, call, issues }
}
const allow = (f, endpoint, extra = {}) => f.gate.changeAccess({ type: 'access', action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, endpoint, ...extra }, panelSender)

// ---------- finding 9 / 7: model-facing route data ----------
test('R37 review: the model gets route keys, reasons and local/remote class only; an underscore host is never dropped', async () => {
  const { modelRoutesFailing } = await load('src/site-grants.mjs')
  const failing = modelRoutesFailing({ complete: true, routes: [route('model', 'http://llama_cpp:8080/v1'), route('auxiliary.vision', CLOUD),
    route('auxiliary.mcp', 'http://[::1]:9000/v1'), route('auxiliary.review', null, 'auto')] }, [ENDPOINT])
  assert.deepEqual(failing.map(r => [r.key, r.class]), [['model', 'remote'], ['auxiliary.vision', 'remote'], ['auxiliary.mcp', 'local'], ['auxiliary.review', null]])
  const { brokerError } = await load('src/broker-client.js')
  const error = Object.assign(new Error('x'), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED', routeKey: 'model', routes: failing.map(({ key, reason, class: where }) => ({ key, reason, class: where })) })
  const told = brokerError(error)
  assert.deepEqual(plain(told.routes), [{ key: 'model', reason: 'not_listed', class: 'remote' }, { key: 'auxiliary.vision', reason: 'not_listed', class: 'remote' },
    { key: 'auxiliary.mcp', reason: 'not_listed', class: 'local' }, { key: 'auxiliary.review', reason: 'auto', class: null }])
  assert.ok(!/llama_cpp|api\.example\.com|::1/.test(JSON.stringify(told)), 'no host reaches the model')
  const odd = brokerError(Object.assign(new Error('x'), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED', routes: [{ key: 'bad key!', reason: 'nope', class: 'x', host: 'h' }, null] }))
  assert.deepEqual(plain(odd.routes), [{ key: 'unnamed_route', reason: 'unresolved', class: null }, { key: 'unnamed_route', reason: 'unresolved', class: null }])
})

test('R37 review: model_not_allowed and chrome_mail_ready carry no hosts', async () => {
  const w = await mailWorker()
  const error = await w.call('chrome.mail.list', {}, { modelRoutes: models(CLOUD) }).catch(e => e)
  assert.deepEqual(plain(error.routes), [{ key: 'model', reason: 'not_listed', class: 'remote' }])
  const ready = await w.call('chrome.mail.ready', {}, { modelRoutes: models(CLOUD) })
  assert.deepEqual(plain(ready.modelRoutes), [{ key: 'model', reason: 'not_listed', class: 'remote' }])
  assert.ok(!JSON.stringify(ready).includes('api.example.com'))
  // The panel keeps the full endpoint and host, with the time of the refusal.
  const [issue] = w.issues()[OWA]
  assert.deepEqual([issue.endpoint, issue.host, issue.class], [CLOUD, 'api.example.com', 'remote'])
  assert.ok(Number.isFinite(issue.at) && Math.abs(issue.at - Date.now()) < 60000)
})

// ---------- finding 4: refused-route records ----------
test('R37 review: a passing check clears the refused-route record; the stale offer is no longer accepted', async () => {
  // Probe a: refused on a cloud host, config fixed, reads pass; the old offer must go away.
  const w = await mailWorker()
  await assert.rejects(w.call('chrome.mail.list', {}, { modelRoutes: models(CLOUD) }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  assert.ok(w.issues())
  assert.equal((await w.call('chrome.mail.list', {}, { modelRoutes: models(ENDPOINT) })).items.length, 2)
  assert.equal(w.issues(), undefined)
  await assert.rejects(allow(w.f, CLOUD, { confirmHost: 'api.example.com' }), { code: 'LOCAL_GRANT_INVALID' })
  assert.deepEqual(w.f.stored.sidecarAgentAccess.profiles.moderation.grantOptions[OWA].allowedModelEndpoints, [ENDPOINT])
})

test('R37 review: refused-route records are cleared on unlink, grant change, unpairing and broker disconnect, and expire', async () => {
  const cases = {
    'grant-options': w => w.f.gate.changeAccess({ type: 'access', action: 'grant-options', profile: 'moderation', origin: OWA,
      options: { lane: 'draft', expectAccount: ACCOUNT, localModelOnly: true, allowedModelEndpoints: [ENDPOINT] } }, panelSender),
    'grant-remove': async w => {
      await w.f.gate.changeAccess({ type: 'access', action: 'grant-remove', profile: 'moderation', origin: OWA }, panelSender)
      await w.f.gate.changeAccess({ type: 'access', action: 'grant-add', profile: 'moderation', origin: OWA }, panelSender)
      await w.f.gate.changeAccess({ type: 'access', action: 'grant-options', profile: 'moderation', origin: OWA, options: { lane: 'draft', localModelOnly: true, allowedModelEndpoints: [ENDPOINT] } }, panelSender)
    },
    'disconnect': w => w.f.context.onBrokerDisconnect(),
    'expiry': async () => {
      const real = Date.now
      Date.now = () => real() + 11 * 60 * 1000
      return () => { Date.now = real }
    }
  }
  for (const [name, act] of Object.entries(cases)) {
    const w = await mailWorker()
    await assert.rejects(w.call('chrome.mail.list', {}, { modelRoutes: models(CLOUD) }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
    assert.ok(w.issues(), name)
    const restore = await act(w)
    try {
      assert.equal(w.issues(), undefined, name)
      await assert.rejects(allow(w.f, CLOUD, { confirmHost: 'api.example.com' }), { code: 'LOCAL_GRANT_INVALID' }, name)
    } finally { if (typeof restore === 'function') restore() }
  }
  // Unlink and unpairing drop the record too: a profile linked again starts clean.
  for (const name of ['link-remove', 'clearLinks']) {
    const w = await mailWorker()
    await assert.rejects(w.call('chrome.mail.list', {}, { modelRoutes: models(CLOUD) }), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
    if (name === 'link-remove') await w.f.gate.changeAccess({ type: 'access', action: 'link-remove', profile: 'moderation' }, panelSender)
    else await w.f.gate.access.clearLinks()
    await w.f.gate.access.ensureInitialLink('moderation', `relink-${name}`)
    await w.f.gate.changeAccess({ type: 'access', action: 'grant-add', profile: 'moderation', origin: OWA }, panelSender)
    await w.f.gate.changeAccess({ type: 'access', action: 'grant-options', profile: 'moderation', origin: OWA, options: { lane: 'draft', localModelOnly: true, allowedModelEndpoints: [ENDPOINT] } }, panelSender)
    assert.equal(w.issues(), undefined, name)
  }
})

// ---------- finding 3 / 10: second confirmation for a remote host; audit entry names the host ----------
test('R37 review: a remote endpoint needs a second confirmation naming its host; a loopback one does not', async () => {
  const w = await mailWorker()
  await assert.rejects(w.call('chrome.mail.list', {}, { modelRoutes: { complete: true, routes: [route('model', CLOUD), route('auxiliary.vision', OTHER_LOCAL)] } }),
    { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  await assert.rejects(allow(w.f, CLOUD), { code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED' })
  await assert.rejects(allow(w.f, CLOUD, { confirmHost: 'other.example.com' }), { code: 'LOCAL_ENDPOINT_CONFIRM_REQUIRED' })
  assert.deepEqual(w.f.stored.sidecarAgentAccess.profiles.moderation.grantOptions[OWA].allowedModelEndpoints, [ENDPOINT])
  assert.deepEqual(await allow(w.f, OTHER_LOCAL), { action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, endpoint: OTHER_LOCAL, host: '127.0.0.1:11434' })
  // Re-review N8: the confirmation carries the one-time token the worker issued with its challenge.
  const { confirmToken } = await allow(w.f, CLOUD).catch(error => error)
  assert.deepEqual(await allow(w.f, CLOUD, { confirmHost: 'api.example.com', confirmToken }), { action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, endpoint: CLOUD, host: 'api.example.com' })
  assert.deepEqual(w.f.stored.sidecarAgentAccess.profiles.moderation.grantOptions[OWA].allowedModelEndpoints, [ENDPOINT, OTHER_LOCAL, CLOUD])
  const entries = w.f.gate.view().log.filter(entry => entry.decision === 'model endpoint allowed')
  assert.deepEqual(entries.map(entry => [entry.site, entry.endpointHost]), [[OWA, '127.0.0.1:11434'], [OWA, 'api.example.com']])
  // Restored logs keep a valid host only.
  const saved = JSON.parse(JSON.stringify(w.f.stored.hermesLocalControl))
  saved.log.push({ ...saved.log.at(-1), endpointHost: 'bad host/path' })
  const g = await workerFixture({ before: f => { f.stored.hermesLocalControl = saved } })
  assert.deepEqual(g.gate.view().log.filter(e => e.decision === 'model endpoint allowed').map(e => e.endpointHost), ['127.0.0.1:11434', 'api.example.com', undefined])
})

test('R37 review: site grant options changed is a protected decision', async () => {
  const { isProtectedDecision } = await load('local-action-confirmation.mjs')
  assert.equal(isProtectedDecision('site grant options changed'), true)
  assert.equal(isProtectedDecision('model endpoint allowed'), true)
})

// ---------- finding 8: refusal logging ----------
test('R37 review: a refusal never logs the origin of a tab the caller named outside its workspace', async () => {
  // Probe log: a linked cron profile names the person's own tab; 0.4.5 logged nothing, the first cut logged its origin.
  const f = await workerFixture({ profiles: { moderation: { grants: [OWA], mayUseMyTabs: false } } })
  const error = await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }).catch(e => e)
  assert.equal(error.code, 'OUTSIDE_WORKSPACE')
  const entry = f.gate.view().log.at(-1)
  assert.equal(entry.decision, 'refused: outside_workspace')
  assert.equal(entry.site, '[unavailable]')
  assert.ok(!JSON.stringify(f.stored.hermesLocalControl).includes('mail.example'), 'the person\'s tab origin is not stored')
  // Probe b: a profile that is not linked; its tab id is never resolved.
  let n = 0
  const stranger = () => f.context.dispatchBrokerCommand({ id: `00000000-0000-4000-8000-${String(++n).padStart(12, '0')}`, tool: 'chrome.dom.snapshot',
    args: { tabId: f.userTab.id }, deadlineMs: Date.now() + 30000, profile: 'stranger', caller: 'cron' }).catch(e => e)
  const before = f.gate.view().log.length
  for (let i = 0; i < 231; i++) await stranger()
  const view = f.gate.view()
  const theirs = view.log.filter(e => e.profile === 'stranger')
  assert.equal(theirs.length, 1, 'repeats of one profile, tool and code collapse into one entry')
  assert.equal(theirs[0].count, 231)
  assert.equal(theirs[0].site, '[unavailable]')
  assert.equal(view.logDropped, 0, 'nothing else was pushed out')
  assert.equal(view.log.length, before + 1)
})

test('R37 review: lane and account refusals carry the scoped page origin from the throw site', async () => {
  const w = await mailWorker({ lane: 'draft' })
  const error = await w.call('chrome.keypress', { selector: 'body', keys: 'Enter' }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_LANE_REFUSED')
  assert.equal(error.origin, OWA)
  assert.equal(w.f.gate.view().log.at(-1).site, OWA)
})
