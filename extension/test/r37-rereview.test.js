// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R37 re-review (0.4.6), worker side: a remote model endpoint is allowed only with a one-time token the worker issued
// with LOCAL_ENDPOINT_CONFIRM_REQUIRED, bound to (profile, origin, endpoint) and sent back with the confirmed host; only
// localhost, 127.0.0.0/8 and ::1 count as this computer (not *.localhost); the panel receives the confirmation message
// and token; the new route reasons are known everywhere. Replays the reviewers' probes (N7, N8, #6a). Synthetic data.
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
const CLOUD = 'https://api.example.com/v1'
const OTHER = 'https://other.example.com/v1'
const route = (key, endpoint, reason) => ({ key, endpoint, ...(reason ? { reason } : {}) })
const panelSender = { id: 'fixture', url: 'chrome-extension://fixture/sidepanel/sidepanel.html' }

async function refusedWorker(endpoints = [CLOUD, OTHER]) {
  const page = loadOwa({ href: `${OWA}/mail/inbox` })
  const f = await workerFixture({ profiles: { moderation: { grants: [OWA], grantOptions: { [OWA]: { lane: 'draft', expectAccount: ACCOUNT, localModelOnly: true, allowedModelEndpoints: [ENDPOINT] } }, mayUseMyTabs: false } } })
  f.chrome.tabs.sendMessage = (tabId, message, opts, cb) => page.listener(message, {}, typeof opts === 'function' ? opts : cb)
  linkOwaTab(f, page)
  const tab = (await f.run('chrome.tabs.create', { url: `${OWA}/mail/inbox` })).tab
  const routes = endpoints.map((endpoint, i) => route(i ? `auxiliary.t${i}` : 'model', endpoint))
  await assert.rejects(f.run('chrome.mail.list', { tabId: tab.id }, { profile: 'moderation', caller: 'chat', modelRoutes: { complete: true, routes } }),
    { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  const allow = extra => f.gate.changeAccess({ type: 'access', action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, ...extra }, panelSender)
  const challenge = async endpoint => (await allow({ endpoint }).catch(error => error))
  const listed = () => f.stored.sidecarAgentAccess.profiles.moderation.grantOptions[OWA].allowedModelEndpoints
  const read = routes => f.run('chrome.mail.list', { tabId: tab.id }, { profile: 'moderation', caller: 'chat', modelRoutes: { complete: true, routes } })
  return { f, allow, challenge, listed, read }
}

test('R37 re-review: a remote endpoint needs the one-time token the worker issued, with the host it names', async () => {
  const w = await refusedWorker()
  // One message with the host but no earlier step is refused (N8a): it only gets a challenge.
  const first = await w.challenge(CLOUD)
  assert.equal(first.code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED')
  assert.match(first.confirmToken, /^[0-9a-f]{32}$/)
  assert.equal(first.host, 'api.example.com')
  const direct = await w.allow({ endpoint: CLOUD, confirmHost: 'api.example.com' }).catch(error => error)
  assert.equal(direct.code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED')
  assert.deepEqual(w.listed(), [ENDPOINT])
  // A token is bound to its endpoint (and profile and origin), names its host, and is single-use.
  const token = (await w.challenge(CLOUD)).confirmToken
  const other = (await w.challenge(OTHER)).confirmToken
  assert.equal((await w.allow({ endpoint: OTHER, confirmHost: 'other.example.com', confirmToken: token }).catch(e => e)).code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED')
  assert.equal((await w.allow({ endpoint: CLOUD, confirmHost: 'other.example.com', confirmToken: token }).catch(e => e)).code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED')
  const token2 = (await w.challenge(CLOUD)).confirmToken
  assert.deepEqual(await w.allow({ endpoint: CLOUD, confirmHost: 'api.example.com', confirmToken: token2 }),
    { action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, endpoint: CLOUD, host: 'api.example.com' })
  assert.deepEqual(w.listed(), [ENDPOINT, CLOUD])
  assert.equal((await w.allow({ endpoint: OTHER, confirmHost: 'other.example.com', confirmToken: token2 }).catch(e => e)).code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', 'used token')
  assert.equal((await w.allow({ endpoint: OTHER, confirmHost: 'other.example.com', confirmToken: other }).catch(e => e)).code, undefined)
  assert.deepEqual(w.listed(), [ENDPOINT, CLOUD, OTHER])
})

test('R37 re-review: a confirmation token expires after two minutes', async () => {
  const w = await refusedWorker()
  const token = (await w.challenge(CLOUD)).confirmToken
  const real = Date.now
  Date.now = () => real() + 3 * 60 * 1000
  try {
    assert.equal((await w.allow({ endpoint: CLOUD, confirmHost: 'api.example.com', confirmToken: token }).catch(e => e)).code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED')
  } finally { Date.now = real }
  assert.deepEqual(w.listed(), [ENDPOINT])
})

test('R37 re-review: the panel port receives the confirmation message and token', async () => {
  const w = await refusedWorker()
  const messages = [], handlers = []
  w.f.gate.attachPort({ name: 'hermes-local-control', sender: panelSender, postMessage: m => messages.push(m), disconnect() {},
    onMessage: { addListener: fn => handlers.push(fn) }, onDisconnect: { addListener() {} } })
  await new Promise(resolve => setTimeout(resolve, 20))
  handlers.forEach(fn => fn({ type: 'access', action: 'grant-allow-endpoint', profile: 'moderation', origin: OWA, endpoint: CLOUD }))
  await new Promise(resolve => setTimeout(resolve, 20))
  const error = messages.find(m => m.type === 'local-control-error')
  assert.equal(error.code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED')
  assert.match(error.message, /api\.example\.com/)
  assert.match(error.confirmToken, /^[0-9a-f]{32}$/)
  assert.deepEqual([error.profile, error.origin, error.endpoint, error.host], ['moderation', OWA, CLOUD, 'api.example.com'])
})

test('R37 re-review: only localhost, 127.0.0.0/8 and ::1 are this computer', async () => {
  const { isLoopbackEndpoint } = await load('src/site-grants.mjs')
  for (const url of ['http://localhost:8080/v1', 'http://127.0.0.1:18080/v1', 'http://127.9.8.7/v1', 'http://[::1]:9000/v1']) assert.equal(isLoopbackEndpoint(url), true, url)
  for (const url of ['http://mail-relay.localhost:8080/v1', 'http://localhost.example.com/v1', 'http://[::ffff:127.0.0.1]/v1', 'http://10.0.0.1/v1']) assert.equal(isLoopbackEndpoint(url), false, url)
})

test('R37 re-review: the new route reasons reach the model and the panel unchanged', async () => {
  const { modelRoutesFailing, ROUTE_FAIL_REASONS } = await load('src/site-grants.mjs')
  const { brokerError } = await load('src/broker-client.js')
  for (const reason of ['provider_alias', 'conflicting_provider', 'disabled_provider', 'vision_fallback']) {
    assert.ok(ROUTE_FAIL_REASONS.includes(reason), reason)
    const failing = modelRoutesFailing({ complete: true, routes: [route('model', null, reason)] }, [ENDPOINT])
    assert.equal(failing[0].reason, reason)
    const told = brokerError(Object.assign(new Error('x'), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED', routes: [{ key: 'model', reason, class: null }] }))
    assert.equal(told.routes[0].reason, reason)
  }
  const source = require('node:fs').readFileSync(path.join(ext, 'sidepanel', 'agent-access-ui.js'), 'utf8')
  for (const reason of ['provider_alias', 'conflicting_provider', 'disabled_provider', 'vision_fallback']) assert.match(source, new RegExp(`${reason}: '[^']+'`))
})

test('R37 final check: a wrong host spends the token, and clearing the refused routes revokes it (F5)', async () => {
  const w = await refusedWorker()
  const spent = (await w.challenge(CLOUD)).confirmToken
  assert.equal((await w.allow({ endpoint: CLOUD, confirmHost: 'other.example.com', confirmToken: spent }).catch(e => e)).code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED')
  assert.equal((await w.allow({ endpoint: CLOUD, confirmHost: 'api.example.com', confirmToken: spent }).catch(e => e)).code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', 'spent by the wrong host')
  const old = (await w.challenge(CLOUD)).confirmToken
  await w.read([route('model', ENDPOINT)])   // a passing check clears the record
  await assert.rejects(w.read([route('model', CLOUD), route('auxiliary.t1', OTHER)]), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED' })
  assert.equal((await w.allow({ endpoint: CLOUD, confirmHost: 'api.example.com', confirmToken: old }).catch(e => e)).code, 'LOCAL_ENDPOINT_CONFIRM_REQUIRED', 'revoked')
  assert.deepEqual(w.listed(), [ENDPOINT])
})
