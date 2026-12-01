// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R37 regression fix (0.4.6): the plugin now resolves a built-in provider (openai-codex, anthropic, openrouter ...) to
// the endpoint Hermes calls, and gives a provider whose endpoint depends on the account, region or key the new reason
// 'dynamic_endpoint'. The worker, the broker client and the panel keep that reason (it is never widened to a pass),
// and an allow-listed codex endpoint passes exactly like any other listed endpoint. Synthetic data only.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const fs = require('node:fs')
const { pathToFileURL } = require('node:url')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)

const ENDPOINT = 'http://127.0.0.1:18080/v1'
const CODEX = 'https://chatgpt.com/backend-api/codex'

test('a dynamic_endpoint route keeps its reason and never passes', async () => {
  const { modelRoutesFailing, ROUTE_FAIL_REASONS } = await load('src/site-grants.mjs')
  assert.ok(ROUTE_FAIL_REASONS.includes('dynamic_endpoint'))
  const failing = modelRoutesFailing({ complete: true, routes: [{ key: 'model', endpoint: null, reason: 'dynamic_endpoint' },
    { key: 'auxiliary.vision', endpoint: ENDPOINT }] }, [ENDPOINT])
  assert.deepEqual(failing, [{ key: 'model', endpoint: null, host: null, reason: 'dynamic_endpoint', class: null }])
})

test('an allow-listed codex endpoint passes; without it the main route is the one refused', async () => {
  const { modelRoutesFailing } = await load('src/site-grants.mjs')
  const models = { complete: true, routes: [{ key: 'model', endpoint: CODEX }, { key: 'auxiliary.vision', endpoint: ENDPOINT }] }
  assert.deepEqual(modelRoutesFailing(models, [ENDPOINT, CODEX]), [])
  assert.deepEqual(modelRoutesFailing(models, [ENDPOINT]).map(r => [r.key, r.reason, r.class, r.host]),
    [['model', 'not_listed', 'remote', 'chatgpt.com']])
})

test('the broker client passes dynamic_endpoint to the model unchanged', async () => {
  const { brokerError } = await load('src/broker-client.js')
  const error = brokerError(Object.assign(new Error('x'), { code: 'LOCAL_ACTION_MODEL_NOT_ALLOWED',
    routes: [{ key: 'model', reason: 'dynamic_endpoint', class: null }] }))
  assert.deepEqual(error.routes, [{ key: 'model', reason: 'dynamic_endpoint', class: null }])
})

test('the panel explains dynamic_endpoint', () => {
  const source = fs.readFileSync(path.join(ext, 'sidepanel', 'agent-access-ui.js'), 'utf8')
  assert.match(source, /dynamic_endpoint: '[^']+'/)
})
