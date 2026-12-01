// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import test from 'node:test';
import assert from 'node:assert/strict';
import { createBroker, isUntrustedBroker } from '../broker.mjs';
import { fakeBroker, CODE, PAIRING_ID, K, EXT_ID, leaks } from './fake-broker.mjs';
// A panel opened as a normal tab: the worker's strict sender check ignores its messages, so Chrome
// answers sendMessage with lastError ("message port closed") and no response.
function tabPanel(options = {}) {
  const store = {}, messages = [];
  const chrome = { runtime: { id: EXT_ID, lastError: null, sendMessage(message, cb) {
    messages.push(message); chrome.runtime.lastError = { message: 'The message port closed before a response was received.' }; cb(undefined); chrome.runtime.lastError = null;
  } }, storage: { local: {
    get(keys, cb) { cb(structuredClone(store)); }, set(values, cb) { Object.assign(store, structuredClone(values)); cb(); }, remove(key, cb) { delete store[key]; cb(); }
  } } };
  const b = fakeBroker({ ports: [8670, 9001], ...options });
  return { store, messages, chrome, ...b, broker: createBroker({ chrome, fetch: options.fetch || b.fetch, now: () => 7 }) };
}
test('pairing succeeds when the worker does not answer: K is saved and the worker reconnects from storage', async () => {
  const f = tabPanel();
  const pairing = await f.broker.pair(CODE, 8670);
  // Protocol 3.2: K is derived on both sides from this pairing's nonces, port and id (never sent).
  assert.deepEqual(pairing, { pairing: PAIRING_ID, key: f.pairs[0].k.toString('hex'), profile: 'main', brokerPort: 8670, pairedAt: 7, label: 'Chrome' });
  assert.notEqual(pairing.key, K.toString('hex'));
  assert.deepEqual(f.store.sidecarPairing, pairing);
  assert.deepEqual(f.messages, [{ type: 'sidecar:paired' }]);
  await f.broker.setPort(9001);
  assert.equal(f.store.sidecarPairing.brokerPort, 9001);
  await f.broker.unpair();
  assert.equal(f.store.sidecarPairing, undefined);
  assert.ok(!leaks(f.store) && !leaks(f.requests));
});
test('connection() is null without a worker reply while signed /v1/status still reports the broker', async () => {
  const f = tabPanel();
  await f.broker.pair(CODE);
  assert.equal(await f.broker.connection(), null);
  const [health, connection] = await Promise.all([f.broker.status(), f.broker.connection()]);
  assert.equal(connection, null);
  assert.equal(health.extensionConnected, true);
  assert.match(f.requests.at(-1).headers.Authorization, /^Sidecar id=/);
  assert.equal(f.broker.trust, 'verified');
});
test('a refused pair request still fails and saves nothing', async () => {
  const f = tabPanel({ fetch: async () => new Response('{}', { status: 401 }) });
  await assert.rejects(f.broker.pair(CODE), /Pairing failed/);
  assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0);
});
test('an unsigned pairing answer from a tab-opened panel saves nothing either', async () => {
  const f = tabPanel({ pairProof: () => undefined });
  await assert.rejects(f.broker.pair(CODE), isUntrustedBroker);
  assert.deepEqual(f.store, {}); assert.equal(f.messages.length, 0);
});
