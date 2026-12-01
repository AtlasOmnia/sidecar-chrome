// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import test from 'node:test';
import assert from 'node:assert/strict';
import { ChatSession } from '../chat-session.mjs';
const tick = () => new Promise(resolve => setImmediate(resolve));
test('single flight, exact chat shape, meta continuity and new-chat reset', async () => {
  let release; const calls = [], seen = [];
  const broker = { async chat(body, signal, onEvent) { calls.push(body); onEvent({ event: 'meta', data: { conversationId: 'c1' } }); await new Promise(resolve => { release = resolve; }); onEvent({ event: 'delta', data: { text: 'Hello' } }); onEvent({ event: 'done', data: {} }); } };
  const session = new ChatSession(broker, e => seen.push(e)); const tab = { title: 'Example', url: 'https://example.org/' };
  const first = session.send('hello', tab);
  assert.equal(await session.send('duplicate'), false); assert.equal(session.newChat(), false);
  assert.deepEqual(calls[0], { message: 'hello', conversationId: null, tab });
  release(); await first; assert.equal(session.state, 'idle'); assert.equal(session.busy, false);
  const next = session.send('next'); assert.equal(calls[1].conversationId, 'c1'); release(); await next;
  assert.ok(seen.some(e => e.type === 'delta')); assert.equal(session.newChat(), true); assert.equal(session.conversationId, null);
});
test('stop waits for first meta and sends correct conversation id exactly once', async () => {
  let event; const stops = [], seen = [];
  const broker = { chat(body, signal, onEvent) { event = onEvent; return new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason))); }, async stop(id) { stops.push(id); } };
  const session = new ChatSession(broker, e => seen.push(e)); const pending = session.send('hello');
  await session.stop(); assert.equal(session.state, 'stopping'); assert.equal(stops.length, 0);
  event({ event: 'meta', data: { conversationId: 'new-id' } }); await session.stop(); await pending;
  assert.deepEqual(stops, ['new-id']); assert.equal(session.state, 'stopped'); assert.equal(session.busy, false);
  assert.equal(seen.filter(e => e.type === 'error').length, 0);
});
test('stream errors preserve delta evidence and leave controls available', async () => {
  const seen = []; const session = new ChatSession({ async chat(body, signal, event) {
    event({ event: 'delta', data: { text: 'partial' } }); event({ event: 'error', data: { message: 'Agent unavailable' } });
  } }, e => seen.push(e));
  await session.send('hello'); assert.equal(session.busy, false); assert.equal(session.state, 'error');
  assert.ok(seen.some(e => e.type === 'delta' && e.data.text === 'partial'));
  assert.ok(seen.some(e => e.type === 'error' && e.message === 'Agent unavailable'));
});
test('failed stop is not falsely represented as confirmed server cancellation', async () => {
  const seen = []; const session = new ChatSession({ chat(body, signal, event) {
    event({ event: 'meta', data: { conversationId: 'c1' } });
    return new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
  }, async stop() { throw new Error('offline'); } }, e => seen.push(e));
  const pending = session.send('hello'); await tick(); await session.stop(); await pending;
  assert.equal(session.state, 'error'); assert.ok(seen.some(e => /could not confirm/.test(e.message || '')));
});
test('empty input is ignored; invalid meta cannot replace session identity', async () => {
  const session = new ChatSession({ async chat(body, signal, event) { event({ event: 'meta', data: { conversationId: null } }); } });
  assert.equal(await session.send('  '), false); await session.send('hello'); assert.equal(session.state, 'error'); assert.equal(session.conversationId, null);
});
