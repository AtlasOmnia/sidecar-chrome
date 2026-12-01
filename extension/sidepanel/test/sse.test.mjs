// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import test from 'node:test';
import assert from 'node:assert/strict';
import { createSSEParser, readSSE } from '../sse.mjs';
function stream(parts) { return new ReadableStream({ start(controller) { for (const part of parts) controller.enqueue(typeof part === 'string' ? new TextEncoder().encode(part) : part); controller.close(); } }); }
test('SSE handles every character boundary, BOM, CRLF, comments and multiline JSON', () => {
  const events = []; const parser = createSSEParser(e => events.push(e));
  for (const char of '\ufeff: ping\r\nevent: delta\r\ndata: {"text":\r\ndata: "你好"}\r\n\r\nevent: done\ndata: {}\n\n') parser.push(char);
  assert.deepEqual(events, [{ event: 'delta', data: { text: '你好' } }, { event: 'done', data: {} }]);
});
test('fetch stream decodes split UTF-8 and ignores frames following done', async () => {
  const bytes = new TextEncoder().encode('event: delta\ndata: {"text":"🌍"}\n\nevent: done\ndata: {}\n\nevent: delta\ndata: {"text":"wrong"}\n\n');
  const seen = []; await readSSE(stream([...bytes].map(byte => Uint8Array.of(byte))), e => seen.push(e));
  assert.equal(seen[0].data.text, '🌍'); assert.equal(seen.length, 2);
});
test('unterminated record is discarded and EOF without done fails visibly', async () => {
  const seen = []; await assert.rejects(readSSE(stream(['event: delta\ndata: {"text":"partial"}\n\nevent: done\ndata: {}']), e => seen.push(e)), /interrupted/);
  assert.equal(seen.length, 1);
});
test('malformed JSON, oversized records and missing streams reject', async () => {
  assert.throws(() => createSSEParser(() => {}).push('data: nope\n\n'), /Invalid/);
  assert.throws(() => createSSEParser(() => {}, 10).push('data: 1234567'), /too large/);
  await assert.rejects(readSSE(null, () => {}), /unavailable/);
});
test('callback error releases stream reader and does not silently succeed', async () => {
  const body = stream(['event: error\ndata: {"message":"bad"}\n\n']);
  await assert.rejects(readSSE(body, () => { throw new Error('agent failed'); }), /agent failed/);
  assert.equal(body.locked, false);
});
