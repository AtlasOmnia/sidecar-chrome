// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Incremental SSE framing: CR, LF and CRLF (including a split CRLF), UTF-8,
// comments and multi-line data. Only complete event records are dispatched.
export function createSSEParser(onEvent, maxBuffer = 1024 * 1024) {
  let line = '', event = 'message', data = [], skipLF = false, first = true;
  function finishLine() {
    if (!line) {
      if (data.length) {
        const text = data.join('\n');
        let payload;
        try { payload = JSON.parse(text); } catch { throw new Error('Invalid broker event JSON'); }
        onEvent({ event, data: payload });
      }
      event = 'message'; data = [];
    } else if (!line.startsWith(':')) {
      const colon = line.indexOf(':');
      const field = colon < 0 ? line : line.slice(0, colon);
      let value = colon < 0 ? '' : line.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'event') event = value;
      if (field === 'data') data.push(value);
    }
    line = '';
  }
  return {
    push(text) {
      for (const char of text) {
        if (first) { first = false; if (char === '\ufeff') continue; }
        if (skipLF) { skipLF = false; if (char === '\n') continue; }
        if (char === '\r' || char === '\n') {
          finishLine(); skipLF = char === '\r';
        } else line += char;
        if (line.length + data.reduce((n, s) => n + s.length, 0) > maxBuffer) throw new Error('Broker event is too large');
      }
    },
    end() { /* SSE discards incomplete records at EOF. */ }
  };
}

export async function readSSE(body, onEvent) {
  if (!body?.getReader) throw new Error('Streaming is unavailable');
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let done = false;
  const parser = createSSEParser(value => {
    if (done) return;
    onEvent(value);
    if (value.event === 'done') done = true;
  });
  try {
    while (!done) {
      const part = await reader.read();
      if (part.done) break;
      parser.push(decoder.decode(part.value, { stream: true }));
    }
    if (!done) { parser.push(decoder.decode()); parser.end(); }
    if (!done) throw new Error('Reply interrupted before completion. Partial text is kept; start a new chat before retrying.');
  } finally {
    try { await reader.cancel(); } catch { /* cancellation already underway */ }
    reader.releaseLock();
  }
}
