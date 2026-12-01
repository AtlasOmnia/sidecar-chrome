// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Side panel ↔ broker HTTP, protocol 3 (docs/SECURITY-DECISIONS-R1.md A1, A3, A4) with the round-2
// amendments (docs/SECURITY-DECISIONS-R2.md P1/P2, T2, T3) and protocol 3.3 pairing (R3 P, B2; R4 K2). No bearer
// ever leaves the panel: every request carries a per-request MAC under K, every JSON response (errors
// included) and the chat stream's first `meta` event must carry the broker's proof, and the panel uses no
// response until that proof verifies. Pairing is keyed by a PBKDF2-stretched code, bound to the port, and
// carries no secret either way: both sides derive T (then K) from the code, both nonces, the port and the
// pairing id; the request MAC covers the label and Chrome profile sent, the proof the profile and label answered.
// Chat bodies are AES-256-GCM encrypted and each post follows its own fresh signed status probe.
import { readSSE } from './sse.mjs';
import {
  PAIRING_KEY, NOT_YOUR_BROKER, REPAIR_NEEDED, PAIRING_ID_PATTERN, pairingRecord, repairRecord, newNonce, importHmacKey, hmacHex,
  verifyHmac, constantTimeEqual, deriveK, bytesToHex, hexToBytes, requestMessage, authorizationHeader, responseMessage, sha256Hex,
  sseMessage, pairMacMessage, pairProofMessage, pairKeyMessage, derivePairKey, importChatKey, encryptChatBody, NONCE_PATTERN
} from '../src/broker-client.js';
export { PAIRING_KEY, NOT_YOUR_BROKER, REPAIR_NEEDED };
// P1: 12 symbols of the 32-symbol alphabet (no I, O, 0, 1), shown XXXX-XXXX-XXXX (60 bits).
const SYMBOL = '[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]';
export const CODE_PATTERN = new RegExp(`^${SYMBOL}{4}-${SYMBOL}{4}-${SYMBOL}{4}$`);
export const BUSY_MESSAGE = 'Sidecar is busy — retrying';
// T3: an unverified answer is read as "busy" only when it is a small 503 {"error":{"code":"busy"}}.
const BUSY_BODY_MAX = 4096;
export class UntrustedBrokerError extends Error {
  constructor(message) { super(message); this.name = 'UntrustedBrokerError'; this.code = 'NOT_YOUR_BROKER'; }
}
export const isUntrustedBroker = error => error instanceof UntrustedBrokerError || error?.code === 'NOT_YOUR_BROKER';
// The broker's pre-auth pool is full (R2-08). Not evidence of an impostor, and nothing confidential was sent.
export class BrokerBusyError extends Error {
  constructor(message = BUSY_MESSAGE) { super(message); this.name = 'BrokerBusyError'; this.code = 'BROKER_BUSY'; }
}
export const isBrokerBusy = error => error instanceof BrokerBusyError || error?.code === 'BROKER_BUSY';
// B2 (R3-04): the broker's pairing rate limit (429). Not a wrong code: the code is kept and still works.
export const RATE_LIMIT_MESSAGE = 'Too many attempts — wait a moment, then select Pair with Hermes again. The same code still works.';
export class PairRateLimitedError extends Error {
  constructor(message = RATE_LIMIT_MESSAGE) { super(message); this.name = 'PairRateLimitedError'; this.code = 'PAIR_RATE_LIMITED'; }
}
export const isPairRateLimited = error => error instanceof PairRateLimitedError || error?.code === 'PAIR_RATE_LIMITED';
// A refused pairing (401) cannot tell a wrong code from a wrong port or a code voided by a Hermes restart: the code is
// not called wrong and the user is told what to check (a broker start voids every pending code).
export const PAIR_FAILED_MESSAGE = 'Pairing failed. Check the code, that Hermes is running, and that the broker port matches the one /sidecar-chrome pair printed. If Hermes has not restarted since you made the code, the same code may still work; a restart voids it, so then get a fresh code with /sidecar-chrome pair.';
// Only a code that is not in the XXXX-XXXX-XXXX form is known to be wrong (the panel marks the field invalid).
export class PairCodeFormatError extends Error {
  constructor(message = 'Enter the code exactly as shown: XXXX-XXXX-XXXX.') { super(message); this.name = 'PairCodeFormatError'; this.code = 'PAIR_CODE_FORMAT'; }
}
export const isPairCodeFormat = error => error instanceof PairCodeFormatError || error?.code === 'PAIR_CODE_FORMAT';
function isBusyAnswer(status, bytes) {
  if (status !== 503 || bytes.length > BUSY_BODY_MAX) return false;
  try { return JSON.parse(new TextDecoder().decode(bytes))?.error?.code === 'busy'; } catch { return false; }
}
const untrustedError = port => new UntrustedBrokerError(`${NOT_YOUR_BROKER}. The program on port ${port} could not prove it is the Hermes this browser paired with, so Sidecar stopped talking to it. Check the broker port and that the Hermes gateway is running, then select Refresh connection.`);
// Display-friendly input (lowercase, spaces, missing or extra dashes) -> canonical XXXX-XXXX-XXXX.
// pair() stays strict; anything else is left as typed and rejected there.
export function normalizePairCode(value) {
  const compact = String(value ?? '').replace(/[\s-]+/g, '').toUpperCase();
  return compact.length === 12 ? `${compact.slice(0, 4)}-${compact.slice(4, 8)}-${compact.slice(8)}` : String(value ?? '');
}
// Pairing label (docs/CONTRACT-cron-mode.md section 6): 1-40 printable characters.
export function pairingLabel(value, fallback = 'Chrome') {
  const text = String(value ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (text.length > 40) throw new Error('Use at most 40 characters for the browser name.');
  return text || String(fallback || 'Chrome').slice(0, 40);
}
export function brokerPort(value = 8670) {
  if (!/^\d{1,5}$/.test(String(value)) || Number(value) < 1 || Number(value) > 65535) throw new Error('Enter a port from 1 to 65535.');
  return Number(value);
}
export function chromeCall(chrome, target, method, ...args) {
  return new Promise((resolve, reject) => {
    target[method](...args, result => {
      const error = chrome.runtime.lastError;
      if (error) reject(new Error(error.message)); else resolve(result);
    });
  });
}
const fetchOptions = signal => ({ signal: signal || AbortSignal.timeout(15000), credentials: 'omit', redirect: 'error', cache: 'no-store' });
// iv: test seam for the protocol vectors only; production always uses a fresh random 12-byte IV.
export function createBroker({ chrome, fetch: fetcher = globalThis.fetch, now = Date.now, nonce = newNonce, iv = () => globalThis.crypto.getRandomValues(new Uint8Array(12)) }) {
  let pairing = null, needsRepair = false, repairHint = null, busy = false;
  // 'unknown' until a response proof verifies on the current port; 'untrusted' stops all traffic but
  // an explicit status probe (Refresh connection) until a proof verifies again. A verified proof is never
  // reused for chat: each chat post first re-proves the listener (T2).
  let trust = 'unknown', cachedHex = null, cachedKey = null, cachedChatKey = null;
  const call = (target, method, ...args) => chromeCall(chrome, target, method, ...args);
  // The worker also reconnects from storage.onChanged, and refuses messages from a panel opened as a
  // normal tab (strict sender check). A missing reply therefore never undoes a saved pairing.
  const notifyWorker = () => call(chrome.runtime, 'sendMessage', { type: 'sidecar:paired' }).catch(() => null);
  function keyFor(current) {
    if (cachedHex !== current.key) {
      cachedHex = current.key; cachedKey = importHmacKey(hexToBytes(current.key)); cachedChatKey = importChatKey(hexToBytes(current.key));
      cachedKey.catch(() => {}); cachedChatKey.catch(() => {});
    }
    return { hmacKey: cachedKey, chatKey: cachedChatKey };
  }
  const markVerified = () => { trust = 'verified'; busy = false; };
  const markUntrusted = () => { trust = 'untrusted'; busy = false; };
  // encrypt: the /v1/chat JSON travels only as {"v":1,"iv":…,"ct":…} and the MAC covers that wire body.
  async function signedFetch(path, { body, signal, port, accept = 'application/json', encrypt = false } = {}) {
    const current = pairing;
    if (!current) throw new Error('Pair Sidecar with Hermes first.');
    const targetPort = brokerPort(port ?? current.brokerPort);
    const method = body === undefined ? 'GET' : 'POST';
    const q = path.indexOf('?');
    const pathname = q < 0 ? path : path.slice(0, q), query = q < 0 ? '' : path.slice(q + 1);
    const keys = keyFor(current), key = await keys.hmacKey;
    const ts = String(Math.trunc(now())), n = nonce();
    const raw = body === undefined ? '' : !encrypt ? JSON.stringify(body)
      : JSON.stringify(await encryptChatBody(await keys.chatKey, JSON.stringify(body), ts, n, iv()));
    const mac = await hmacHex(key, requestMessage(method, pathname, query, ts, n, await sha256Hex(raw), String(targetPort)));
    const headers = { Accept: accept, Authorization: authorizationHeader(current.pairing, ts, n, mac) };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let response;
    try {
      response = await fetcher(`http://127.0.0.1:${targetPort}${path}`, { method, headers, ...(body === undefined ? {} : { body: raw }), ...fetchOptions(signal) });
    } catch (error) {
      if (signal?.aborted) throw error;
      throw Object.assign(new Error(`Cannot reach the Sidecar broker on port ${targetPort}.`), { unreachable: true, port: targetPort });
    }
    return { response, n, key, port: targetPort };
  }
  // Reads the whole body and checks X-Sidecar-Proof = HMAC(K, resp|n|status|sha256(body)) before use.
  // A busy answer (signed or not) is reported as busy, never as an impostor (T3).
  async function verifiedBody({ response, n, key, port }) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    const ok = await verifyHmac(key, responseMessage(n, response.status, await sha256Hex(bytes)), response.headers.get('X-Sidecar-Proof'));
    if (isBusyAnswer(response.status, bytes)) throw new BrokerBusyError();
    if (!ok) throw untrustedError(port);
    return bytes;
  }
  // Trust bookkeeping after a failed request to the current port.
  function noteFailure(error) {
    if (isUntrustedBroker(error)) markUntrusted();
    else if (isBrokerBusy(error)) { busy = true; if (trust === 'verified') trust = 'unknown'; }
    else if (error?.unreachable && trust === 'verified') trust = 'unknown';
  }
  function statusError(response) {
    // Never display arbitrary broker/proxy bodies (they could contain secrets).
    const message = response.status === 401 ? 'Pairing is no longer valid. Unpair in Settings, then pair again.' : `Broker request failed (HTTP ${response.status}).`;
    return Object.assign(new Error(message), { status: response.status });
  }
  // probe: check another port without touching the current port's trust (port change revalidation).
  async function jsonCall(path, { body, port, probe = false, signal } = {}) {
    let sent, bytes;
    try {
      sent = await signedFetch(path, { body, port, signal });
      bytes = await verifiedBody(sent);
    } catch (error) {
      if (!probe) noteFailure(error);
      throw error;
    }
    if (!probe) markVerified();
    if (!sent.response.ok) throw statusError(sent.response);
    if (!bytes.length) return null;
    try { return JSON.parse(new TextDecoder().decode(bytes)); } catch { throw new Error('Invalid broker response.'); }
  }
  // Nothing but an explicit status probe goes to a listener that failed a proof.
  function refuseUntrusted() {
    if (!pairing) throw new Error('Pair Sidecar with Hermes first.');
    if (trust === 'untrusted') throw untrustedError(pairing.brokerPort);
  }
  return {
    get pairing() { return pairing; },
    get trust() { return trust; },
    // true after a busy answer, until a proof verifies again.
    get busy() { return busy; },
    get needsRepair() { return needsRepair; },
    get repairHint() { return repairHint; },
    async load() {
      const saved = (await call(chrome.storage.local, 'get', [PAIRING_KEY]))?.[PAIRING_KEY];
      const record = pairingRecord(saved);
      needsRepair = record.status === 'repair';
      repairHint = needsRepair ? repairRecord(saved) : null;
      pairing = record.status === 'ok' ? { pairing: saved.pairing, key: saved.key, profile: saved.profile, brokerPort: record.port, pairedAt: saved.pairedAt, ...(typeof saved.label === 'string' ? { label: saved.label } : {}) } : null;
      trust = 'unknown'; busy = false;
      // A protocol-2 bearer is useless now and must not linger in storage (the worker scrubs it too).
      if (needsRepair && Object.hasOwn(saved, 'token')) await call(chrome.storage.local, 'set', { [PAIRING_KEY]: repairHint }).catch(() => {});
      return pairing;
    },
    // label: only what the user typed (it wins over `/sidecar-chrome pair <label>` on the broker);
    // chromeProfile: the Chrome profile email for the broker's default. The broker answers the final label.
    // onProgress(phase): 'deriving' (PBKDF2, the slow part), then 'sending', then 'verifying'.
    async pair(code, port = 8670, { label = '', chromeProfile = '', onProgress = () => {} } = {}) {
      if (typeof code !== 'string' || !CODE_PATTERN.test(code)) throw new PairCodeFormatError();
      const id = chrome.runtime.id;
      if (!/^[a-p]{32}$/.test(id || '')) throw new Error('Open this panel from the installed Chrome extension to pair.');
      port = brokerPort(port);
      label = String(label ?? '').trim() ? pairingLabel(label) : '';
      chromeProfile = typeof chromeProfile === 'string' ? chromeProfile.trim().slice(0, 320) : '';
      const progress = phase => { try { onProgress(phase); } catch {} };
      // P2: the code never travels and nothing public is derived from it. The request MAC and the broker's
      // proof are both keyed with PK = PBKDF2-HMAC-SHA256(code, salt bound to this extension id and nc).
      // 3.2: the MAC covers the port, so a request forwarded to a broker on another port fails.
      // 3.3 (R4 K2): it also covers the label and Chrome profile exactly as sent ("" when absent), so neither can be rewritten.
      const nc = nonce(), portText = String(port);
      progress('deriving');
      const codeKey = await importHmacKey(await derivePairKey(code, id, nc));
      const body = { extensionId: id, nc, mac: await hmacHex(codeKey, pairMacMessage(id, nc, portText, await sha256Hex(label), await sha256Hex(chromeProfile))),
        ...(label ? { label } : {}), ...(chromeProfile ? { chromeProfile } : {}) };
      let response;
      progress('sending');
      try {
        response = await fetcher(`http://127.0.0.1:${port}/v1/pair`, { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: JSON.stringify(body), ...fetchOptions() });
      } catch { throw new Error(`Cannot reach Hermes on port ${port}. Start the Hermes gateway, then try again.`); }
      progress('verifying');
      if (response.status === 503) {
        let bytes = new Uint8Array();
        try { bytes = new Uint8Array(await response.arrayBuffer()); } catch {}
        if (isBusyAnswer(503, bytes)) throw new BrokerBusyError('Sidecar is busy. Wait a moment, then select Pair with Hermes again; the same code still works.');
      }
      if (response.status === 429) throw new PairRateLimitedError();
      if (!response.ok) throw Object.assign(new Error(PAIR_FAILED_MESSAGE), { status: response.status });
      let result;
      try { result = await response.json(); } catch { result = null; }
      if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error('Invalid pairing response.');
      const refused = `${NOT_YOUR_BROKER}. The program on port ${port} could not prove it knows your pairing code, so nothing was saved. Check the broker port, then get a fresh code with /sidecar-chrome pair.`;
      // 3.2: Hermes never sends a pairing secret. An answer that carries one is refused whatever its proof.
      if (Object.hasOwn(result, 'token')) throw new UntrustedBrokerError(refused);
      const { ns, pairing: pairingId, profile, label: provenLabel } = result;
      // 3.3: the profile and label are bound by the proof, so both must be present as strings to be checked at all.
      if (typeof profile !== 'string' || typeof provenLabel !== 'string') throw new Error('Invalid pairing response.');
      // The listener must prove it knows the code for THIS request (nc), THIS port, its ns, the pairing id, and the
      // exact profile and label it answers (F4-01: an in-path rewrite of either fails here).
      if (typeof ns !== 'string' || typeof pairingId !== 'string' ||
          !await verifyHmac(codeKey, pairProofMessage(nc, ns, portText, pairingId, await sha256Hex(profile), await sha256Hex(provenLabel)), result.proof)) {
        throw new UntrustedBrokerError(refused);
      }
      if (!NONCE_PATTERN.test(ns) || !PAIRING_ID_PATTERN.test(pairingId)) throw new Error('Invalid pairing response.');
      // Stored exactly as proven: a label that is not already a canonical pairing label is refused, never replaced.
      let canonicalLabel = null;
      try { canonicalLabel = pairingLabel(provenLabel, ''); } catch {}
      if (canonicalLabel !== provenLabel) throw new Error('Invalid pairing response.');
      // T stays in this function: only K = HMAC(T, "sidecar-chrome/k1") is kept.
      const key = bytesToHex(await deriveK(await hmacHex(codeKey, pairKeyMessage(nc, ns, portText, pairingId))));
      // The response profile is the creating Hermes profile; the worker links it on this new pairing.
      const next = { pairing: pairingId, key, profile, brokerPort: port, pairedAt: now(), label: provenLabel };
      await call(chrome.storage.local, 'set', { [PAIRING_KEY]: next });
      pairing = next; needsRepair = false; repairHint = null; cachedHex = null;
      markVerified();
      // Storage must finish before the worker attempts authentication.
      await notifyWorker();
      return pairing;
    },
    // A port change is a revalidation: the new port must prove K (signed status) before it is saved.
    async setPort(port) {
      port = brokerPort(port);
      if (!pairing) throw new Error('Pair Sidecar first.');
      if (port !== pairing.brokerPort) await jsonCall('/v1/status', { port, probe: true });
      const next = { ...pairing, brokerPort: port };
      await call(chrome.storage.local, 'set', { [PAIRING_KEY]: next });
      pairing = next;
      markVerified();
      await notifyWorker();
    },
    async unpair() {
      await call(chrome.storage.local, 'remove', PAIRING_KEY);
      pairing = null; needsRepair = false; repairHint = null; trust = 'unknown'; busy = false; cachedHex = cachedKey = cachedChatKey = null;
      await notifyWorker();
    },
    // Signed probe; allowed even when untrusted (it is how Refresh connection revalidates).
    async status() { return jsonCall('/v1/status'); },
    // null when the worker does not answer (e.g. panel opened as a tab); /v1/status still reports.
    async connection() { return call(chrome.runtime, 'sendMessage', { type: 'sidecar:status' }).catch(() => null); },
    // RR2-01/R2-07: a fresh signed status probe immediately before every post (no cached proof), and the body
    // itself is ciphertext under K (T2), so a listener that takes the port in between still learns nothing.
    async chat(body, signal, onEvent) {
      refuseUntrusted();
      await jsonCall('/v1/status', { signal });
      let sent;
      try { sent = await signedFetch('/v1/chat', { body, signal, accept: 'text/event-stream', encrypt: true }); }
      catch (error) { noteFailure(error); throw error; }
      if (!sent.response.ok) {
        try { await verifiedBody(sent); } catch (error) { noteFailure(error); throw error; }
        throw statusError(sent.response);
      }
      // First event must be `meta` with proof = HMAC(K, sse|n); otherwise the stream is discarded.
      const expected = await hmacHex(sent.key, sseMessage(sent.n));
      let proven = false;
      try {
        await readSSE(sent.response.body, event => {
          if (proven) { onEvent(event); return; }
          const proof = event?.data?.proof;
          if (event?.event !== 'meta' || !constantTimeEqual(typeof proof === 'string' ? proof : '', expected)) throw untrustedError(sent.port);
          proven = true;
          const { proof: _proof, ...meta } = event.data;
          onEvent({ event: 'meta', data: meta });
        });
      } catch (error) {
        if (!proven && !signal?.aborted) { markUntrusted(); throw isUntrustedBroker(error) ? error : untrustedError(sent.port); }
        throw error;
      }
    },
    // Stop carries no chat content; its response is signed like every other.
    async stop(conversationId) {
      refuseUntrusted();
      await jsonCall('/v1/chat/stop', { body: { conversationId } });
    }
  };
}
