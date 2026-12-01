// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Shared protocol 3 test identity and the genuine broker side of the A2 handshake, computed
// independently with node:crypto (docs/SECURITY-DECISIONS-R1.md A1/A2).
const assert = require('node:assert/strict')
const crypto = require('node:crypto')

const tick = () => new Promise(resolve => setImmediate(resolve))
// WebCrypto settles on the thread pool: spin the event loop until the frame shows up.
async function until(predicate, label) {
  for (let i = 0; i < 2000; i++) { if (predicate()) return; await tick() }
  throw new Error(`timed out waiting for ${label}`)
}
const deriveK = token => crypto.createHmac('sha256', token).update('sidecar-chrome/k1').digest()
const hmac = (key, msg) => crypto.createHmac('sha256', key).update(msg).digest('hex')
const nonce = () => crypto.randomBytes(32).toString('base64url')
const TOKEN = 'TEST-PAIRING-SECRET-abcdefghijklmnopqrstuvw'
const K = deriveK(TOKEN)
const PAIRING_ID = 'AAECAwQFBgcICQoLDA0ODw'
// A stored protocol 3 pairing (chrome.storage.local sidecarPairing): pairing id + hex K, never T.
function pairingRecord({ token = TOKEN, pairing = PAIRING_ID, brokerPort = 8670, profile = 'main', pairedAt = 1, label = 'Chrome' } = {}) {
  return { pairing, key: deriveK(token).toString('hex'), brokerPort, profile, pairedAt, label }
}
async function handshake(socket, { key = K, port = '8670', ready = { type: 'ready', protocol: 3, plugin: '1.0', profile: 'main', label: 'Chrome', links: ['main'] } } = {}) {
  if (socket.readyState !== 1) socket.open()
  await until(() => socket.sent.length >= 1, 'hello frame')
  const hello = socket.sent[0]
  assert.equal(hello.type, 'hello')
  const ns = nonce()
  const challenge = { type: 'challenge', ns, proof: hmac(key, `srv|${hello.nc}|${ns}|${port}`) }
  socket.receive(challenge)
  await until(() => socket.sent.length >= 2, 'auth frame')
  assert.deepEqual(socket.sent[1], { type: 'auth', proof: hmac(key, `cli|${ns}|${hello.nc}|${port}`) })
  if (ready) socket.receive(ready)
  return { hello, challenge }
}
module.exports = { tick, until, deriveK, hmac, nonce, TOKEN, K, PAIRING_ID, pairingRecord, handshake }
