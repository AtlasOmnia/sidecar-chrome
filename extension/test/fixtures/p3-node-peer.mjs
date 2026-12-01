// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// The REAL extension protocol-3 code (src/broker-client.js = the worker's socket, sidepanel/broker.mjs =
// the panel's pairing and signed HTTP) running under Node 22+ against a real broker. Driven one JSON
// line at a time over stdin/stdout by plugins/atlas-sidecar-chrome/tests/test_protocol3_node.py.
// Only Chrome itself is faked: storage, runtime id, and the Origin header Chrome adds (on POST and on
// the WebSocket upgrade, never on an extension page's GET).
import readline from 'node:readline'
import { createBrokerClient, PAIRING_KEY } from '../../src/broker-client.js'
import { createBroker, isUntrustedBroker } from '../../sidepanel/broker.mjs'

const EXTENSION_ID = process.env.SIDECAR_EXTENSION_ID
const ORIGIN = `chrome-extension://${EXTENSION_ID}`
const store = {}
const wire = []          // every frame the worker sent: { port, frame }
const answer = { links: [], link: true, result: null }
const out = value => process.stdout.write(JSON.stringify(value) + '\n')
const done = (cb, value) => { if (typeof cb === 'function') { cb(value); return undefined } return Promise.resolve(value) }
const pick = keys => Object.fromEntries([].concat(keys).filter(key => key in store).map(key => [key, structuredClone(store[key])]))
const chrome = {
  runtime: { id: EXTENSION_ID, lastError: null, sendMessage: (_message, cb) => done(cb, undefined) },
  storage: { local: {
    get: (keys, cb) => done(cb, pick(keys)),
    set: (value, cb) => { Object.assign(store, structuredClone(value)); return done(cb) },
    remove: (keys, cb) => { for (const key of [].concat(keys)) delete store[key]; return done(cb) }
  } },
  alarms: { create: async () => {} }
}
const chromeFetch = (url, init = {}) => fetch(url, { ...init, headers: { ...init.headers, ...(init.method === 'POST' ? { Origin: ORIGIN } : {}) } })
class ChromeSocket extends WebSocket {
  constructor(url) { super(url, { headers: { Origin: ORIGIN } }); this.brokerPort = Number(new URL(url).port) }
  send(text) { wire.push({ port: this.brokerPort, frame: JSON.parse(text) }); super.send(text) }
}
const panel = createBroker({ chrome, fetch: chromeFetch })
const client = createBrokerClient({ chrome, WebSocket: ChromeSocket,
  dispatch: async message => {
    out({ event: 'command', message })
    if (answer.result) throw Object.assign(new Error(answer.result.message), { code: answer.result.code })
    return { tabs: [{ id: 1, url: 'https://example.test/' }], tool: message.tool }
  },
  getLinks: () => answer.links,
  onLinkRequest: (request, reply) => {
    out({ event: 'link_request', request })
    if (answer.link) answer.links = [...new Set([...answer.links, request.profile])]
    reply(answer.link)
  } })
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
async function settled(states, ms = 8000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(25)) if (states.includes(client.status().state)) break
  return client.status()
}
const failure = error => ({ name: error?.name, message: error?.message, status: error?.status, untrusted: isUntrustedBroker(error) })
const ops = {
  async pair({ code, port, label }) {
    const pairing = await panel.pair(code, port, { label })
    return { pairing, stored: store[PAIRING_KEY] }
  },
  async start() { await client.start(); return settled(['connected', 'untrusted', 'offline', 'unpaired']) },
  async refresh() { await client.refresh(); return settled(['connected', 'untrusted', 'offline', 'unpaired']) },
  async waitState({ states, ms }) { return settled(states, ms) },
  status: async () => client.status(),
  load: async () => panel.load(),
  panelStatus: async () => panel.status(),
  async chat({ body }) {
    const events = []
    await panel.chat(body, undefined, event => events.push(event))
    return events
  },
  async setLinks({ links }) { answer.links = links; return client.sendLinks() },
  async answer(value) { Object.assign(answer, value); return true },
  async setPort({ port }) { store[PAIRING_KEY] = { ...store[PAIRING_KEY], brokerPort: port }; await panel.load(); return true },
  probePort: async ({ port }) => panel.setPort(port),
  wire: async () => wire,
  stored: async () => store
}
const lines = readline.createInterface({ input: process.stdin })
lines.on('line', async line => {
  const { id, op, args } = JSON.parse(line)
  if (op === 'exit') { client.stop(); out({ id, ok: true, value: true }); process.exit(0) }
  try { out({ id, ok: true, value: (await ops[op](args || {})) ?? null }) } catch (error) { out({ id, ok: false, error: failure(error) }) }
})
out({ event: 'ready' })
