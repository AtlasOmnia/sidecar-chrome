// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// The REAL extension worker (background.js with its real local gate, data-flow guard, tool classes and
// src/broker-client.js) plus the panel's pairing code (sidepanel/broker.mjs), under Node 22+, against a
// real Python broker. Driven one JSON line at a time by
// plugins/atlas-sidecar-chrome/tests/test_protocol3_node.py (R2 G3: read sets travel as `flow` in result
// frames and come back as `reads` in command frames, across a worker restart).
// Faked: Chrome APIs (test/fixtures/fake-chrome.js: tabs, scripting, storage, ...) and the Origin
// header Chrome adds. `restart` drops the worker realm like an MV3 service-worker stop; with
// `clearSession` it also empties chrome.storage.session (the extension's own read-set copy).
import fs from 'node:fs'
import path from 'node:path'
import vm from 'node:vm'
import readline from 'node:readline'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import { createBrokerClient } from '../../src/broker-client.js'
import { createBroker } from '../../sidepanel/broker.mjs'

const require = createRequire(import.meta.url)
const { fakeChrome } = require('./fake-chrome.js')
const backgroundImports = require('./background-imports.js')
const ext = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const EXTENSION_ID = process.env.SIDECAR_EXTENSION_ID
const ORIGIN = `chrome-extension://${EXTENSION_ID}`
const PANEL = { id: EXTENSION_ID, url: `${ORIGIN}/sidepanel/sidepanel.html` }
const out = value => process.stdout.write(JSON.stringify(value) + '\n')

const f = fakeChrome({ setAccessLevel: async () => {} })
f.chrome.runtime.id = EXTENSION_ID
f.chrome.runtime.getURL = p => `${ORIGIN}/${p}`
f.addWindow({ focused: true })
const tabs = {
  mail: f.addTab({ windowId: 1, url: 'https://mail.example/inbox', active: true, title: 'Inbox' }),
  other: f.addTab({ windowId: 1, url: 'https://evil.example/post', title: 'Post' })
}
const wire = []
const chromeFetch = (url, init = {}) => fetch(url, { ...init, headers: { ...init.headers, ...(init.method === 'POST' ? { Origin: ORIGIN } : {}) } })
class ChromeSocket extends WebSocket {
  constructor(url) { super(url, { headers: { Origin: ORIGIN } }) }
  send(text) { wire.push(JSON.parse(text)); super.send(text) }
}
// The panel uses callback-style Chrome calls; it shares the worker's storage like the real extension.
const local = f.chrome.storage.local
const panelChrome = { runtime: { id: EXTENSION_ID, lastError: null, sendMessage: (_message, cb) => cb(undefined) },
  storage: { local: { get: (keys, cb) => { local.get(keys).then(cb) }, set: (value, cb) => { local.set(value).then(() => cb()) }, remove: (keys, cb) => { local.remove(keys).then(() => cb()) } } } }
const panel = createBroker({ chrome: panelChrome, fetch: chromeFetch })
let worker = null
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

async function startWorker() {
  const context = vm.createContext({ ...(await backgroundImports()), chrome: f.chrome, URL, console, setTimeout, clearTimeout, setInterval, clearInterval, crypto: globalThis.crypto,
    createBrokerClient: options => createBrokerClient({ ...options, WebSocket: ChromeSocket }),
    __HERMES_SKIP_AUTO_INITIALIZE__: true })
  vm.runInContext(fs.readFileSync(path.join(ext, 'background.js'), 'utf8').replace(/^import .*$/mg, ''), context)
  await context.initialize()
  worker = context
  for (const end = Date.now() + 8000; Date.now() < end; await sleep(25)) if (context.getBrokerClient().status().state === 'connected') break
  return context.getBrokerClient().status()
}
const gate = () => worker.getLocalActionGate()
const ops = {
  async pair({ code, port, label }) { const pairing = await panel.pair(code, port, { label }); return { pairing, storedKeys: Object.keys(f.stored.sidecarPairing || {}).sort() } },
  start: startWorker,
  async restart({ clearSession }) {
    worker?.getBrokerClient().stop()
    worker = null
    if (clearSession) for (const key of Object.keys(f.session)) delete f.session[key]
    return startWorker()
  },
  tabs: async () => ({ mail: tabs.mail.id, other: tabs.other.id }),
  async pending({ count = 1, ms = 8000 }) {
    for (const end = Date.now() + ms; Date.now() < end && gate().view().pending.length < count; await sleep(25));
    return gate().view().pending.map(card => ({ id: card.id, tool: card.commandId ?? card.tool, dataFlow: card.dataFlow ?? null, text: JSON.stringify(card) }))
  },
  async decide({ id, decision }) { await gate().decide(id, decision, PANEL); return true },
  // Effects that reached a page or Chrome: content-script commands and tab URL changes.
  effects: async () => ({ pageCommands: f.log.sent.filter(s => s.message?.type === 'hermes-command').map(s => ({ tabId: s.tabId, command: s.message.commandId })),
    urlUpdates: f.log.tabsUpdate.filter(u => u.props.url).map(u => ({ id: u.id, url: u.props.url })) }),
  sessionKeys: async () => Object.keys(f.session),
  wire: async () => wire
}
const lines = readline.createInterface({ input: process.stdin })
lines.on('line', async line => {
  const { id, op, args } = JSON.parse(line)
  if (op === 'exit') { worker?.getBrokerClient().stop(); out({ id, ok: true, value: true }); process.exit(0) }
  try { out({ id, ok: true, value: (await ops[op](args || {})) ?? null }) } catch (error) { out({ id, ok: false, error: { name: error?.name, code: error?.code, message: error?.message } }) }
})
out({ event: 'ready' })
