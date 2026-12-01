// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const { workerFixture, restartWorker } = require('./fixtures/fake-chrome')
const R = 'https://www.reddit.com'
const effects = f => JSON.stringify({ tabs: [...f.tabs.values()], windows: [...f.windows.values()], log: { ...f.log, executeScript: f.log.executeScript.filter(d => !d.target.allFrames) } })
test('R11 pre-dispatch diagnostic survives the extension wire mapper', async () => {
  const { brokerError } = await import('../src/broker-client.js')
  assert.equal(brokerError({ code: 'LOCAL_ACTION_NOT_DISPATCHED' }).code, 'not_dispatched')
})
async function fixture() {
  const f = await workerFixture({ links: ['moderation'], mayUseMyTabs: true })
  const ws = f.context.getAgentWorkspace()
  const a = (await ws.openTab('moderation', R + '/a')).tab
  const b = (await ws.openTab('moderation', R + '/b')).tab
  return { f, a, b }
}
for (const lookup of ['error', 'hung', 'gone']) test(`R11 restored marker lookup ${lookup}`, async () => {
  const { f, a, b } = await fixture()
  f.chrome.tabs.remove = () => new Promise(() => {})
  await assert.rejects(f.run('chrome.tabs.close', { tabId: b.id }, { caller: 'chat', deadlineMs: Date.now() + 700 }), { code: 'LOCAL_ACTION_CLOSE_NOT_COMPLETED' })
  const g = await restartWorker(f)
  const get = g.chrome.tabs.get
  if (lookup === 'gone') g.tabs.delete(b.id)
  else g.chrome.tabs.get = (id, ...args) => {
    if (id !== b.id) return get(id, ...args)
    if (lookup === 'hung') return new Promise(() => {})
    const cb = args.at(-1)
    if (typeof cb !== 'function') return Promise.reject(new Error('Transient Chrome read failure'))
    g.chrome.runtime.lastError = { message: 'Transient Chrome read failure' }; cb(); g.chrome.runtime.lastError = null
  }
  const before = effects(g), stored = JSON.stringify(g.session.sidecarUnresolvedVisibility)
  if (lookup === 'gone') {
    await g.run('chrome.tabs.activate', { tabId: a.id })
    assert.equal(g.session.sidecarUnresolvedVisibility.effects.length, 0)
  } else {
    await assert.rejects(g.run('chrome.tabs.activate', { tabId: a.id }), { code: 'LOCAL_ACTION_WINDOW_SETTLING' })
    assert.equal(effects(g), before)
    assert.equal(JSON.stringify(g.session.sidecarUnresolvedVisibility), stored)
    // A second admission checks that the in-memory fence also remains.
    await assert.rejects(g.run('chrome.tabs.activate', { tabId: a.id }), { code: 'LOCAL_ACTION_WINDOW_SETTLING' })
    assert.equal(effects(g), before)
    assert.equal(JSON.stringify(g.session.sidecarUnresolvedVisibility), stored)
  }
})
for (const storage of ['error', 'hung']) test(`R11 marker ${storage} before remove has distinct diagnostic and zero effects`, async () => {
  const { f, b } = await fixture()
  await f.run('chrome.tabs.list')
  f.chrome.storage.session.set = async () => { if (storage === 'error') throw new Error('storage failed'); return new Promise(() => {}) }
  const before = effects(f)
  const error = await f.run('chrome.tabs.close', { tabId: b.id }, { caller: 'chat', deadlineMs: Date.now() + 700 }).catch(e => e)
  assert.equal(error.code, 'LOCAL_ACTION_NOT_DISPATCHED')
  assert.match(error.message, /nothing was closed/i)
  assert.equal(effects(f), before)
})
test('R11 own-window cron close focus per-read sweep leaves at most final read/effect gap', async () => {
  let positions = 0, vulnerable = 0
  for (let at = 1; at <= 120; at++) {
    const { f, a, b } = await fixture()
    await f.chrome.tabs.remove(b.id)
    let calls = 0, injected = false
    for (const [api, method] of [[f.chrome.tabs, 'get'], [f.chrome.tabs, 'query'], [f.chrome.windows, 'get'], [f.chrome.windows, 'getAll'], [f.chrome.windows, 'getLastFocused']]) {
      const original = api[method]
      api[method] = (...args) => {
        const inject = ++calls === at
        const after = value => { if (inject) { injected = true; for (const win of f.windows.values()) win.focused = win.id === a.windowId }; return value }
        if (typeof args.at(-1) === 'function') { const cb = args.pop(); return original(...args, value => cb(after(value))) }
        return original(...args).then(after)
      }
    }
    const remove = f.chrome.tabs.remove
    let removed = false
    f.chrome.tabs.remove = id => { if (f.windows.get(a.windowId)?.focused) vulnerable++; removed = true; return remove(id) }
    const before = JSON.stringify([...f.tabs.values()])
    await f.run('chrome.tabs.close', { tabId: a.id }, { caller: 'cron' }).catch(() => {})
    if (!removed) assert.equal(JSON.stringify([...f.tabs.values()]), before)
    if (injected) positions++
    if (at > calls) break
  }
  assert.ok(positions > 0)
  // R13's final activation check adds a distinct Chrome observation after
  // topology. Bound/report both non-atomic gaps; activation must remain last.
  assert.ok(vulnerable <= 2, `${vulnerable} vulnerable positions of ${positions}`)
})
