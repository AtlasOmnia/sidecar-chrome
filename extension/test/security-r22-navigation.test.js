// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R22: unattended reads of the agent's own, never-user-touched workspace tabs after its
// own create/navigate on real sites. Models the real Chrome 156 sequence observed on
// x.com and www.reddit.com: tabs.create/update return while loading; during loading the
// all-frame probe reaches only an initial document without a result; reddit then has a
// document-tree child (recaptcha, with its own about:blank child) and a child iframe in a
// shadow tree (devvit webview), which window.frames does not list.
const test = require('node:test'), assert = require('node:assert/strict'), vm = require('node:vm')
const { workerFixture, restartWorker } = require('./fixtures/fake-chrome')

const GRANTS = ['https://x.com', 'https://*.reddit.com']
const X = 'https://x.com/AtlasOmnia', REDDIT = 'https://www.reddit.com/r/hermesagent/'
const tick = (ms = 0) => new Promise(resolve => setTimeout(resolve, ms))

// One frame = one isolated-world context. shadowOf: id of the frame whose shadow tree holds it.
function buildFrames(specs) {
  const frames = specs.map(spec => {
    const win = { location: { href: spec.url || 'about:blank' }, name: '', innerWidth: 800, innerHeight: 600, frames: [] }
    const dom = { title: spec.url || '', elements: [], querySelectorAll(selector) { assert.equal(selector, '*'); return this.elements } }
    const context = vm.createContext({ window: win, document: dom, navigator: { userActivation: { hasBeenActive: spec.active === true } } })
    win.top = win; win.parent = win
    return { ...spec, win, dom, context }
  })
  for (const frame of frames) {
    const parent = frames.find(item => item.id === frame.parent)
    if (!parent) continue
    frame.win.parent = parent.win; frame.win.top = frames[0].win
    if (frame.shadow) {
      // <div> host with a (closed) shadow root holding <iframe>; contentWindow is the child.
      const iframe = { tagName: 'IFRAME', contentWindow: frame.win }
      parent.dom.elements.push({ tagName: 'DIV', shadowRoot: { querySelectorAll: () => [iframe] } })
    } else {
      parent.win.frames.push(frame.win)
      parent.dom.elements.push({ tagName: 'IFRAME', contentWindow: frame.win })
    }
  }
  return frames
}
const xPage = n => buildFrames([{ id: 0, doc: `x-top-${n}`, url: X }])
const redditPage = (n, extra = {}) => buildFrames([
  { id: 0, doc: `reddit-top-${n}`, url: REDDIT },
  { id: 5, doc: `devvit-${n}`, parent: 0, shadow: true, url: 'https://community-home.devvit.net/public/home.html', active: extra.shadowActive },
  { id: 8, doc: `recaptcha-${n}`, parent: 0, url: 'https://www.google.com/recaptcha/enterprise/anchor' },
  { id: 10, doc: `recaptcha-blank-${n}`, parent: 8 },
  { id: 9, doc: `blank-${n}`, parent: 0 }
])

async function scene({ loadMs = 300, omit = null, mutate = null } = {}) {
  let f
  const pages = new Map() // tabId -> { loading, frames }
  const complete = (tabId, frames) => {
    pages.set(tabId, { loading: false, frames })
    const tab = f.tabs.get(tabId)
    if (!tab) return
    tab.status = 'complete'
    f.hooks.updated?.(tabId, { status: 'complete' }, { ...tab })
  }
  const startLoad = (tabId, next, ms = loadMs) => {
    pages.set(tabId, { loading: true, frames: null })
    const tab = f.tabs.get(tabId)
    if (tab) tab.status = 'loading'
    f.hooks.updated?.(tabId, { status: 'loading' }, { ...tab })
    if (ms !== null) setTimeout(() => complete(tabId, next()), ms)
  }
  const controls = { pages, complete, startLoad, nextLoad: null, holdLoad: false }
  f = await workerFixture({ grants: GRANTS, unattendedOnly: true, before: fixture => {
    fixture.chrome.tabs.onUpdated = { addListener: fn => { fixture.hooks.updated = fn } }
    const execute = fixture.chrome.scripting.executeScript
    fixture.chrome.scripting.executeScript = (details, cb) => {
      const page = pages.get(details.target.tabId)
      if (!details.target.allFrames || !page) return execute(details, cb)
      fixture.log.executeScript.push(details)
      // Real Chrome during loading: the initial document answers without a result.
      if (page.loading) return cb([{ frameId: 0, documentId: `initial-${details.target.tabId}` }])
      let frames = page.frames
      const faulty = frames[0].url === REDDIT // Fault models apply to the reddit document only.
      if (omit && faulty) frames = frames.filter(frame => !omit(frame))
      const results = frames.map(frame => ({ frameId: frame.id, documentId: frame.doc,
        result: vm.runInContext(`(${details.func.toString()})(...${JSON.stringify(details.args || [])})`, frame.context) }))
      cb(mutate && faulty ? mutate(results) : results)
    }
    for (const [area, name] of [[fixture.chrome.windows, 'create'], [fixture.chrome.tabs, 'create'], [fixture.chrome.tabs, 'update']]) {
      const original = area[name]
      area[name] = (...args) => {
        const cb = typeof args.at(-1) === 'function' ? args.pop() : null
        const url = name === 'update' ? args[1]?.url : args[0]?.url
        const promise = original(...args).then(value => {
          const tab = value?.tabs?.[0] || value
          if (url && tab?.id !== undefined && (name !== 'update' || url)) {
            const next = controls.nextLoad || (url.startsWith('https://www.reddit.com') ? () => redditPage(tab.id) : () => xPage(tab.id))
            controls.nextLoad = null
            startLoad(tab.id, next, controls.holdLoad ? null : loadMs)
            tab.status = 'loading'
          }
          return value
        })
        if (!cb) return promise
        promise.then(cb)
      }
    }
  } })
  return Object.assign(controls, { get f() { return f }, restart: async () => { f = await restartWorker(f) } })
}
const contentSends = s => s.f.log.sent.filter(item => item.message.type === 'hermes-command').length
const tabOf = result => (result.tab || result).id
async function readsOk(s, tabId) {
  for (const [tool, args] of [['chrome.dom.snapshot', { tabId }], ['chrome.accessibility.snapshot', { tabId }], ['chrome.frames.list', { tabId }]]) {
    const result = await s.f.run(tool, args).catch(error => error)
    assert.equal(result.code, undefined, `${tool}: ${result.code} ${result.message}`)
  }
  const list = await s.f.run('chrome.tabs.list', { includeDetails: true })
  assert.ok(list.tabs.some(tab => tab.id === tabId), 'tabs.list includes the agent tab')
  assert.ok(!(list.notes || []).some(note => note.tabId === tabId), 'tabs.list has no tab_unverifiable note')
}
async function refuses(s, tabId, codes = ['LOCAL_ACTION_TAB_UNVERIFIABLE']) {
  const before = contentSends(s)
  for (const tool of ['chrome.dom.snapshot', 'chrome.accessibility.snapshot']) {
    const result = await s.f.run(tool, { tabId }, { deadlineMs: Date.now() + 3000 }).catch(error => error)
    assert.ok(codes.includes(result.code), `${tool} refused with ${result.code}`)
  }
  assert.equal(contentSends(s), before, 'no page-content request before checks')
}

test('R22 real sequence: create x.com, read while loading, navigate reddit (shadow-tree iframe), read, navigate back, restart', async () => {
  const s = await scene()
  const created = await s.f.run('chrome.tabs.create', { url: X })
  const tabId = tabOf(created)
  // Immediately, while still loading (live run 2): waits for completion, then reads.
  await readsOk(s, tabId)
  const nav = await s.f.run('chrome.navigate', { tabId, url: REDDIT })
  assert.equal(nav.code, undefined)
  // Immediately after its own navigation (live run 1), then again after load complete.
  await readsOk(s, tabId)
  await tick(50); await readsOk(s, tabId)
  const back = await s.f.run('chrome.navigate', { tabId, url: X })
  assert.equal(back.code, undefined)
  await readsOk(s, tabId)
  // Back to reddit, then a worker restart: the refreshed shadow-inclusive record restores.
  await s.f.run('chrome.navigate', { tabId, url: REDDIT })
  await readsOk(s, tabId); await tick(50)
  await s.restart()
  await readsOk(s, tabId)
})

test('R22 a read during a long load refuses retryably within its deadline and never poisons the tab', async () => {
  const s = await scene()
  s.holdLoad = true
  const tabId = tabOf(await s.f.run('chrome.tabs.create', { url: X }))
  const started = Date.now()
  await refuses(s, tabId)
  assert.ok(Date.now() - started < 6000, 'bounded by the command deadline')
  s.complete(tabId, xPage(tabId)); await tick(20)
  await readsOk(s, tabId)
  // Navigation that is still loading when read: same bounded refusal, then recovery.
  await s.f.run('chrome.navigate', { tabId, url: REDDIT })
  await refuses(s, tabId)
  s.complete(tabId, redditPage(tabId)); await tick(20)
  await readsOk(s, tabId)
})

test('R22 redirects and document replacement during load stay readable', async () => {
  const s = await scene()
  const tabId = tabOf(await s.f.run('chrome.tabs.create', { url: X }))
  await readsOk(s, tabId)
  // reddit's js_challenge: two completed documents in sequence (redirect replaces the top).
  s.nextLoad = () => redditPage(`${tabId}-challenge`)
  await s.f.run('chrome.navigate', { tabId, url: REDDIT })
  await tick(350)
  s.startLoad(tabId, () => redditPage(`${tabId}-solved`))
  await readsOk(s, tabId)
  // An in-place child replacement (new about:blank child document) while the worker lives.
  s.pages.get(tabId).frames = redditPage(`${tabId}-child`).map(frame => frame.id === 0 ? { ...frame, doc: `reddit-top-${tabId}-solved` } : frame)
  await readsOk(s, tabId)
})

test('R22 concurrent cron sessions of one profile do not poison each other', async () => {
  const s = await scene()
  const [a, b] = await Promise.all([
    s.f.run('chrome.tabs.create', { url: X }, { session: 'run-1' }),
    s.f.run('chrome.tabs.create', { url: X }, { session: 'run-2' })
  ])
  const [ta, tb] = [tabOf(a), tabOf(b)]
  const reads = await Promise.all([
    s.f.run('chrome.dom.snapshot', { tabId: ta }, { session: 'run-1' }).catch(e => e),
    s.f.run('chrome.dom.snapshot', { tabId: tb }, { session: 'run-2' }).catch(e => e),
    s.f.run('chrome.tabs.list', { includeDetails: true }, { session: 'run-2' }).catch(e => e)
  ])
  assert.ok(reads.every(result => result.code === undefined), JSON.stringify(reads.map(r => r.code)))
  await Promise.all([s.f.run('chrome.navigate', { tabId: ta, url: REDDIT }, { session: 'run-1' }), s.f.run('chrome.dom.snapshot', { tabId: tb }, { session: 'run-2' })])
  await Promise.all([readsOk(s, ta), readsOk(s, tb)])
  const list = await s.f.run('chrome.tabs.list', { includeDetails: true }, { session: 'run-2' })
  assert.deepEqual((list.notes || []).filter(note => [ta, tb].includes(note.tabId)), [])
})

// Security controls: each still refuses, with zero content requests.
test('R22 control: user activation inside the shadow-tree frame refuses as user-used', async () => {
  const s = await scene()
  s.nextLoad = null
  const tabId = tabOf(await s.f.run('chrome.tabs.create', { url: X }))
  await tick(350) // Controls start from a completed page.
  await readsOk(s, tabId)
  s.nextLoad = () => redditPage(tabId, { shadowActive: true })
  await s.f.run('chrome.navigate', { tabId, url: REDDIT })
  await tick(350)
  await refuses(s, tabId, ['LOCAL_ACTION_USER_USED_TAB'])
  s.pages.get(tabId).frames = redditPage(`${tabId}-later`) // used stays latched
  await refuses(s, tabId, ['LOCAL_ACTION_USER_USED_TAB'])
})

for (const [name, options] of [
  ['shadow-tree frame omitted from the probe', { omit: frame => frame.id === 5 }],
  ['unaccounted frame claims a shadow-tree position', { mutate: results => results.map(r => r.frameId === 0 && r.result ? { ...r, result: { ...r.result, shadow: 0 } } : r) }],
  ['shadow-tree frame count understated by one', { mutate: results => results.map(r => r.frameId === 0 && r.result ? { ...r, result: { ...r.result, shadow: 2 } } : r) }],
  ['malformed shadow count', { mutate: results => results.map(r => r.frameId === 0 && r.result ? { ...r, result: { ...r.result, shadow: -1 } } : r) }]
]) test('R22 control: ' + name + ' stays unverifiable', async () => {
  const s = await scene({ ...options })
  const tabId = tabOf(await s.f.run('chrome.tabs.create', { url: X }))
  await tick(350) // Controls start from a completed page.
  await readsOk(s, tabId)
  await s.f.run('chrome.navigate', { tabId, url: REDDIT })
  await tick(350)
  await refuses(s, tabId)
})

test('R22 control: ambiguous shadow siblings with a nested child stay unverifiable', async () => {
  const s = await scene()
  const tabId = tabOf(await s.f.run('chrome.tabs.create', { url: X }))
  await tick(350) // Controls start from a completed page.
  await readsOk(s, tabId)
  s.nextLoad = () => buildFrames([{ id: 0, doc: 'top', url: REDDIT }, { id: 2, doc: 's1', parent: 0, shadow: true }, { id: 3, doc: 's2', parent: 0, shadow: true }, { id: 4, doc: 'nested', parent: 3 }])
  await s.f.run('chrome.navigate', { tabId, url: REDDIT })
  await tick(350)
  await refuses(s, tabId)
})

test('R22 control: unknown provenance after restart (frames changed while unobserved) still refuses after the load wait', async () => {
  const s = await scene()
  const tabId = tabOf(await s.f.run('chrome.tabs.create', { url: X }))
  await tick(350) // Controls start from a completed page.
  await s.f.run('chrome.navigate', { tabId, url: REDDIT }); await tick(350)
  await readsOk(s, tabId)
  await s.restart()
  s.pages.get(tabId).frames = redditPage(`${tabId}-unobserved`)
  await refuses(s, tabId)
})

test('R22 control: user tabs and ungranted origins still refuse', async () => {
  const s = await scene()
  const user = await s.f.run('chrome.dom.snapshot', { tabId: s.f.userTab.id }).catch(e => e)
  assert.ok(user.code, 'user tab refused')
  const tabId = tabOf(await s.f.run('chrome.tabs.create', { url: X }))
  await tick(350) // Controls start from a completed page.
  await readsOk(s, tabId)
  const away = await s.f.run('chrome.navigate', { tabId, url: 'https://ungranted.example/' }).catch(e => e)
  assert.ok(away.code, 'navigation to an ungranted origin refused')
  const before = contentSends(s)
  const created = await s.f.run('chrome.tabs.create', { url: 'https://ungranted.example/' }).catch(e => e)
  assert.ok(created.code, 'creating an ungranted tab refused')
  assert.equal(contentSends(s), before)
})
