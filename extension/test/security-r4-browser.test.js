// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Security round 4, extension (docs/SECURITY-DECISIONS-R4.md, Extension X1-X6):
// X1 (R4-02) workspace cap eviction never closes a visible tab; planned evictions are flow destinations, shown on
//    the card, and run only after authorization and the TARGET_CHANGED check.
// X2 (R4-03) visibility bookkeeping binds topology (window ids, active tab id + URL per affected window, the
//    target's window id + index, the close candidate set), recomputed right before the Chrome call.
// X3 (F4-02) closing any tab is a write to the closed tab's origin (plus the visibility write when it was visible).
// X4 (R3-08) caller values other than exactly "chat", "panel", "cli" are cron.
// X5 (R3-11) multi-tenant wildcard grants need a second trusted confirmation.
// X6 (R2-14) the paste card says the pasted value becomes readable to the page and to later reads.
// Every prompt or refusal also asserts zero Chrome side effects.
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { workerFixture, fakeChrome, PANEL } = require('./fixtures/fake-chrome')
const ext = path.resolve(__dirname, '..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
const tick = () => new Promise(resolve => setImmediate(resolve))
async function untilPending(f, count = 1, label = '') {
  for (let i = 0; i < 200 && f.gate.view().pending.length < count; i++) await tick()
  assert.equal(f.gate.view().pending.length, count, `approval card shown ${label}`)
  return f.gate.view().pending.at(-1)
}
const commands = (f, tool) => f.log.sent.filter(s => s.message.type === 'hermes-command' && (!tool || s.message.commandId === tool))
const chat = { caller: 'chat' }
const MAIL = 'https://mail.example', EVIL = 'https://evil.example', REDDIT = 'https://www.reddit.com'
// Every Chrome call that changes tabs, windows, focus or pages.
const effects = f => ({ updates: f.log.tabsUpdate.length, focus: f.log.windowsUpdate.length, created: f.log.tabsCreate.length + f.log.windowsCreate.length,
  removed: f.log.tabsRemove.length, captured: f.log.captured.length, sent: commands(f).length })
async function assertAsksWithoutEffect(f, tool, args, extra = chat) {
  const before = effects(f)
  let failure = null
  const run = f.run(tool, args, extra); run.catch(error => { failure = error })
  const card = await untilPending(f, 1, `${tool} ${failure ? `(${failure.code}: ${failure.message})` : ''}`)
  assert.ok(card.dataFlow, `${tool}: the card names the data flow`)
  assert.deepEqual(effects(f), before, `${tool}: nothing changed while waiting`)
  await f.gate.decide(card.id, 'deny', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_DENIED' })
  assert.deepEqual(effects(f), before, `${tool}: denied, nothing changed`)
  return card
}
// Approve a waiting card after `change` and expect LOCAL_ACTION_TARGET_CHANGED with no Chrome effect at all.
async function assertChangedOnApprove(f, run, change, label) {
  const card = await untilPending(f, 1, label)
  change()
  const before = effects(f)
  await f.gate.decide(card.id, 'approve', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_TARGET_CHANGED' }, label)
  assert.deepEqual(effects(f), before, `${label}: zero Chrome mutations`)
  return card
}

// The reviewer's R4-02 layout: five tracked agent tabs in the agent window; the oldest (the visible one there) is the
// attacker's page, the four others are background tabs on the same attacker origin.
async function fiveAgentTabs(f, url = `${EVIL}/agent`) {
  const workspace = f.context.getAgentWorkspace()
  const ids = []
  for (let i = 0; i < 5; i++) ids.push((await workspace.openTab('moderation', `${url}/${i}`)).tab.id)
  for (const [index, id] of ids.entries()) f.tabs.get(id).index = index
  assert.equal(f.tabs.get(ids[0]).active, true, 'the oldest agent tab is the visible one in the agent window')
  return ids
}

// ---------- X1 (R4-02): cap eviction ----------
test('X1/R13 unit: only visible candidates fail closed without exceeding cap', async () => {
  const { createAgentWorkspace } = await load('src/agent-workspace.mjs')
  const f = fakeChrome(); f.addWindow({ focused: true }); f.addTab({ windowId: 1, url: `${MAIL}/inbox`, active: true })
  const ws = createAgentWorkspace({ chrome: f.chrome, placement: () => 'window', cap: 1 })
  const first = await ws.openTab('moderation', `${EVIL}/a`)
  await assert.rejects(ws.planEviction('moderation'), { code: 'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS' })
  await assert.rejects(ws.openTab('moderation', `${EVIL}/b`), { code: 'LOCAL_ACTION_CAP_REACHED_USER_USED_TABS' })
  assert.deepEqual(f.log.tabsRemove, [])
  assert.deepEqual((await ws.memberTabs('moderation')).map(t => t.id), [first.tab.id])
})

test('X1 unit: an authorized plan that no longer matches refuses before any Chrome call', async () => {
  const { createAgentWorkspace } = await load('src/agent-workspace.mjs')
  const f = fakeChrome(); f.addWindow({ focused: true }); f.addTab({ windowId: 1, url: `${MAIL}/inbox`, active: true })
  const ws = createAgentWorkspace({ chrome: f.chrome, placement: () => 'window', cap: 2 })
  await ws.openTab('moderation', `${EVIL}/a`); const b = await ws.openTab('moderation', `${EVIL}/b`)
  const plan = await ws.planEviction('moderation')
  assert.deepEqual(plan.map(t => t.id), [b.tab.id])
  f.tabs.get(b.tab.id).url = `${EVIL}/elsewhere`
  const before = { created: f.log.tabsCreate.length + f.log.windowsCreate.length, removed: f.log.tabsRemove.length }
  await assert.rejects(ws.openTab('moderation', `${EVIL}/c`, { evictions: plan }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.deepEqual({ created: f.log.tabsCreate.length + f.log.windowsCreate.length, removed: f.log.tabsRemove.length }, before)
})

test('X1 (R4-02): after a mail read, a cap-triggering tabs.create asks (Ask risky) naming the evicted attacker tab; no removal before approval or after Deny', async () => {
  for (const [tool, args] of [['chrome.tabs.create', { url: `${REDDIT}/r/new` }], ['chrome.navigate', { url: `${REDDIT}/r/new` }]]) {
    const f = await workerFixture()
    const ids = await fiveAgentTabs(f)
    await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
    const card = await assertAsksWithoutEffect(f, tool, args)
    assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL }, tool)
    assert.deepEqual(card.closes, [{ tabId: ids[1], site: EVIL }], `${tool}: the card shows the planned eviction`)
    assert.deepEqual(f.log.tabsRemove, [], tool)
    // Approve: the new tab opens and exactly the planned background tab closes; the visible attacker tab stays.
    const run = f.run(tool, args, chat)
    const again = await untilPending(f)
    await f.gate.decide(again.id, 'approve', PANEL)
    await run
    assert.deepEqual(f.log.tabsRemove, [ids[1]], `${tool}: only the planned eviction`)
    assert.equal(f.tabs.get(ids[0]).active, true, `${tool}: the visible tab was never closed`)
  }
})

test('X1 cron: a cap-triggering create after reading another site needs approval; nothing is created or closed', async () => {
  for (const tool of ['chrome.tabs.create', 'chrome.navigate']) {
    const f = await workerFixture()
    await fiveAgentTabs(f)
    const before = effects(f)
    await assert.rejects(f.run(tool, { url: `${REDDIT}/r/new` }, { reads: [MAIL] }), error => error.code === 'LOCAL_ACTION_NEEDS_APPROVAL' && error.message.includes(EVIL))
    assert.deepEqual(effects(f), before, tool)
    assert.equal(f.gate.view().pending.length, 0)
  }
})

test('X1: without a data flow the eviction runs after authorization and still never closes the visible tab', async () => {
  const f = await workerFixture()
  const ids = await fiveAgentTabs(f)
  await f.run('chrome.tabs.create', { url: `${REDDIT}/r/new` }) // cron, granted destination, no reads
  assert.deepEqual(f.log.tabsRemove, [ids[1]])
  assert.equal(f.tabs.get(ids[0]).active, true)
  assert.equal(f.gate.view().log.at(-1).decision, 'auto-approved (site grant: moderation)')
})

test('X1: a planned eviction that changes while the card waits refuses with TARGET_CHANGED and zero mutations', async () => {
  const changes = [
    ['the planned tab becomes visible', (f, ids) => f.activate(f.tabs.get(ids[1]))],
    ['the planned tab navigates', (f, ids) => { f.tabs.get(ids[1]).url = `${EVIL}/other` }],
    ['the planned tab closes', (f, ids) => { f.tabs.delete(ids[1]) }],
    ['the visible tab moves to the background', (f, ids) => f.activate(f.tabs.get(ids[4]))]
  ]
  for (const [label, change] of changes) {
    const f = await workerFixture()
    const ids = await fiveAgentTabs(f)
    await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
    const run = f.run('chrome.tabs.create', { url: `${REDDIT}/r/new` }, chat)
    await assertChangedOnApprove(f, run, () => change(f, ids), label)
  }
})

// ---------- X2 (R4-03): topology-bound visibility recheck ----------
// Window 1 (focused): mail (read, active) and approved.example (background). Window 2: unapproved.example (visible).
const twoWindows = f => {
  f.tabs.get(f.userTab.id).index = 0
  f.approved = f.addTab({ windowId: 1, url: 'https://approved.example/', active: false, index: 1 })
  f.win2 = f.addWindow({ focused: false })
  f.unapproved = f.addTab({ windowId: 2, url: 'https://unapproved.example/', active: true, index: 0 })
}

test('X2: moving the target tab to another window while the activation card waits refuses with zero mutations', async () => {
  const f = await workerFixture({ before: twoWindows })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const run = f.run('chrome.tabs.activate', { tabId: f.approved.id }, chat)
  await assertChangedOnApprove(f, run, () => Object.assign(f.tabs.get(f.approved.id), { windowId: 2, index: 1 }), 'target moved to window 2')
  assert.equal(f.tabs.get(f.unapproved.id).active, true, 'unapproved.example was never hidden')
  // Same for a screenshot that must activate its tab, and a reorder of the target inside its window.
  const g = await workerFixture({ before: twoWindows })
  await g.run('chrome.dom.snapshot', { tabId: g.userTab.id }, chat)
  const shot = g.run('chrome.screenshot', { tabId: g.approved.id }, chat)
  await assertChangedOnApprove(g, shot, () => Object.assign(g.tabs.get(g.approved.id), { windowId: 2, index: 1 }), 'screenshot target moved')
  const h = await workerFixture({ before: twoWindows })
  await h.run('chrome.dom.snapshot', { tabId: h.userTab.id }, chat)
  const moved = h.run('chrome.tabs.activate', { tabId: h.approved.id }, chat)
  await assertChangedOnApprove(h, moved, () => { h.tabs.get(h.approved.id).index = 0; h.tabs.get(h.userTab.id).index = 1 }, 'target reordered')
})

test('X2: a change of the focused window while the card waits refuses focus and an active tabs.create without windowId', async () => {
  const f = await workerFixture({ before: f => { twoWindows(f); f.win3 = f.addWindow({ focused: false }); f.third = f.addTab({ windowId: 3, url: 'https://third.example/', active: true }) } })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const focus = f.run('chrome.windows.focus', { windowId: 2 }, chat)
  await assertChangedOnApprove(f, focus, () => { for (const win of f.windows.values()) win.focused = win.id === f.win3.id }, 'focused window changed (focus)')
  // tabs.create active in the focused window: the card named mail.example (window 1); window 3 gains focus meanwhile.
  const g = await workerFixture({ before: g => { evilFirst(g); g.win3 = g.addWindow({ focused: false }); g.third = g.addTab({ windowId: 3, url: 'https://third.example/', active: true }) } })
  await g.run('chrome.dom.snapshot', { tabId: g.mail2.id }, chat)
  const create = g.run('chrome.tabs.create', { url: `${MAIL}/compose`, active: true }, chat)
  const card = await assertChangedOnApprove(g, create, () => { for (const win of g.windows.values()) win.focused = win.id === g.win3.id }, 'focused window changed (create)')
  assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  assert.equal(g.tabs.get(g.third.id).active, true, 'third.example was never hidden')
})
test('X2: Chrome itself gaining OS focus while the card waits (same windows, same tabs) does not refuse; the approved focus runs once', async () => {
  const f = await workerFixture({ before: f => {
    f.windows.get(1).focused = false // the user is in another app: window 1 is Chrome's last focused, without OS focus
    f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: false, index: 1 })
  } })
  await f.run('chrome.dom.snapshot', { tabId: f.evil.id }, chat)
  const run = f.run('chrome.windows.focus', { windowId: 1 }, chat)
  const card = await untilPending(f)
  assert.deepEqual(card.dataFlow, { from: [EVIL], to: MAIL })
  f.windows.get(1).focused = true // the user switched to Chrome to click Approve
  await f.gate.decide(card.id, 'approve', PANEL); await run
  assert.equal(f.log.windowsUpdate.length, 1)
})

// The attacker tab is visible in window 1, a mail tab sits in the background.
const evilFirst = f => {
  f.tabs.get(f.userTab.id).active = false
  f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: true, index: 1 })
  f.mail2 = f.addTab({ windowId: 1, url: `${MAIL}/archive`, active: false, index: 2 })
}

// Window 1: a.example (0), mail (1, visible, read), evil (2), b.example (3).
const closeLayout = f => {
  f.a = f.addTab({ windowId: 1, url: 'https://a.example/', active: false, index: 0 })
  f.tabs.get(f.userTab.id).index = 1
  f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: false, index: 2 })
  f.b = f.addTab({ windowId: 1, url: 'https://b.example/', active: false, index: 3 })
}
test('X2: adding, removing or reordering close candidates while the card waits refuses with zero tabs.remove', async () => {
  const changes = [
    ['a new neighbour is inserted', f => { f.evil.index = 3; f.b.index = 4; f.addTab({ windowId: 1, url: 'https://third.example/', active: false, index: 2 }) }],
    ['a candidate is removed', f => { f.tabs.delete(f.a.id) }],
    ['candidates are reordered', f => { f.evil.index = 3; f.b.index = 2 }],
    ['the closing tab moves to another window', f => { f.addWindow({ focused: false }); Object.assign(f.tabs.get(f.userTab.id), { windowId: 2, index: 0 }) }]
  ]
  for (const [label, change] of changes) {
    const f = await workerFixture({ before: closeLayout })
    await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
    const run = f.run('chrome.tabs.close', { tabId: f.userTab.id }, chat)
    const card = await assertChangedOnApprove(f, run, () => change(f), label)
    assert.ok(card.dataFlow, label)
    assert.deepEqual(f.log.tabsRemove, [], label)
  }
  // Unchanged topology: Approve closes once.
  const ok = await workerFixture({ before: closeLayout })
  await ok.run('chrome.dom.snapshot', { tabId: ok.userTab.id }, chat)
  const run = ok.run('chrome.tabs.close', { tabId: ok.userTab.id }, chat)
  const card = await untilPending(ok)
  await ok.gate.decide(card.id, 'approve', PANEL); await run
  assert.deepEqual(ok.log.tabsRemove, [ok.userTab.id])
})

test('X2: the recheck runs right before the Chrome call (a move after approval, before the effect, is still refused)', async () => {
  const f = await workerFixture({ before: twoWindows })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const run = f.run('chrome.screenshot', { tabId: f.approved.id }, chat)
  const card = await untilPending(f)
  // The screenshot records its read in storage.session after authorization and before its handler runs: move the target then.
  // Write 1 records the approved sink (before the post-approval check), write 2 the screenshot's read (after it).
  const set = f.chrome.storage.session.set
  let writes = 0
  f.chrome.storage.session.set = async values => { if (++writes === 2) { Object.assign(f.tabs.get(f.approved.id), { windowId: 2, index: 1 }); f.chrome.storage.session.set = set } return set(values) }
  const before = effects(f)
  await f.gate.decide(card.id, 'approve', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.deepEqual(effects(f), before, 'no activation, no capture')
  assert.equal(f.tabs.get(f.unapproved.id).active, true)
})

// ---------- X3 (F4-02): closing any tab writes to its origin ----------
test('X3 table: tabs.close writes to every closed tab (and visibility)', async () => {
  const { toolFlow } = await load('src/tool-classes.mjs')
  assert.deepEqual(toolFlow('chrome.tabs.close', { tabId: 1 }).writes.sort(), ['closed', 'visibility'])
})

test('X3 (F4-02): read the attacker page, open agent tabs there, read mail; closing a background agent tab asks with zero tabs.remove', async () => {
  const f = await workerFixture({ before: f => { f.tabs.get(f.userTab.id).active = false; f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: true, index: 1 }) } })
  await f.run('chrome.dom.snapshot', { tabId: f.evil.id }, chat)
  const opened = []
  for (let i = 0; i < 5; i++) opened.push((await f.run('chrome.tabs.create', { url: `${EVIL}/x${i}` }, chat)).tab.id)
  assert.equal(f.gate.view().pending.length, 0, 'same-origin agent tabs open without asking')
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  for (const id of opened.slice(1).reverse()) {
    assert.equal(f.tabs.get(id).active, false, 'a background agent tab')
    const card = await assertAsksWithoutEffect(f, 'chrome.tabs.close', { tabId: id })
    assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  }
  assert.deepEqual(f.log.tabsRemove, [])
  // A background tab of the user's on the attacker origin: the same data-flow card.
  const g = await workerFixture({ before: f => { f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: false, index: 1 }) } })
  await g.run('chrome.dom.snapshot', { tabId: g.userTab.id }, chat)
  const card = await assertAsksWithoutEffect(g, 'chrome.tabs.close', { tabId: g.evil.id })
  assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  // Same origin as what was read: routine for the profile's own agent tab (no data-flow card).
  const h = await workerFixture()
  const own = await h.context.getAgentWorkspace().openTab('moderation', `${MAIL}/agent`)
  await h.context.getAgentWorkspace().openTab('moderation', `${MAIL}/agent2`)
  await h.run('chrome.dom.snapshot', { tabId: h.userTab.id }, chat)
  await h.run('chrome.tabs.close', { tabId: (await h.context.getAgentWorkspace().memberTabs('moderation')).find(t => !t.active).id }, chat)
  assert.equal(h.gate.view().pending.length, 0); assert.equal(h.log.tabsRemove.length, 1); assert.ok(own)
})

test('X3 cron: closing its own background agent tab on an ungranted origin after reading another site needs approval', async () => {
  const f = await workerFixture()
  await f.context.getAgentWorkspace().openTab('moderation', `${REDDIT}/r/mod`)
  const evil = await f.context.getAgentWorkspace().openTab('moderation', `${EVIL}/agent`)
  assert.equal(f.tabs.get(evil.tab.id).active, false)
  const before = effects(f)
  await assert.rejects(f.run('chrome.tabs.close', { tabId: evil.tab.id }, { reads: [MAIL] }), error => error.code === 'LOCAL_ACTION_NEEDS_APPROVAL' && error.message.includes(EVIL))
  assert.deepEqual(effects(f), before)
  // Without reads it stays routine workspace hygiene.
  await f.run('chrome.tabs.close', { tabId: evil.tab.id })
  assert.deepEqual(f.log.tabsRemove, [evil.tab.id])
})

// ---------- X4 (R3-08): unknown callers are cron ----------
test('X4: caller values other than exactly chat/panel/cli are treated as cron (fail closed)', async () => {
  for (const caller of ['CHAT', 'Chat', 'user', 'unknown', 'chat ', null, 7, undefined, '', 'cron']) {
    const f = await workerFixture({ before: f => { f.addWindow({ focused: false }); f.addTab({ windowId: 2, url: `${EVIL}/w`, active: true }) } })
    await assert.rejects(f.run('chrome.windows.focus', { windowId: 2 }, { caller }), { code: 'OUTSIDE_WORKSPACE' }, String(caller))
    assert.deepEqual(f.log.windowsUpdate, [], String(caller))
    // A command outside the grants needs approval instead of showing a card.
    await assert.rejects(f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, { caller }), { code: 'OUTSIDE_WORKSPACE' }, `${String(caller)}: restricted cron sees only its workspace`)
    assert.equal(f.gate.view().pending.length, 0)
  }
  for (const caller of ['chat', 'panel', 'cli']) {
    const f = await workerFixture({ before: f => { f.addWindow({ focused: false }); f.addTab({ windowId: 2, url: `${EVIL}/w`, active: true }) } })
    await f.run('chrome.windows.focus', { windowId: 2 }, { caller })
    assert.equal(f.log.windowsUpdate.length, 1, caller)
  }
  // The gate on its own: a profile with an unexpected caller gets cron rules (no card; needs approval).
  const g = await workerFixture()
  for (const caller of ['unknown', 'CHAT', 7]) {
    const run = g.gate.authorize('chrome.tabs.reload', { tabId: g.userTab.id }, { tabId: g.userTab.id, url: `${MAIL}/inbox` }, `r-${caller}`, { profile: 'moderation', caller, session: 'moderation|x' })
    run.catch(() => {})
    for (let i = 0; i < 20; i++) await tick()
    const waiting = g.gate.view().pending.length
    if (waiting) g.gate.cancelAll()
    assert.equal(waiting, 0, `${String(caller)}: no card waits for a person`)
    await assert.rejects(run, { code: 'LOCAL_ACTION_NEEDS_APPROVAL' }, String(caller))
  }
})

// ---------- X5 (R3-11): multi-tenant wildcard grants ----------
test('X5: wildcard grants on known multi-tenant hosts need a second trusted confirmation', async () => {
  const { MULTI_TENANT_HOSTS, multiTenantGrant, normalizeGrant, isPublicSuffix } = await load('src/site-grants.mjs')
  for (const host of ['sharepoint.com', 'atlassian.net', 'zendesk.com', 'slack.com', 'myshopify.com', 'herokuapp.com', 'vercel.app', 'netlify.app']) assert.ok(MULTI_TENANT_HOSTS.includes(host), host)
  assert.ok(MULTI_TENANT_HOSTS.length <= 60, 'a small list')
  // Each entry either is refused outright as a wildcard by the Public Suffix List, or gets the warning.
  for (const host of MULTI_TENANT_HOSTS) {
    let grant = null
    try { grant = normalizeGrant(`https://*.${host}`) } catch {}
    if (grant) assert.equal(multiTenantGrant(grant), host, host)
    else assert.equal(isPublicSuffix(host) || host.split('.').length < 2, true, `${host} refused by the PSL`)
  }
  assert.equal(multiTenantGrant('https://*.sharepoint.com'), 'sharepoint.com')
  assert.equal(multiTenantGrant('https://*.atlassian.net'), 'atlassian.net')
  assert.equal(multiTenantGrant('https://*.acme.sharepoint.com'), null, 'one tenant')
  assert.equal(multiTenantGrant('https://acme.sharepoint.com'), null, 'no wildcard')
  assert.equal(multiTenantGrant('https://sharepoint.com'), null)
  assert.equal(multiTenantGrant('https://*.reddit.com'), null)
  assert.equal(normalizeGrant('https://*.slack.com'), 'https://*.slack.com', 'still a valid grant once confirmed')
  // Through the trusted panel port: the first request is refused with a warning and changes nothing.
  const f = await workerFixture({ grants: [] })
  const stored = () => JSON.stringify(f.stored.sidecarAgentAccess)
  for (const origin of ['https://*.sharepoint.com', 'https://*.slack.com', 'https://*.zendesk.com', 'https://*.atlassian.net']) {
    const before = stored(), logs = f.gate.view().log.length
    await assert.rejects(f.gate.changeAccess({ action: 'grant-add', profile: 'moderation', origin }, PANEL),
      error => error.code === 'LOCAL_GRANT_CONFIRM_REQUIRED' && /many (different )?(organizations|companies|people)/i.test(error.message) && error.message.includes(origin.replace('https://', '')))
    assert.equal(stored(), before, `${origin}: nothing saved`)
    assert.equal(f.gate.view().log.length, logs, `${origin}: nothing logged`)
    assert.deepEqual(f.gate.access.grantsFor('moderation'), [])
    // A non-boolean confirmation is not a confirmation.
    await assert.rejects(f.gate.changeAccess({ action: 'grant-add', profile: 'moderation', origin, confirmMultiTenant: 'true' }, PANEL), { code: 'LOCAL_GRANT_CONFIRM_REQUIRED' })
  }
  // Second, explicit confirmation from the trusted panel: saved.
  const result = await f.gate.changeAccess({ action: 'grant-add', profile: 'moderation', origin: 'https://*.sharepoint.com', confirmMultiTenant: true }, PANEL)
  assert.equal(result.origin, 'https://*.sharepoint.com')
  assert.deepEqual(f.gate.access.grantsFor('moderation'), ['https://*.sharepoint.com'])
  // Not from anywhere else.
  await assert.rejects(f.gate.changeAccess({ action: 'grant-add', profile: 'moderation', origin: 'https://*.slack.com', confirmMultiTenant: true }, { id: 'fixture', url: 'https://evil.example/' }), { code: 'LOCAL_CONTROL_FORBIDDEN' })
  // Ordinary grants need no confirmation.
  await f.gate.changeAccess({ action: 'grant-add', profile: 'moderation', origin: 'https://*.acme.sharepoint.com' }, PANEL)
  await f.gate.changeAccess({ action: 'grant-add', profile: 'moderation', origin: 'https://*.reddit.com' }, PANEL)
})

// ---------- X6 (R2-14): paste wording ----------
test('X6: the paste card says the pasted value becomes readable to the page and to later reads', async () => {
  const { actionPreview } = await load('action-policy.mjs')
  for (const parameters of [{ text: 'hello' }, {}]) {
    const { summary } = actionPreview('chrome.clipboard.pasteText', parameters, { url: `${EVIL}/form` })
    assert.match(summary, /readable to the page/, JSON.stringify(parameters))
    assert.match(summary, /later reads/, JSON.stringify(parameters))
  }
  assert.match(actionPreview('chrome.clipboard.pasteText', {}, {}).summary, /clipboard/i, 'the clipboard read is still named')
})
