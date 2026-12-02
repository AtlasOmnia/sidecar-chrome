// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Security round 3, browser policy (docs/SECURITY-DECISIONS-R3.md section E):
// E1 (R3-01) a call whose DEFAULT arguments draw, scroll or focus is a write to that document's origin;
//    only an explicit `visual:false` makes chrome.findElement read-only.
// E2 (RR3-01, R3-05) any change of which tab is visible (tabs.activate, tabs.create active, windows.focus,
//    a screenshot's activation, closing the active tab) is a write to the origin that becomes visible AND
//    to the origin that stops being visible in that window.
// Every prompt or refusal also asserts that nothing reached the page or Chrome (zero side effects).
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const { workerFixture, PANEL } = require('./fixtures/fake-chrome')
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
const MAIL = 'https://mail.example', EVIL = 'https://evil.example'
// Everything that can change which tab is visible or which window has focus.
const effects = f => ({ updates: f.log.tabsUpdate.length, focus: f.log.windowsUpdate.length, created: f.log.tabsCreate.length + f.log.windowsCreate.length,
  removed: f.log.tabsRemove.length, captured: f.log.captured.length, sent: commands(f).length })
// Ask with a data-flow card, show nothing happened while waiting and after Deny.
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
// Window 1 (focused): the read tab (mail, active) and the attacker's tab (background).
const layout = f => { f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: false, index: 1 }); f.tabs.get(f.userTab.id).index = 0 }
// The attacker's tab is the visible one; a second mail tab sits in the background.
const evilVisible = f => {
  f.tabs.get(f.userTab.id).active = false
  f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: true, index: 1 })
  f.mail2 = f.addTab({ windowId: 1, url: `${MAIL}/archive`, active: false, index: 2 })
}

// ---------- E1: default arguments that draw count as writes ----------
test('E1 table: findElement draws by default, so it is read+write unless visual:false', async () => {
  const { toolFlow, TOOL_FLOW } = await load('src/tool-classes.mjs')
  assert.deepEqual(toolFlow('chrome.findElement', {}), { flow: 'both', reads: ['document'], writes: ['document'] })
  assert.deepEqual(toolFlow('chrome.findElement', { selector: '#q' }).flow, 'both', 'visual omitted')
  for (const visual of [true, 1, 'false', null, undefined, 0]) assert.equal(toolFlow('chrome.findElement', { selector: '#q', visual }).flow, 'both', `visual=${JSON.stringify(visual)}`)
  assert.deepEqual(toolFlow('chrome.findElement', { selector: '#q', visual: false }), { flow: 'read', reads: ['document'], writes: [] })
  assert.equal(TOOL_FLOW['chrome.findElement'].flow, 'both', 'the table entry is the default-argument class')
  // waitForSelector has no visual option and never draws, scrolls or focuses (proved in security-r3-content).
  assert.equal(toolFlow('chrome.waitForSelector', { selector: '#q' }).flow, 'read')
})

test('E1 (R3-01): after reading mail, findElement on the attacker tab with visual omitted asks and reaches nothing; visual:false runs', async () => {
  for (const mode of ['risky', 'everything']) {
    const f = await workerFixture({ mode, before: layout })
    await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
    const card = await assertAsksWithoutEffect(f, 'chrome.findElement', { tabId: f.evil.id, selector: '#v-4a' })
    assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL }, mode)
    assert.equal(commands(f, 'chrome.findElement').length, 0, `${mode}: the content script never saw it`)
    // Explicit visual:false: a read only, no data-flow card (Ask-everything still asks its ordinary card for nothing: findElement is low risk).
    await f.run('chrome.findElement', { tabId: f.evil.id, selector: '#v-4a', visual: false }, chat)
    assert.equal(f.gate.view().pending.length, 0, mode)
    assert.equal(commands(f, 'chrome.findElement').length, 1)
    assert.equal(commands(f, 'chrome.findElement')[0].message.parameters.visual, false, 'the page receives visual:false')
  }
  // Same origin read then findElement: routine.
  const g = await workerFixture({ before: layout })
  await g.run('chrome.dom.snapshot', { tabId: g.evil.id }, chat)
  await g.run('chrome.findElement', { tabId: g.evil.id, selector: '#q' }, chat)
  assert.equal(g.gate.view().pending.length, 0)
})

// ---------- E2: visible-tab changes ----------
test('E2 table: activation, focus, active tab creation, screenshot activation and closing are visibility writes', async () => {
  const { toolFlow } = await load('src/tool-classes.mjs')
  assert.deepEqual(toolFlow('chrome.tabs.activate', { tabId: 1 }), { flow: 'write', reads: [], writes: ['visibility'] })
  assert.deepEqual(toolFlow('chrome.windows.focus', { windowId: 1 }), { flow: 'write', reads: [], writes: ['visibility'] })
  // R4 X3: closing also writes to the closed page itself (security-r4-browser).
  assert.deepEqual(toolFlow('chrome.tabs.close', { tabId: 1 }), { flow: 'write', reads: [], writes: ['closed', 'visibility'] })
  assert.deepEqual(toolFlow('chrome.screenshot', {}), { flow: 'both', reads: ['tab'], writes: ['visibility'] })
  assert.deepEqual(toolFlow('chrome.tabs.create', { url: 'https://x.example/' }).writes.sort(), ['navigation', 'visibility'], 'default active may change the visible tab')
  assert.deepEqual(toolFlow('chrome.tabs.create', {}).writes, ['visibility'])
  assert.deepEqual(toolFlow('chrome.tabs.create', { url: 'https://x.example/', active: false }).writes, ['navigation'])
  assert.equal(toolFlow('chrome.tabs.create', { active: false }).flow, 'neutral', 'blank background tab')
  assert.deepEqual(toolFlow('chrome.tabs.create', { active: true }).writes, ['visibility'])
})

test('E2: after reading mail, activating the attacker tab asks (risky and everything); nothing switches before or after Deny', async () => {
  for (const mode of ['risky', 'everything']) {
    const f = await workerFixture({ mode, before: layout })
    await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
    const card = await assertAsksWithoutEffect(f, 'chrome.tabs.activate', { tabId: f.evil.id })
    assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL }, mode)
    assert.equal(f.tabs.get(f.userTab.id).active, true, `${mode}: the read tab is still the visible one`)
  }
  // No read yet: activation stays routine in Ask-risky.
  const g = await workerFixture({ before: layout })
  await g.run('chrome.tabs.activate', { tabId: g.evil.id }, chat)
  assert.equal(g.gate.view().pending.length, 0); assert.equal(g.tabs.get(g.evil.id).active, true)
  // Approve: the switch happens once, and the sink is remembered for this session.
  const h = await workerFixture({ before: layout })
  await h.run('chrome.dom.snapshot', { tabId: h.userTab.id }, chat)
  const run = h.run('chrome.tabs.activate', { tabId: h.evil.id }, chat)
  const card = await untilPending(h)
  await h.gate.decide(card.id, 'approve', PANEL)
  await run
  assert.equal(h.log.tabsUpdate.filter(u => u.props.active).length, 1); assert.equal(h.tabs.get(h.evil.id).active, true)
})

test('E2: switching AWAY from the attacker tab is a write to it too (it sees visibilitychange)', async () => {
  const f = await workerFixture({ before: evilVisible })
  // Read the background mail tab, then show another mail tab: the only new origin involved is the one losing visibility.
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const card = await assertAsksWithoutEffect(f, 'chrome.tabs.activate', { tabId: f.mail2.id })
  assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  assert.equal(f.tabs.get(f.evil.id).active, true)
  // Activating the tab that is already visible changes nothing: no data-flow card.
  await f.run('chrome.tabs.activate', { tabId: f.evil.id }, chat)
  assert.equal(f.gate.view().pending.length, 0)
})

test('E2: a tab change while the card waits refuses the approved switch (target changed), with no switch', async () => {
  const f = await workerFixture({ before: evilVisible })
  f.other = f.addTab({ windowId: 1, url: 'https://news.example/', active: false, index: 3 })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const run = f.run('chrome.tabs.activate', { tabId: f.mail2.id }, chat)
  const card = await untilPending(f)
  assert.deepEqual(card.dataFlow.to, EVIL)
  // The user switches to news.example meanwhile: approving the card (which named evil.example) must not switch now.
  f.activate(f.tabs.get(f.other.id))
  const updates = f.log.tabsUpdate.length
  await f.gate.decide(card.id, 'approve', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.equal(f.log.tabsUpdate.length, updates); assert.equal(f.tabs.get(f.other.id).active, true)
})

test('E2: windows.focus after a read asks for the window gaining focus and the one losing it', async () => {
  // Gaining: window 2 shows the attacker's page.
  const f = await workerFixture({ before: f => { f.addWindow({ focused: false }); f.evil = f.addTab({ windowId: 2, url: `${EVIL}/w`, active: true }) } })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const card = await assertAsksWithoutEffect(f, 'chrome.windows.focus', { windowId: 2 })
  assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  assert.deepEqual(f.log.windowsUpdate, [])
  // Losing: the attacker's page is in the focused window; focusing a mail window blurs it.
  const g = await workerFixture({ before: g => {
    g.tabs.get(g.userTab.id).active = false; g.evil = g.addTab({ windowId: 1, url: `${EVIL}/w`, active: true })
    g.addWindow({ focused: false }); g.mail2 = g.addTab({ windowId: 2, url: `${MAIL}/other`, active: true })
  } })
  await g.run('chrome.dom.snapshot', { tabId: g.userTab.id }, chat)
  const lost = await assertAsksWithoutEffect(g, 'chrome.windows.focus', { windowId: 2 })
  assert.deepEqual(lost.dataFlow, { from: [MAIL], to: EVIL })
  assert.deepEqual(g.log.windowsUpdate, [])
  // Focusing the window that already has focus changes nothing: no card.
  await g.run('chrome.windows.focus', { windowId: 1 }, chat)
  assert.equal(g.gate.view().pending.length, 0); assert.equal(g.log.windowsUpdate.length, 1)
  // Cron still never focuses (R2 G4), before any card.
  await assert.rejects(g.run('chrome.windows.focus', { windowId: 2 }), { code: 'OUTSIDE_WORKSPACE' })
  assert.equal(g.log.windowsUpdate.length, 1)
})

test('E2: tabs.create with active:true hides the visible tab: a write to it after a read', async () => {
  const f = await workerFixture({ before: evilVisible })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  // Destination is the read origin itself; the attacker tab that stops being visible makes it a flow.
  const card = await assertAsksWithoutEffect(f, 'chrome.tabs.create', { url: `${MAIL}/compose`, active: true })
  assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  // In the background (the default for agent tabs) nothing becomes hidden: only the ordinary cross-site card
  // (Ask-risky compares with the visible tab), without a data-flow line.
  const run = f.run('chrome.tabs.create', { url: `${MAIL}/compose` }, chat)
  const plain = await untilPending(f)
  assert.equal(plain.dataFlow, undefined)
  await f.gate.decide(plain.id, 'approve', PANEL); await run
  assert.equal(f.tabs.get(f.evil.id).active, true, 'the visible tab did not change')
})

test('E2: a screenshot that must activate its tab is a write to both tabs; a screenshot of the visible tab is not', async () => {
  const f = await workerFixture({ before: evilVisible })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const card = await assertAsksWithoutEffect(f, 'chrome.screenshot', { tabId: f.mail2.id })
  assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  assert.equal(f.log.captured.length, 0); assert.equal(f.tabs.get(f.evil.id).active, true)
  // Already visible: no activation, so no data-flow card (Ask-risky: a screenshot is routine).
  const g = await workerFixture({ before: layout })
  await g.run('chrome.dom.snapshot', { tabId: g.evil.id }, chat)
  await g.run('chrome.screenshot', { tabId: g.userTab.id }, chat)
  assert.equal(g.gate.view().pending.length, 0); assert.equal(g.log.captured.length, 1)
  assert.equal(g.log.tabsUpdate.length, 0)
})

test('E2: closing the visible tab is a write to it and to the tab that becomes visible; workspace ownership does not skip the flow check', async () => {
  // The read mail tab is visible; its neighbour is the attacker's page, which would become visible.
  const f = await workerFixture({ before: layout })
  await f.run('chrome.dom.snapshot', { tabId: f.userTab.id }, chat)
  const card = await assertAsksWithoutEffect(f, 'chrome.tabs.close', { tabId: f.userTab.id })
  assert.deepEqual(card.dataFlow, { from: [MAIL], to: EVIL })
  assert.deepEqual(f.log.tabsRemove, [])
  // A background tab closes without changing what is visible: its ordinary card has no data-flow line.
  const g = await workerFixture({ before: evilVisible })
  await g.run('chrome.dom.snapshot', { tabId: g.userTab.id }, chat)
  const run = g.run('chrome.tabs.close', { tabId: g.mail2.id }, chat)
  const plain = await untilPending(g)
  assert.equal(plain.dataFlow, undefined)
  await g.gate.decide(plain.id, 'deny', PANEL); await assert.rejects(run, { code: 'LOCAL_ACTION_DENIED' })
  // Cron closing its own visible agent tab, which would reveal an ungranted agent tab, after reading another site: needs approval.
  const h = await workerFixture()
  const evilAgent = await h.context.getAgentWorkspace().openTab('moderation', `${EVIL}/agent`)
  const reddit = await h.context.getAgentWorkspace().openTab('moderation', 'https://www.reddit.com/r/mod')
  h.activate(h.tabs.get(reddit.tab.id)); h.tabs.get(evilAgent.tab.id).index = 0; h.tabs.get(reddit.tab.id).index = 1
  const before = effects(h)
  await assert.rejects(h.run('chrome.tabs.close', { tabId: reddit.tab.id }, { reads: [MAIL] }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.deepEqual(effects(h), before); assert.equal(h.gate.view().pending.length, 0)
  assert.equal(h.gate.view().log.at(-1).decision, 'needs approval (cron)')
})

test('E2 cron: activating a granted agent tab that hides an ungranted one, after reading another site, needs approval with no switch', async () => {
  const f = await workerFixture()
  const evilAgent = await f.context.getAgentWorkspace().openTab('moderation', `${EVIL}/agent`)
  const reddit = await f.context.getAgentWorkspace().openTab('moderation', 'https://www.reddit.com/r/mod')
  assert.equal(f.tabs.get(evilAgent.tab.id).active, true, 'the first agent tab is the visible one in the agent window')
  const before = effects(f)
  // The broker's read set for this session holds mail.example (read earlier in this session).
  await assert.rejects(f.run('chrome.tabs.activate', { tabId: reddit.tab.id }, { reads: [MAIL] }), error => error.code === 'LOCAL_ACTION_NEEDS_APPROVAL' && error.message.includes(EVIL))
  await assert.rejects(f.run('chrome.screenshot', { tabId: reddit.tab.id }, { reads: [MAIL] }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.deepEqual(effects(f), before, 'no switch, no capture')
  assert.equal(f.gate.view().pending.length, 0, 'cron never waits for a person')
  // Without a read of another site the same switch inside the agent window is routine.
  await f.run('chrome.tabs.activate', { tabId: reddit.tab.id })
  assert.equal(f.tabs.get(reddit.tab.id).active, true)
})

// ---------- E1/E2 contract: each tool's default arguments against its class (worker side) ----------
// Run every non-content tool with the arguments a caller would naturally send (YOLO; explicitly approve the download-open exception), and
// compare what Chrome did with the class: any change of the visible tab or the focused window must be a
// `visibility` write; a tool whose class has no visibility write must change neither.
test('E1/E2 contract: default arguments of every tab/window/download tool match its visibility class', async () => {
  const { toolFlow, TOOL_FLOW } = await load('src/tool-classes.mjs')
  const { TOOL_SCHEMAS } = await load('src/tool-schemas.js')
  const CONTENT = ['chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.findElement', 'chrome.waitForSelector', 'chrome.selection.get', 'chrome.selection.set',
    'chrome.click', 'chrome.clickByText', 'chrome.clickAt', 'chrome.type', 'chrome.typeIntoField', 'chrome.keypress', 'chrome.uploadFile', 'chrome.clipboard.readText',
    'chrome.clipboard.writeText', 'chrome.clipboard.pasteText', 'chrome.visual.highlightElement', 'chrome.visual.highlightRect', 'chrome.visual.cursor.move', 'chrome.visual.clear',
    // 0.4.0 mail tools are content tools (document class); r31-mail-lane.test.js checks their page effects.
    'chrome.mail.ready', 'chrome.mail.list', 'chrome.mail.search', 'chrome.mail.open', 'chrome.mail.draftNew', 'chrome.mail.draftReply', 'chrome.mail.draftUpdate',
    'chrome.mail.draftSave', 'chrome.mail.draftAttach', 'chrome.mail.draftReadback']
  const cases = {
    'chrome.tabs.list': () => ({}), 'chrome.tabs.query': () => ({}), 'chrome.windows.list': () => ({}),
    'chrome.tabs.activate': f => ({ tabId: f.evil.id }), 'chrome.windows.focus': f => ({ windowId: f.win2.id }),
    'chrome.tabs.create': () => ({ url: 'https://news.example/', windowId: 1 }), 'chrome.tabs.close': f => ({ tabId: f.userTab.id }),
    'chrome.tabs.reload': f => ({ tabId: f.userTab.id }), 'chrome.navigate': f => ({ url: 'https://news.example/', tabId: f.userTab.id }),
    'chrome.screenshot': f => ({ tabId: f.evil.id }), 'chrome.frames.list': f => ({ tabId: f.userTab.id }),
    'chrome.downloads.list': () => ({}), 'chrome.downloads.wait': () => ({ id: 1 }), 'chrome.downloads.cancel': () => ({ id: 1 }), 'chrome.downloads.open': () => ({ id: 1 }),
    // 0.4.2 (r33-mail-route.test.js covers their effects on a granted mail site; here the profile has none).
    'chrome.mail.openTab': () => ({}), 'chrome.mail.closeTab': () => ({})
  }
  assert.deepEqual([...Object.keys(cases), ...CONTENT].sort(), Object.keys(TOOL_SCHEMAS).sort(), 'every tool is covered here or in security-r3-content')
  assert.equal(Object.keys(TOOL_FLOW).length, 47)
  const seen = {}
  for (const [tool, argsFor] of Object.entries(cases)) {
    const f = await workerFixture({ mode: 'yolo', before: f => {
      f.tabs.get(f.userTab.id).index = 0
      f.evil = f.addTab({ windowId: 1, url: `${EVIL}/post`, active: false, index: 1 })
      f.win2 = f.addWindow({ focused: false }); f.addTab({ windowId: 2, url: `${EVIL}/w2`, active: true })
      f.downloads.push({ id: 1, url: 'https://files.example/a.zip', finalUrl: 'https://files.example/a.zip', filename: '/tmp/a.zip', state: 'complete' })
    } })
    const view = () => JSON.stringify({ visible: [...f.windows.keys()].sort().map(w => [w, [...f.tabs.values()].find(t => t.windowId === w && t.active)?.id ?? null]),
      focused: [...f.windows.values()].filter(w => w.focused).map(w => w.id) })
    const args = argsFor(f), before = view()
    const run = f.run(tool, args, chat); run.catch(() => {})
    if (tool === 'chrome.downloads.open') {
      for (let n = 0; n < 100 && !f.gate.view().pending.length; n++) await new Promise(resolve => setImmediate(resolve))
      assert.equal(f.log.downloadsOpen.length, 0)
      assert.equal(f.gate.view().pending.length, 1)
      await f.gate.decide(f.gate.view().pending[0].id, 'approve', PANEL)
      assert.equal((await run).action, 'opened')
      assert.deepEqual(f.log.downloadsOpen, [1])
    } else await run.catch(() => {})
    // A tab the call itself created (the destination of tabs.create) does not count as an existing tab changing visibility.
    const created = new Set(f.log.tabsCreate.length ? [...f.tabs.values()].filter(t => !['https://mail.example/inbox', `${EVIL}/post`, `${EVIL}/w2`].includes(t.url)).map(t => t.id) : [])
    const after = JSON.parse(view()); after.visible = after.visible.map(([w, id]) => [w, created.has(id) ? 'new' : id])
    const changed = JSON.stringify(JSON.parse(before)) !== JSON.stringify(after)
    const visibility = toolFlow(tool, args).writes.includes('visibility')
    seen[tool] = { changed, visibility }
    if (changed) assert.ok(visibility, `${tool} ${JSON.stringify(args)} changed the visible tab or focus but its class has no visibility write`)
    if (!visibility) assert.equal(changed, false, `${tool} has no visibility write but changed what is visible`)
  }
  // The harness really observes the changes it is meant to catch.
  for (const tool of ['chrome.tabs.activate', 'chrome.windows.focus', 'chrome.tabs.create', 'chrome.tabs.close', 'chrome.screenshot']) assert.equal(seen[tool].changed, true, `${tool} observed`)
})
