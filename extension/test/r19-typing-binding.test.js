// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R19 (FINAL16 F18-05 / F18-06): an approval is bound to the exact typing element, and the
// semantic target lookup is a gated, accounted content read.
const test = require('node:test')
const assert = require('node:assert/strict')
const harness = require('./fixtures/field-redaction-harness')
const { workerFixture, PANEL } = require('./fixtures/fake-chrome')

const R = 'https://www.reddit.com'
const tick = () => new Promise(resolve => setImmediate(resolve))
async function card(f) {
  for (let i = 0; i < 200 && !f.gate.view().pending.length; i++) await tick()
  assert.equal(f.gate.view().pending.length, 1)
  return f.gate.view().pending[0]
}

// The real worker wired to the real content-script listener on a DOM fixture. Every message the
// page-side script receives and every DOM query it makes is recorded (the instrumentation).
async function wired({ worker = { mode: 'everything' }, url, attrs = {}, label = true, before } = {}) {
  const f = await workerFixture(worker)
  await before?.(f)
  const h = harness({ tag: 'input', attrs, value: '', start: 0, end: 0 })
  h.target.isConnected = true
  if (label) h.label = h.body.appendChild(new h.Element('label', { for: 'target' }, 'Note'))
  h.context.window.location.href = url || f.userTab.url
  h.context.location = h.context.window.location
  h.context.URL = URL // document origin for the flow preflight
  const messages = [], queries = [], events = [], raw = []
  for (const key of ['querySelectorAll', 'querySelector', 'getElementById']) {
    const original = h.doc[key]
    h.doc[key] = (...args) => { queries.push([key, ...args]); return original(...args) }
  }
  h.Element.prototype.dispatchEvent = function (event) { events.push({ element: this, type: event?.type }); return true }
  const sendMessage = f.chrome.tabs.sendMessage
  f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
    if (typeof message?.type === 'string' && message.type.startsWith('hermes-')) {
      messages.push(message.type === 'hermes-command' ? message.commandId : message.type)
      raw.push(message)
      h.message(message, {}, cb || options)
      return
    }
    return sendMessage(tabId, message, options, cb)
  }
  const replace = (old, attrs2 = old.attrs, connected = true) => {
    const fresh = new h.Element(old.tagName.toLowerCase(), attrs2)
    fresh.isConnected = connected
    const parent = old.parentElement
    parent.children = parent.children.map(child => (child === old ? fresh : child))
    fresh.parentElement = parent
    old.isConnected = false
    old.parentElement = null
    return fresh
  }
  return { f, h, messages, queries, events, raw, replace }
}

const typed = (...elements) => elements.filter(element => element.value !== '')

// ---------- F18-05: element swap while the approval card is pending ----------
const swaps = {
  'same-selector replacement': { query: { selector: '#target' }, mutate: w => w.replace(w.h.target) },
  'insertion before the index': {
    query: { role: 'textbox' },
    mutate: w => {
      const inserted = new w.h.Element('input', {})
      inserted.isConnected = true
      inserted.parentElement = w.h.body
      w.h.body.children.unshift(inserted)
      return inserted
    }
  },
  'label reassociation': {
    query: { label: 'Note' },
    mutate: w => {
      const other = w.h.body.appendChild(new w.h.Element('input', { id: 'other' }))
      other.isConnected = true
      w.h.label.setAttribute('for', 'other')
      return other
    }
  },
  'accessible name moved': {
    query: { name: 'Note' },
    attrs: { 'aria-label': 'Note' },
    label: false,
    mutate: w => {
      w.h.target.setAttribute('aria-label', 'Old')
      const other = w.h.body.appendChild(new w.h.Element('input', { 'aria-label': 'Note' }))
      other.isConnected = true
      return other
    }
  },
  'placeholder moved': {
    query: { placeholder: 'Note' },
    attrs: { placeholder: 'Note' },
    mutate: w => {
      w.h.target.setAttribute('placeholder', 'Old')
      const other = w.h.body.appendChild(new w.h.Element('input', { placeholder: 'Note' }))
      other.isConnected = true
      return other
    }
  },
  'detached and reconnected node': {
    query: { selector: '#target' },
    mutate: w => {
      const fresh = w.replace(w.h.target)
      // The original comes back elsewhere: still not the element the same lookup now resolves.
      w.h.target.isConnected = true
      w.h.target.parentElement = w.h.body
      w.h.body.children.push(w.h.target)
      return fresh
    }
  },
  'active-element fallback moved': {
    query: {},
    mutate: w => {
      const other = w.h.body.appendChild(new w.h.Element('input', {}))
      other.isConnected = true
      w.h.doc.activeElement = other
      return other
    }
  },
  'same-document navigation': {
    query: { selector: '#target' },
    mutate: w => { w.h.context.window.location.href = 'https://mail.example/inbox#navigated'; return w.h.target }
  },
  'nodeId target detached': {
    query: 'nodeId',
    mutate: w => w.replace(w.h.target)
  }
}
for (const tool of ['chrome.typeIntoField', 'chrome.type']) {
  for (const [name, swap] of Object.entries(swaps)) {
    test(`R19 ${tool}: ${name} while the card is pending -> LOCAL_ACTION_TARGET_CHANGED, nothing typed`, async () => {
      const w = await wired({ attrs: swap.attrs, label: swap.label !== false })
      let query = swap.query
      if (query === 'nodeId') {
        const found = await w.h.send('chrome.findElement', { selector: '#target' })
        query = { nodeId: found.element.nodeId }
      }
      const run = w.f.run(tool, { ...query, text: 'APPROVED_FOR_OLD_FIELD', visual: false }, { caller: 'chat' })
      run.catch(() => {})
      const request = await card(w.f)
      const original = w.h.target
      const replacement = swap.mutate(w)
      const eventsBefore = w.events.length
      await w.f.gate.decide(request.id, 'approve', PANEL)
      await assert.rejects(run, { code: 'LOCAL_ACTION_TARGET_CHANGED' })
      assert.deepEqual(typed(original, replacement, ...w.h.body.querySelectorAll('input')), [])
      assert.equal(w.events.length, eventsBefore, 'no input events after approval')
    })
  }
}

test('R19 a stale or forged binding id never types (content script, isolated world)', async () => {
  const h = harness({ tag: 'input', attrs: {}, value: '', start: 0, end: 0 })
  h.target.isConnected = true
  for (const parameters of [{ selector: '#target', text: 'x' }, { selector: '#target', text: 'x', __hermesTargetBinding: 'forged' }]) {
    await assert.rejects(h.send('chrome.typeIntoField', parameters, { bind: false }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  }
  assert.equal(h.target.value, '')
  // A binding is single-use.
  const bound = await new Promise(resolve => h.message({ type: 'hermes-local-bind', bindingId: 'b1', commandId: 'chrome.typeIntoField', parameters: { selector: '#target' } }, {}, resolve))
  assert.deepEqual(JSON.parse(JSON.stringify(bound)), { success: true, result: { bound: true } })
  await h.send('chrome.typeIntoField', { selector: '#target', text: 'once', __hermesTargetBinding: 'b1' }, { bind: false })
  await assert.rejects(h.send('chrome.typeIntoField', { selector: '#target', text: 'twice', __hermesTargetBinding: 'b1' }, { bind: false }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.equal(h.target.value, 'once')
})

test('R19 a bound field that becomes sensitive or unusable before mutation is refused', async () => {
  for (const change of [t => t.setAttribute('autocomplete', 'cc-number'), t => { t.type = 'password' }, t => t.setAttribute('disabled', '')]) {
    const w = await wired()
    const run = w.f.run('chrome.typeIntoField', { selector: '#target', text: 'payload', visual: false }, { caller: 'chat' })
    run.catch(() => {})
    const request = await card(w.f)
    change(w.h.target)
    await w.f.gate.decide(request.id, 'approve', PANEL)
    await assert.rejects(run)
    assert.equal(w.h.target.value, '')
  }
})

// ---------- F18-06: the lookup is a gated, accounted content read ----------
for (const mode of ['everything', 'risky', 'yolo']) for (const state of ['used', 'unknown']) {
  test(`R19 attended ${state} workspace tab (${mode}): no page message or DOM lookup before the sharing card; deny -> zero`, async () => {
    let owned
    const w = await wired({
      worker: { mode, mayUseMyTabs: true }, url: R,
      before: async f => {
        owned = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
        const execute = f.chrome.scripting.executeScript
        f.chrome.scripting.executeScript = (d, cb) => d.target.allFrames && !d.args
          ? (state === 'used' ? cb([{ frameId: 0, documentId: 'activation', result: { active: true, children: 0 } }]) : cb(undefined))
          : execute(d, cb)
        if (state === 'used') await f.context.tabUseState(f.chrome, f.tabs.get(owned.id), { used: true })
      }
    })
    w.queries.length = 0
    for (const decision of ['deny', 'approve']) {
      const run = w.f.run('chrome.typeIntoField', { tabId: owned.id, label: 'Note', text: 'payload', visual: false }, { caller: 'chat' })
      run.catch(() => {})
      const request = await card(w.f)
      assert.deepEqual(w.messages, [], 'no page message before the sharing card')
      assert.deepEqual(w.queries, [], 'no DOM lookup before the sharing card')
      await w.f.gate.decide(request.id, decision, PANEL)
      if (decision === 'deny') {
        await assert.rejects(run, { code: 'LOCAL_ACTION_DENIED' })
        assert.deepEqual(w.messages, [])
        assert.deepEqual(w.queries, [])
      } else {
        const result = await run
        assert.equal(w.h.target.value, 'payload')
        assert.deepEqual(w.messages, ['hermes-local-bind', 'chrome.typeIntoField'])
        assert.equal(JSON.stringify(result).includes('hermes'), false)
      }
    }
  })
}

test('R19 target missing after the sharing approval -> target_not_found, no mutation', async () => {
  let owned
  const w = await wired({
    worker: { mode: 'yolo', mayUseMyTabs: true }, url: R,
    before: async f => {
      owned = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
      await f.context.tabUseState(f.chrome, f.tabs.get(owned.id), { used: true })
    }
  })
  const run = w.f.run('chrome.typeIntoField', { tabId: owned.id, label: 'Missing', text: 'payload', visual: false }, { caller: 'chat' })
  run.catch(() => {})
  const request = await card(w.f)
  await w.f.gate.decide(request.id, 'approve', PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })
  assert.equal(w.h.target.value, '')
  assert.deepEqual(w.messages, ['hermes-local-bind'])
  const { brokerError } = await import('../src/broker-client.js')
  assert.equal(brokerError({ code: 'LOCAL_ACTION_TARGET_NOT_FOUND', message: 'x' }).code, 'target_not_found')
})

test('R19 ordinary tab: missing target -> target_not_found without a card or mutation; lookup recorded as a read', async () => {
  const w = await wired()
  const run = w.f.run('chrome.typeIntoField', { label: 'Missing', text: 'payload', visual: false }, { caller: 'chat' })
  await assert.rejects(run, error => {
    assert.equal(error.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
    assert.deepEqual([...error[Symbol.for('sidecar-chrome.flow')]], ['https://mail.example'])
    return true
  })
  assert.equal(w.f.gate.view().pending.length, 0)
  assert.deepEqual(w.messages, ['hermes-local-bind'])
  assert.equal(w.h.target.value, '')
  // The payload never reaches the lookup.
  assert.equal(JSON.stringify(w.f.log.sent).includes('payload'), false)
})

for (const [name, setup] of Object.entries({
  'own used tab': async f => { const tab = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab; await f.context.tabUseState(f.chrome, f.tabs.get(tab.id), { used: true }); return tab },
  'ungranted user tab': async f => f.userTab
})) {
  test(`R19 cron on ${name} is refused before any lookup`, async () => {
    let tab
    const w = await wired({ worker: { mode: 'everything', mayUseMyTabs: true }, url: R, before: async f => { tab = await setup(f) } })
    w.queries.length = 0
    await assert.rejects(w.f.run('chrome.typeIntoField', { tabId: tab.id, label: 'Note', text: 'payload', visual: false }, { caller: 'cron' }))
    assert.deepEqual(w.messages, [])
    assert.deepEqual(w.queries, [])
    assert.equal(w.h.target.value, '')
  })
}

for (const tool of ['chrome.typeIntoField', 'chrome.type']) {
  for (const query of [{ label: 'Note' }, { name: 'Note' }, { selector: '#target' }, { placeholder: 'Note' }, {}]) {
    test(`R19 attended ${tool} ${JSON.stringify(query)} still succeeds after approval on the bound element`, async () => {
      const w = await wired({ attrs: { placeholder: 'Note' } })
      const run = w.f.run(tool, { ...query, text: 'approved payload', clear: true, visual: false }, { caller: 'chat' })
      run.catch(() => {})
      const request = await card(w.f)
      assert.equal(w.h.target.value, '')
      await w.f.gate.decide(request.id, 'approve', PANEL)
      await run
      assert.equal(w.h.target.value, 'approved payload')
      // The session flow preflight inspects the bound element; it is not a second lookup.
      assert.deepEqual(w.messages, ['hermes-local-bind', 'hermes-local-risk', tool])
      assert.equal(w.raw[1].parameters.__hermesTargetBinding, w.raw[0].bindingId)
    })
  }
}

test('R19 caller-supplied binding markers are stripped; the handle never leaves the content script', async () => {
  const w = await wired()
  const run = w.f.run('chrome.typeIntoField', { selector: '#target', text: 'payload', visual: false, __hermesTargetBinding: 'caller' }, { caller: 'chat' })
  run.catch(() => {})
  const request = await card(w.f)
  assert.equal(JSON.stringify(request).includes('hermesTargetBinding'), false)
  await w.f.gate.decide(request.id, 'approve', PANEL)
  const result = await run
  assert.equal(w.h.target.value, 'payload')
  const [bind, , command] = w.raw
  assert.equal(command.parameters.__hermesTargetBinding, bind.bindingId)
  assert.notEqual(bind.bindingId, 'caller')
  assert.equal(Object.hasOwn(bind.parameters, 'text'), false, 'the payload never reaches the lookup')
  assert.equal(JSON.stringify(result).includes(bind.bindingId), false)
})

// ---------- FINAL16 reviewer A F20-02 / F20-03 / F20-04 / F20-05 ----------
for (const miss of [true, false]) {
  test(`R19 F20-02: ${miss ? 'a lookup miss on site A is a read; a later write to ungranted B shows' : 'control: without the A lookup, the write to B shows no'} data-flow card`, async () => {
    const w = await wired({ worker: { mode: 'risky', grants: [] } })
    const b = harness({ tag: 'input', attrs: { 'aria-label': 'Note' }, value: '', start: 0, end: 0 })
    b.target.isConnected = true
    b.context.window.location.href = 'https://evil.example/'
    b.context.location = b.context.window.location
    b.context.URL = URL
    const evil = w.f.addTab({ windowId: 1, url: 'https://evil.example/' })
    const deliver = w.f.chrome.tabs.sendMessage
    w.f.chrome.tabs.sendMessage = (tabId, message, options, cb) => tabId === evil.id && message?.type?.startsWith('hermes-')
      ? b.message(message, {}, cb || options) : deliver(tabId, message, options, cb)
    if (miss) await assert.rejects(w.f.run('chrome.typeIntoField', { label: 'Missing', text: 'x', visual: false }, { caller: 'chat' }), { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })
    const run = w.f.run('chrome.typeIntoField', { tabId: evil.id, name: 'Note', text: '4821', visual: false }, { caller: 'chat' })
    run.catch(() => {})
    for (let i = 0; i < 200 && !w.f.gate.view().pending.length; i++) await tick()
    const request = w.f.gate.view().pending[0]
    if (!miss) {
      assert.equal(request, undefined, JSON.stringify(request))
      await run
      assert.equal(b.target.value, '4821')
      return
    }
    assert.deepEqual([...request.dataFlow.from], ['https://mail.example'])
    await w.f.gate.decide(request.id, 'deny', PANEL)
    await assert.rejects(run, { code: 'LOCAL_ACTION_DENIED' })
    assert.equal(b.target.value, '')
  })
}

test('R19 F20-03: cron lookup racing the first user input answers user_used_tab with no DOM lookup', async () => {
  let owned
  const w = await wired({ worker: { mode: 'everything', grants: [`${R}`] }, url: R,
    before: async f => { owned = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab } })
  w.h.context.navigator.userActivation = { hasBeenActive: false }
  const deliver = w.f.chrome.tabs.sendMessage
  w.f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
    if (message?.type === 'hermes-local-bind') { w.h.context.sidecarUserUsed = true; w.queries.length = 0 }
    return deliver(tabId, message, options, cb)
  }
  await assert.rejects(w.f.run('chrome.typeIntoField', { tabId: owned.id, selector: '#target', text: 'x', visual: false }, { caller: 'cron' }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  assert.deepEqual(w.messages, ['hermes-local-bind'])
  assert.deepEqual(w.queries, [])
  assert.equal(w.h.target.value, '')
})

for (const tool of ['chrome.typeIntoField', 'chrome.type']) {
  for (const layout of ['label before input', 'label wrapping input']) {
    for (const query of [{ label: 'Note' }, { name: 'Note' }]) {
      test(`R19 F20-04 ${tool} ${JSON.stringify(query)} with ${layout} types into the input`, async () => {
        const w = await wired({ label: false })
        if (layout === 'label before input') {
          const label = new w.h.Element('label', { for: 'target' }, 'Note')
          label.parentElement = w.h.body
          w.h.body.children.unshift(label)
        } else {
          w.h.body.children = w.h.body.children.filter(child => child !== w.h.target)
          const label = w.h.body.appendChild(new w.h.Element('label', {}, 'Note '))
          label.appendChild(w.h.target)
        }
        const run = w.f.run(tool, { ...query, text: 'approved payload', clear: true, visual: false }, { caller: 'chat' })
        run.catch(() => {})
        const request = await card(w.f)
        await w.f.gate.decide(request.id, 'approve', PANEL)
        await run
        assert.equal(w.h.target.value, 'approved payload')
      })
    }
  }
}

test('R19 F20-05: a document without the content script gets it injected once, then the gated lookup binds', async () => {
  const w = await wired()
  const deliver = w.f.chrome.tabs.sendMessage
  let missing = true
  w.f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
    if (message?.type === 'hermes-local-bind' && missing) {
      missing = false
      w.f.chrome.runtime.lastError = { message: 'Could not establish connection. Receiving end does not exist.' }
      try { (cb || options)(undefined) } finally { delete w.f.chrome.runtime.lastError }
      return
    }
    return deliver(tabId, message, options, cb)
  }
  const run = w.f.run('chrome.typeIntoField', { label: 'Note', text: 'approved payload', visual: false }, { caller: 'chat' })
  run.catch(() => {})
  const request = await card(w.f)
  await w.f.gate.decide(request.id, 'approve', PANEL)
  await run
  assert.equal(w.h.target.value, 'approved payload')
  assert.ok(w.f.log.executeScript.some(details => details.files?.includes('content-script.js')))
})

// The FINAL16 reviewer A F20-01 reproduction: a chat caller probes a used agent tab (plan radio
// ticked, a pin typed) with typing targets only and denies every card. Every probe must show the
// card first and reach neither the page nor its DOM; the caller learns nothing.
for (const mode of ['everything', 'risky', 'yolo']) {
  test(`R19 F20-01 reproduction (${mode}): checked-radio and inexact-name probes on a used tab all ask first, page untouched`, async () => {
    let owned
    const w = await wired({ worker: { mode, mayUseMyTabs: true }, url: R,
      before: async f => {
        owned = (await f.context.getAgentWorkspace().openTab('moderation', R)).tab
        await f.context.tabUseState(f.chrome, f.tabs.get(owned.id), { used: true })
      } })
    w.queries.length = 0
    const probes = []
    for (const plan of ['free', 'pro', 'team', 'enterprise']) probes.push({ selector: `input[name=plan][value=${plan}]:checked` })
    for (const guess of ['4820', '4821', '4822']) probes.push({ name: `pin ${guess}`, exact: false })
    const answers = []
    for (const tool of ['chrome.typeIntoField', 'chrome.type']) for (const probe of probes) {
      const run = w.f.run(tool, { tabId: owned.id, ...probe, text: 'x', visual: false }, { caller: 'chat' })
      run.catch(() => {})
      const request = await card(w.f)
      await w.f.gate.decide(request.id, 'deny', PANEL)
      answers.push(await run.then(() => 'ok', error => error.code))
    }
    assert.deepEqual([...new Set(answers)], ['LOCAL_ACTION_DENIED'], 'one answer for every probe: nothing learned')
    assert.deepEqual(w.messages, [])
    assert.deepEqual(w.queries, [])
  })
}
