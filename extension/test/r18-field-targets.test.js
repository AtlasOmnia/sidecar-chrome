// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const harness = require('./fixtures/field-redaction-harness')
const { workerFixture } = require('./fixtures/fake-chrome')

for (const tool of ['chrome.typeIntoField', 'chrome.type']) {
  for (const query of [{ label: 'Note' }, { name: 'Note' }, { placeholder: 'Note' }, { role: 'textbox' }, { selector: '#target' }, {}]) {
    test(`R18 ${tool} targets ${JSON.stringify(query)} independently of inserted text`, async () => {
      const h = harness({ tag: 'input', attrs: { placeholder: 'Note' }, value: '', start: 0, end: 0 })
      h.target.isConnected = true
      h.body.appendChild(new h.Element('label', { for: 'target' }, 'Note'))
      await h.send(tool, { ...query, text: 'different inserted payload', clear: true })
      assert.equal(h.target.value, 'different inserted payload')
    })
  }
}

test('R18 nodeId lookup and the target binding are read-only and share typing resolution (R19 bind)', async () => {
  const h = harness({ tag: 'input', attrs: { 'aria-label': 'Note' }, value: '', start: 0, end: 0 })
  h.target.isConnected = true
  const found = await h.send('chrome.findElement', { selector: '#target' })
  const parameters = { nodeId: found.element.nodeId, text: 'payload' }
  const bind = (bindingId, query) => new Promise(resolve => h.message({ type: 'hermes-local-bind', bindingId, commandId: 'chrome.typeIntoField', parameters: query }, {}, resolve))
  assert.equal((await bind('n1', { nodeId: found.element.nodeId })).success, true)
  assert.equal(h.target.value, '')
  assert.equal((await bind('n2', { label: 'Missing' })).error.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
  await h.send('chrome.typeIntoField', { ...parameters, __hermesTargetBinding: 'n1' }, { bind: false })
  assert.equal(h.target.value, 'payload')
})

test('R18 invalid schema arguments never request approval across gated tools', async () => {
  const f = await workerFixture({ mode: 'everything' })
  for (const [tool, args] of [
    ['chrome.typeIntoField', { label: 'Note', text: 5 }],
    ['chrome.type', { text: null }], ['chrome.click', { selector: 7 }],
    ['chrome.tabs.activate', { tabId: '7' }], ['chrome.navigate', { url: 5 }],
    ['chrome.clipboard.writeText', { text: 7 }]
  ]) {
    await assert.rejects(f.run(tool, args, { caller: 'chat' }), { code: 'invalid_args' })
    assert.equal(f.gate.view().pending.length, 0)
  }
  assert.equal(f.log.sent.length, 0)
})

for (const query of [{ label: 'Note' }, { name: 'Note' }]) {
  test(`R18 real worker → content listener approved ${JSON.stringify(query)}`, async () => {
    const f = await workerFixture({ mode: 'everything' })
    const h = harness({ tag: 'input', attrs: {}, value: '', start: 0, end: 0 })
    h.target.isConnected = true
    h.body.appendChild(new h.Element('label', { for: 'target' }, 'Note'))
    h.context.window.location.href = f.userTab.url
    h.context.location = h.context.window.location
    const original = f.chrome.tabs.sendMessage
    f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
      if (['hermes-local-bind', 'hermes-local-risk', 'hermes-command'].includes(message.type)) return h.message(message, {}, cb)
      return original(tabId, message, options, cb)
    }
    const run = f.run('chrome.typeIntoField', { ...query, text: 'approved payload', clear: true, visual: false }, { caller: 'chat' })
    run.catch(() => {})
    for (let i = 0; i < 100 && !f.gate.view().pending.length; i++) await new Promise(resolve => setImmediate(resolve))
    assert.equal(h.target.value, '')
    assert.equal(f.gate.view().pending.length, 1)
    await f.gate.decide(f.gate.view().pending[0].id, 'approve', require('./fixtures/fake-chrome').PANEL)
    await run
    assert.equal(h.target.value, 'approved payload')
  })
}

test('R18 unusable typing target is rejected before an approval card (R19: target_not_found from the gated lookup)', async () => {
  const f = await workerFixture({ mode: 'everything' })
  const original = f.chrome.tabs.sendMessage
  f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
    if (message.type === 'hermes-local-bind') return cb({ success: false, error: { code: 'LOCAL_ACTION_TARGET_NOT_FOUND', message: 'No matching field' } })
    return original(tabId, message, options, cb)
  }
  const run = f.run('chrome.typeIntoField', { label: 'Missing', text: 'payload' }, { caller: 'chat' })
  run.catch(() => {})
  for (let i = 0; i < 40; i++) await new Promise(resolve => setImmediate(resolve))
  const cards = f.gate.view().pending
  for (const card of cards) await f.gate.decide(card.id, 'deny', require('./fixtures/fake-chrome').PANEL)
  await assert.rejects(run, { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })
  assert.equal(cards.length, 0)
})
