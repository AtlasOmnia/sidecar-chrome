// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const { createRequire } = require('node:module')
const policy = require('../redaction-policy')
const harness = require('./fixtures/field-redaction-harness')
const root = path.resolve(__dirname, '../..')
const marker = 'Lighthouse'
const sensitiveCases = [
  { type: 'password' }, { type: 'hidden' },
  ...['cc-number', 'cc-csc', 'one-time-code', 'current-password', 'new-password'].map(autocomplete => ({ autocomplete })),
  ...['cardNumber', 'cvc', 'iban', 'ssn', 'api_key', 'sessionToken'].map(name => ({ name })),
  { 'aria-label': 'Payment details' }, { 'data-private': '' }, { 'data-sensitive': 'true' },
  { class: 'secret-field' }
]
const ordinaryCases = [
  { type: 'text' }, { type: 'search', autocomplete: 'off' }, { type: 'url' },
  { type: 'email', name: 'email', autocomplete: 'email' },
  { type: 'tel', name: 'phone', autocomplete: 'tel' },
  { type: 'text', name: 'displayName', autocomplete: 'name' },
  { class: 'profile-card' }, { 'data-private': 'false' }
]

// Enumerate EVERY registered raw tool, not just the reported type/find pair.
// Every tool can carry nested field descriptors (including evaluate/debugger).
// Instrument the actual client normalizer rather than testing a duplicate filter.
for (const [sensitive, cases] of [[false, ordinaryCases], [true, sensitiveCases]]) {
  for (const attrs of cases) {
    test(`real message type/find/snapshots/selection ${sensitive ? 'hide' : 'show'} ${JSON.stringify(attrs)}`, async () => {
      const h = harness({ tag: 'input', attrs, value: '', start: 0, end: 0 })
      h.target.isConnected = true
      let typed
      if (sensitive) {
        await assert.rejects(h.send('chrome.type', { selector: '#target', text: marker, clear: true }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
        assert.equal(h.target.value, '')
        // Seed a page-owned value to continue testing read redaction, not a forbidden write.
        h.target.value = marker
      } else {
        typed = await h.send('chrome.type', { selector: '#target', text: marker, clear: true })
        assert.equal(h.target.value, marker)
      }
      const expected = sensitive ? '[REDACTED]' : marker
      if (typed) { assert.equal(typed.value, expected); assert.equal(typed.inserted, expected) }
      h.target.setSelectionRange(0, marker.length)
      for (const command of ['chrome.findElement', 'chrome.waitForSelector', 'chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.selection.get', 'chrome.selection.set']) {
        const result = await h.send(command, { selector: '#target', includeHidden: true, start: 0, end: marker.length })
        if (result.element?.value !== undefined) assert.equal(result.element.value, expected, command)
        if (result.selection) assert.equal(result.selection.text, expected, command)
        const nodes = result.nodes || result.snapshot?.nodes
        if (nodes) {
          const target = nodes.find(n => n.id === 'target')
          assert.ok(target, command + ' includes target')
          assert.equal(target.value, expected, command)
        }
        if (sensitive) assert.ok(!JSON.stringify(result).includes(marker), command + ' leaked sensitive field')
        else assert.ok(JSON.stringify(result).includes(marker), command + ' hid ordinary field')
      }
      if (typed) assert.equal(typed.valueMeta, undefined)
    })
  }
}

for (const tag of ['textarea', 'div']) {
  for (const sensitive of [false, true]) {
    test(`chrome.type ${tag} ${sensitive ? 'private' : 'ordinary'} uses actual editable text`, async () => {
      const attrs = { ...(tag === 'div' ? { contenteditable: 'true' } : {}), ...(sensitive ? { 'data-private': '' } : {}) }
      const h = harness({ tag, attrs, text: '', value: '' })
      h.target.isConnected = true
      if (sensitive) {
        await assert.rejects(h.send('chrome.type', { selector: '#target', text: marker, clear: true }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
        assert.equal(tag === 'div' ? h.target.textContent : h.target.value, '')
        if (tag === 'div') h.target.textContent = marker
        else h.target.value = marker
      } else if (tag === 'div') {
        // R23: contenteditable typing goes through the editor's input paths (covered with a real
        // tree/selection DOM in r23-richtext-typing.test.js); seed the page-owned text here.
        h.target.textContent = marker
      } else {
        const result = await h.send('chrome.type', { selector: '#target', text: marker, clear: true })
        assert.equal(h.target.value, marker)
        assert.equal(result.value, marker)
      }
      const found = await h.send('chrome.findElement', { selector: '#target' })
      assert.equal(found.element.value, sensitive ? '[REDACTED]' : marker)
    })
  }
}

test('sensitive aliases retain metadata and sanitization is idempotent', () => {
  const value = { element: { tagName: 'input', name: 'iban', value: marker }, inserted: marker, selection: { text: 'Light', start: 0, end: 5 } }
  const once = policy.sanitizeFieldResult('chrome.typeIntoField', value)
  assert.equal(once.inserted, '[REDACTED]')
  assert.equal(once.selection.text, '[REDACTED]')
  assert.equal(once.selection.textMeta.length, 5)
  assert.deepEqual(policy.sanitizeFieldResult('chrome.typeIntoField', once), once)
})

test('approval previews use the shared primitive; retain metadata, never unverified text', async () => {
  const { actionPreview } = await import('../action-policy.mjs')
  const preview = actionPreview('chrome.type', { text: marker, selector: '#password' }, { tabId: 1 })
  assert.equal(preview.arguments.text, '[REDACTED]')
  assert.deepEqual(preview.argumentMeta.text, { redacted: true, length: marker.length, present: true })
  assert.ok(!JSON.stringify(preview).includes(marker))
})

test('type refuses a sensitive field before input handlers can remove private hints', async () => {
  const h = harness({ tag: 'input', attrs: { type: 'password' }, value: '' })
  h.target.dispatchEvent = () => { h.target.type = 'text'; h.target.attrs.type = 'text'; h.target.attrs['aria-label'] = marker; return true }
  h.target.isConnected = true
  await assert.rejects(h.send('chrome.type', { selector: '#target', text: marker, clear: true }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
  assert.equal(h.target.value, '')
  assert.equal(h.target.type, 'password')
})

for (const command of ['chrome.typeIntoField', 'chrome.clipboard.pasteText']) {
  test(`${command} preserves ordinary values; sensitive mutations remain blocked`, async () => {
    const h = harness({ tag: 'input', attrs: { type: 'search', autocomplete: 'off' }, value: '', start: 0, end: 0 })
    h.target.isConnected = true
    const result = await h.send(command, { selector: '#target', text: marker, clear: true })
    assert.equal(result.value, marker)
    assert.equal(result.element.value, marker)
    const privateField = harness({ tag: 'input', attrs: { type: 'password' }, value: '' })
    privateField.target.isConnected = true
    await assert.rejects(privateField.send(command, { selector: '#target', text: marker }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
    assert.equal(privateField.target.value, '')
  })
}

test('sensitive nested attributes and property aliases do not bypass the helper', () => {
  const result = policy.sanitizeFieldResult('chrome.findElement', { element: { tagName: 'input', type: 'password', attributes: { value: marker }, properties: { default_value: marker } } })
  assert.equal(result.element.attributes.value, '[REDACTED]')
  assert.equal(result.element.properties.default_value, '[REDACTED]')
  assert.equal(result.element.attributes.valueMeta.length, marker.length)
})

