// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const sourcePath = process.env.F05_SOURCE || path.resolve(__dirname, '../content-script.js')
const { sanitizeToolResult, REDACTED_VALUE } = require(sourcePath)

const harness = require('./fixtures/field-redaction-harness')

const sensitivityCases = [
  ['password', { type: 'password' }],
  ['cc-number', { autocomplete: 'section-checkout cc-number' }],
  ['one-time-code', { autocomplete: 'one-time-code' }],
  ['name', { name: 'api_key' }],
  ['class', { class: 'secret-field' }],
  ['label', { 'aria-label': 'Password' }],
  ['explicit marker', { 'data-sensitive': 'true' }]
]

for (const [name, attrs] of sensitivityCases) {
  test(`F05 selection.get message redacts ${name} field and retains offsets`, async () => {
    const h = harness({ tag: 'input', attrs })
    const result = await h.send('chrome.selection.get', { selector: '#target' })
    assert.equal(result.selection.text, REDACTED_VALUE)
    assert.equal(result.selection.start, 2)
    assert.equal(result.selection.end, 9)
    assert.equal(result.selection.textMeta.redacted, true)
    assert.equal(result.selection.textMeta.length, 7)
  })
}

test('F05 exact reviewer sanitizer shape: sensitive element sibling selection', () => {
  const result = sanitizeToolResult('chrome.selection.get', {
    element: { tagName: 'input', type: 'text', name: 'password', value: 'fixture-secret-953' },
    selection: { start: 2, end: 9, text: 'xture-s' }
  })
  assert.equal(result.element.value, REDACTED_VALUE)
  assert.equal(result.selection.text, REDACTED_VALUE)
})

test('F05 selection.set response does not disclose newly selected secret', async () => {
  const h = harness()
  const result = await h.send('chrome.selection.set', { selector: '#target', start: 1, end: 5 })
  assert.equal(result.changed, true)
  assert.equal(result.selection.text, REDACTED_VALUE)
  assert.equal(result.selection.textMeta.length, 4)
})

for (const command of ['chrome.findElement', 'chrome.waitForSelector', 'chrome.accessibility.snapshot', 'chrome.dom.snapshot']) {
  test(`F05 ${command} hides textarea current and default text, including ancestor names`, async () => {
    const h = harness({ text: 'default-fixture-671', value: 'current-fixture-289' })
    h.body.setAttribute('role', 'group')
    const result = await h.send(command, { selector: '#target', includeHidden: true })
    const serialized = JSON.stringify(result)
    assert.ok(!serialized.includes('current-fixture-289'))
    assert.ok(!serialized.includes('default-fixture-671'))
    assert.ok(serialized.includes(REDACTED_VALUE))
  })
}

function setDocumentSelection(h, elements, text = 'prefix partial suffix') {
  h.doc.activeElement = h.body
  h.selection.rangeCount = 1
  h.selection.anchorNode = elements[0]
  h.selection.focusNode = elements.at(-1)
  h.selection.toString = () => text
  h.selection.getRangeAt = () => ({ intersectsNode: node => elements.includes(node) })
}

test('F05 document range spanning sensitive control redacts the entire selection', async () => {
  const h = harness()
  setDocumentSelection(h, [h.body, h.target])
  const result = await h.send('chrome.selection.get')
  assert.equal(result.selection.text, REDACTED_VALUE)
})

test('F05 sensitive contenteditable descendant selection is redacted', async () => {
  const h = harness({ tag: 'div', attrs: { contenteditable: 'true', 'data-sensitive': 'true' }, text: 'secret-editable-812' })
  const child = h.target.appendChild(new h.Element('span', {}, 'partial'))
  setDocumentSelection(h, [child], 'part')
  const result = await h.send('chrome.selection.get', { selector: '#target' })
  assert.equal(result.selection.text, REDACTED_VALUE)
})

test('F05 clipboard reads redact partial sensitive selection', async () => {
  const h = harness()
  const result = await h.send('chrome.clipboard.readText')
  assert.equal(result.text, REDACTED_VALUE)
  assert.equal(result.textLength, 7)
})

test('F05 prior sensitive clipboard remains protected after focus and value change', async () => {
  const h = harness()
  h.doc.activeElement = h.body
  h.target.value = ''
  const result = await h.send('chrome.clipboard.readText')
  assert.equal(result.text, REDACTED_VALUE)
})

test('F05 nested frame message returns only redacted selection text', async () => {
  const h = harness({ nested: true })
  assert.equal((await h.send('chrome.selection.get')).selection.text, REDACTED_VALUE)
  const snapshot = await h.send('chrome.accessibility.snapshot')
  assert.equal(snapshot.frame.depth, 1)
  assert.equal(snapshot.frame.isTop, false)
})

test('F05 deep active element in open shadow root retains sensitivity', async () => {
  const h = harness()
  const host = h.body.appendChild(new h.Element('div'))
  h.body.children = h.body.children.filter(e => e !== h.target)
  h.target.parentElement = null
  const shadow = { host, activeElement: h.target, querySelectorAll: () => [h.target] }
  h.target.root = shadow
  host.shadowRoot = shadow
  h.doc.activeElement = host
  assert.equal((await h.send('chrome.selection.get')).selection.text, REDACTED_VALUE)
})

test('F05 ordinary field/document selections stay unchanged; clipboard provenance fails closed', async () => {
  const h = harness({ attrs: { name: 'search' }, value: 'public selection', text: 'public default', start: 0, end: 6 })
  const field = await h.send('chrome.selection.get')
  assert.equal(field.selection.text, 'public')
  assert.equal(field.selection.textMeta, undefined)
  assert.equal((await h.send('chrome.clipboard.readText')).text, REDACTED_VALUE)
  setDocumentSelection(h, [h.body], 'ordinary document text')
  assert.equal((await h.send('chrome.selection.get')).selection.text, 'ordinary document text')
  assert.equal((await h.send('chrome.findElement', { selector: '#target' })).element.value, 'public selection')
})

// chrome.evaluate no longer runs in the content-script world (F-21), so a stubbed command handler
// stands in for arbitrary page-derived output at the common response boundary.
test('F05 error responses cannot disclose sensitive page strings', async () => {
  const h = harness()
  h.context.runFindElement = () => { throw new Error(h.target.value) }
  await assert.rejects(h.send('chrome.findElement', { selector: '#target' }), error => {
    assert.equal(error.message, REDACTED_VALUE)
    return true
  })
})

test('F05 open-shadow ARIA label sensitivity uses the local root', async () => {
  const h = harness({ attrs: { 'aria-labelledby': 'local-label', name: 'search' } })
  const host = h.body.appendChild(new h.Element('div'))
  const label = new h.Element('span', { id: 'local-label' }, 'Password')
  h.body.children = h.body.children.filter(e => e !== h.target)
  h.target.parentElement = null
  const shadow = { host, activeElement: h.target, querySelectorAll: () => [h.target, label],
    getElementById: id => id === 'local-label' ? label : null }
  h.target.root = shadow
  label.root = shadow
  host.shadowRoot = shadow
  h.doc.activeElement = host
  assert.equal((await h.send('chrome.selection.get')).selection.text, REDACTED_VALUE)
})

// Additional same-class bypasses found during the text-output audit.
test('F05 nested snapshot selection siblings use the shared sanitizer', () => {
  const result = sanitizeToolResult('chrome.accessibility.snapshot', { frames: [{ snapshot: {
    element: { tagName: 'textarea', autocomplete: 'cc-csc' },
    selection: { text: 'partial-fixture', start: 1, end: 4 }
  } }] })
  assert.equal(result.frames[0].snapshot.selection.text, REDACTED_VALUE)
})

test('F05 marked sensitive ancestor protects descendant values and HTML', async () => {
  const h = harness({ attrs: { name: 'search' } })
  h.body.setAttribute('data-sensitive', 'true')
  for (const command of ['chrome.findElement', 'chrome.dom.snapshot', 'chrome.selection.get']) {
    const result = await h.send(command, { selector: '#target' })
    assert.ok(!JSON.stringify(result).includes('fixture-secret-953'), command)
    if (result.element?.value) assert.equal(result.element.value, REDACTED_VALUE)
    if (result.selection) assert.equal(result.selection.text, REDACTED_VALUE)
  }
})

test('F05 escaped HTML attribute mirrors cannot reveal sensitive values', async () => {
  const secret = '<fixture&"secret-736>'
  const h = harness({ value: secret, attrs: { autocomplete: 'cc-number', 'data-mirror': secret }, start: 0, end: secret.length })
  const result = await h.send('chrome.dom.snapshot')
  assert.ok(!result.html.includes('fixture&amp;'))
  assert.ok(!result.html.includes('secret-736'))
})

test('F05 long textarea defaults cannot leak truncated accessible names/previews', async () => {
  const secret = 'default-long-'.repeat(50)
  const h = harness({ text: secret })
  const result = await h.send('chrome.accessibility.snapshot')
  assert.ok(!JSON.stringify(result).includes('default-long-'))
})

test('F05 multiple document ranges check interior controls, not only endpoints', async () => {
  const h = harness()
  setDocumentSelection(h, [h.body], 'public plus private')
  h.selection.rangeCount = 2
  h.selection.getRangeAt = i => ({ intersectsNode: node => i === 1 && node === h.target })
  assert.equal((await h.send('chrome.selection.get')).selection.text, REDACTED_VALUE)
})

test('F05 detached selection ranges fail closed', async () => {
  const h = harness()
  setDocumentSelection(h, [h.body], 'unknown partial')
  h.selection.getRangeAt = () => { throw new Error('Detached range') }
  assert.equal((await h.send('chrome.selection.get')).selection.text, REDACTED_VALUE)
})

test('F05 document selection retargeted to a sensitive shadow host fails closed', async () => {
  const h = harness()
  const host = h.body.appendChild(new h.Element('div'))
  h.body.children = h.body.children.filter(e => e !== h.target)
  h.target.parentElement = null
  const shadow = { host, querySelectorAll: () => [h.target] }
  h.target.root = shadow
  host.shadowRoot = shadow
  setDocumentSelection(h, [host], 'shadow partial')
  assert.equal((await h.send('chrome.selection.get')).selection.text, REDACTED_VALUE)
})

test('F05 public open-shadow active selection is unchanged', async () => {
  const h = harness({ attrs: { name: 'search' }, value: 'public-shadow', start: 0, end: 6 })
  const host = h.body.appendChild(new h.Element('div'))
  h.body.children = h.body.children.filter(e => e !== h.target)
  h.target.parentElement = null
  const shadow = { host, activeElement: h.target, querySelectorAll: () => [h.target] }
  h.target.root = shadow
  host.shadowRoot = shadow
  h.doc.activeElement = host
  assert.equal((await h.send('chrome.selection.get')).selection.text, 'public')
})

test('F05 direct evaluate string aliases are scrubbed by the common response boundary', async () => {
  const h = harness()
  h.context.runFindElement = () => ({ result: h.target.value })
  const result = await h.send('chrome.findElement', { selector: '#target' })
  assert.equal(result.result, REDACTED_VALUE)
})

test('F05 known sensitive values in response aliases and arrays are redacted', async () => {
  const h = harness()
  h.context.runFindElement = () => ({ result: [h.target.value, { alias: h.target.value }] })
  const result = await h.send('chrome.findElement', { selector: '#target' })
  assert.equal(result.result[0], REDACTED_VALUE)
  assert.equal(result.result[1].alias, REDACTED_VALUE)
})
