// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const harness = require('./fixtures/field-redaction-harness')
for (const active of [true, undefined]) test(`R14 serialization refuses activation ${active} with marker only`, async () => {
  const h = harness({ attrs: {}, value: 'R14_PRIVATE_MARKER' })
  h.context.navigator.userActivation = { hasBeenActive: active }
  await assert.rejects(h.send('chrome.selection.get', { __hermesQuarantineRead: true }), { code: active === true ? 'LOCAL_ACTION_USER_USED_TAB' : 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
})
test('R14 approved attended read is a positive control', async () => {
  const h = harness({ attrs: {}, value: 'R14_PRIVATE_MARKER', start: 0, end: 18 })
  h.context.navigator.userActivation = { hasBeenActive: true }
  const result = await h.send('chrome.selection.get', { __hermesQuarantineRead: true, __hermesReadApproved: true })
  assert.match(JSON.stringify(result), /R14_PRIVATE_MARKER/)
})
test('R14 activation after handler begins is checked again before serialization', async () => {
  const h = harness({ attrs: {}, value: 'R14_PRIVATE_MARKER' })
  let active = false
  h.context.navigator.userActivation = { get hasBeenActive() { return active } }
  // The selected value is sampled by the handler after the initial guard.
  Object.defineProperty(h.target, 'selectionStart', { get() { active = true; return 0 } })
  await assert.rejects(h.send('chrome.selection.get', { __hermesQuarantineRead: true }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
})
