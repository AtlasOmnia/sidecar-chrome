// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test')
const assert = require('node:assert/strict')
const harness = require('./fixtures/field-redaction-harness')
for (const type of ['keydown', 'beforeinput', 'input', 'pointerdown', 'mousedown', 'touchstart', 'paste', 'drop', 'compositionstart']) {
  for (const trusted of [false, true]) test(`R15 ${type} trusted=${trusted} in child frame`, async () => {
    const h = harness({attrs: {}, value: 'PRIVATE_MARKER', nested: true})
    h.context.navigator.userActivation = {hasBeenActive: false}
    let messages = 0
    h.context.chrome.runtime.sendMessage = (message, cb) => {
      assert.equal(message.type, 'sidecar:tab-user-used'); messages++; cb({ok:true})
    }
    h.listeners[type]({isTrusted: trusted})
    if (trusted) {
      await assert.rejects(h.send('chrome.selection.get', {__hermesQuarantineRead:true}), {code:'LOCAL_ACTION_USER_USED_TAB'})
      assert.ok(messages > 0)
    } else {
      assert.ok(await h.send('chrome.selection.get', {__hermesQuarantineRead:true}))
      assert.equal(messages, 0)
    }
  })
}
