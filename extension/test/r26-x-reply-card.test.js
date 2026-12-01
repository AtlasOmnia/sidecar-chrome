// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R26: X's reply composer (x.com/compose/post?in_reply_to=...) with a link card. The reply
// <form> holds the "Post your reply" textarea, a "Remove card preview" button, toolbar buttons,
// an aria-hidden input[type=file] and the Reply button; the aria-hidden page behind it holds the
// "What's happening?" textarea, a search combobox (+ an unlabelled "-hidden-input") and another
// file input. The button label "Remove card preview" contains the payment word "card", and the
// sensitive-page check ran the field-name heuristic over every form element, buttons included,
// so every button click on the page became sensitive and a granted cron click needed approval.
// Buttons are not data-entry fields; real password/payment/OTP fields still make a page sensitive.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadRichTextHarness } = require('./fixtures/richtext-dom')

function xReply({ extraField = null, extraInForm = null } = {}) {
  const h = loadRichTextHarness(dom => {
    const el = dom.el
    const background = dom.body.appendChild(el('div', { id: 'react-root', 'aria-hidden': 'true' }))
    background.appendChild(el('textarea', { 'aria-label': "What's happening?", placeholder: "What's happening?" }))
    background.appendChild(el('input', { type: 'file', 'aria-hidden': 'true' }))
    background.appendChild(el('input', { id: 'base-ui-_R_3abid68ml56_', role: 'combobox', 'aria-label': 'Search query', placeholder: 'Search', autocomplete: 'off' }))
    background.appendChild(el('input', { id: 'base-ui-_R_3abid68ml56_-hidden-input', 'aria-hidden': 'true' }))
    if (extraField) dom.body.appendChild(el('input', extraField))
    const dialog = dom.body.appendChild(el('div', { role: 'dialog', 'aria-modal': 'true' }))
    const form = dialog.appendChild(el('form', { action: 'https://x.com/compose/post?in_reply_to=1000000000000000001' }))
    const textarea = form.appendChild(el('textarea', { 'aria-label': 'Post your reply', placeholder: 'Post your reply' }))
    const card = form.appendChild(el('div', { class: 'card' }))
    card.appendChild(el('a', { href: 'https://www.reddit.com/r/x/comments/1/' }, 'reddit.com'))
    const removeCard = card.appendChild(el('button', { type: 'button', id: 'base-ui-_r_11i_', 'aria-label': 'Remove card preview', 'data-slot': 'xds-button' }))
    const addMedia = form.appendChild(el('button', { type: 'button', 'aria-label': 'Add media' }))
    const file = form.appendChild(el('input', { type: 'file', 'aria-hidden': 'true' }))
    const extra = extraInForm ? form.appendChild(el('input', extraInForm)) : null
    const reply = form.appendChild(el('button', { type: 'button', id: 'reply', 'data-slot': 'xds-button' }, 'Reply'))
    form.elements = [textarea, removeCard, addMedia, file, ...(extra ? [extra] : []), reply]
    for (const node of form.elements) node.form = form
    return { form, reply, removeCard }
  }, { href: 'https://x.com/compose/post?in_reply_to=1000000000000000001' })
  h.context.URL = URL // the risk preflight parses the page and link origins
  return h
}

const risk = (h, parameters = { role: 'button', name: 'Reply' }) => new Promise(resolve =>
  h.message({ type: 'hermes-local-risk', commandId: 'chrome.click', parameters }, {}, response => resolve(response.result)))

test('R26 Reply in X reply compose with a link card is a routine (grant-coverable) click, not sensitive', async () => {
  const h = xReply()
  const result = await risk(h)
  assert.equal(result.sensitive, false)
  assert.equal(result.destination, null)
  assert.equal(result.risky, false)
})

test('R26 a button whose label holds a payment word does not make the page sensitive', () => {
  const h = xReply()
  assert.equal(h.context.hasSensitivePageControls(h.form), false)
  // The field-name heuristic itself is unchanged: the same label on a data-entry field is sensitive.
  assert.equal(h.context.localSensitiveControl(h.removeCard), true)
})

test('R26 a visible password field on the page still makes the Reply click sensitive', async () => {
  const h = xReply({ extraField: { type: 'password', id: 'pw' } })
  assert.deepEqual({ ...(await risk(h)) }.sensitive, true)
})

test('R26 a card-number field in the reply form still makes the Reply click sensitive', async () => {
  for (const extraInForm of [{ type: 'text', name: 'cardnumber' }, { type: 'text', autocomplete: 'cc-number' }, { type: 'text', autocomplete: 'one-time-code' }, { type: 'text', 'data-sensitive': '' }]) {
    const h = xReply({ extraInForm })
    assert.equal((await risk(h)).sensitive, true, JSON.stringify(extraInForm))
  }
})

test('R26 a hidden password or explicitly sensitive input still counts (no hidden-field exemption)', async () => {
  for (const extraInForm of [{ type: 'password', 'aria-hidden': 'true' }, { type: 'hidden', name: 'card_number' }]) {
    const h = xReply({ extraInForm })
    assert.equal((await risk(h)).sensitive, true, JSON.stringify(extraInForm))
  }
})

// R27 (0.2.1 review F1) narrowed this exemption: only NON-SUBMIT buttons and file inputs are exempt. Submit
// buttons, image inputs, fieldsets and other form-associated elements count again (hosted-field checkouts).
test('R26/R27 non-submit buttons and file inputs are not page-sensitivity signals; submit-capable controls are', () => {
  const h = xReply()
  const el = h.dom.el
  for (const attrs of [{ type: 'button', 'aria-label': 'Pay with card' }, { type: 'reset', name: 'password' }, { type: 'file', name: 'card_scan' }]) {
    const node = el('input', attrs)
    assert.equal(h.context.isPageSensitivityField(node), false, JSON.stringify(attrs))
  }
  assert.equal(h.context.isPageSensitivityField(el('button', { type: 'button', 'aria-label': 'Remove card preview' })), false)
  for (const attrs of [{ type: 'submit', 'aria-label': 'Card' }, { type: 'image', alt: 'card' }]) assert.equal(h.context.isPageSensitivityField(el('input', attrs)), true, JSON.stringify(attrs))
  assert.equal(h.context.isPageSensitivityField(el('button', { 'aria-label': 'Remove card preview' })), true, 'a button without type is a submit button')
  for (const tag of ['textarea', 'select', 'fieldset']) assert.equal(h.context.isPageSensitivityField(el(tag)), true, tag)
  for (const attrs of [{}, { type: 'text' }, { type: 'password' }, { type: 'hidden' }, { type: 'email' }]) assert.equal(h.context.isPageSensitivityField(el('input', attrs)), true, JSON.stringify(attrs))
  assert.equal(h.context.isPageSensitivityField(el('div', { contenteditable: 'true' })), true)
  assert.equal(h.context.isPageSensitivityField(el('div', { role: 'textbox' })), true)
})
