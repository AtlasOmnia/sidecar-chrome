// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R35 (0.4.4): the real Outlook ribbon at 1280px keeps a second, CSS-hidden copy of the "New" button (a toolbar
// measuring copy, visibility:hidden on an ancestor). draft_new must ignore hidden copies and use the visible one.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadOwa } = require('./fixtures/owa-dom')

test('R35 draft_new ignores a CSS-hidden duplicate New button and clicks the visible one', async () => {
  const h = loadOwa()
  const real = h.owa.newMail
  const measure = h.dom.el('div', {}, h.dom.el('button', { type: 'button', 'aria-label': 'New' }, 'New'))
  measure.css = { visibility: 'hidden' }
  real.parentElement.insertBefore(measure, real)
  const created = await h.send('chrome.mail.draftNew', { subject: 'Walk', body: 'Thursday works.' })
  assert.match(created.draftId, /^d-[0-9a-f]{24}$/)
  assert.equal(h.owa.events.draftsCreated, 1)
  assert.equal(h.owa.events.sent, 0)
})

test('R35 two visible New buttons stay ambiguous: no compose is opened', async () => {
  const h = loadOwa()
  const real = h.owa.newMail
  real.parentElement.insertBefore(h.dom.el('button', { type: 'button', 'aria-label': 'New' }, 'New'), real)
  const error = await h.send('chrome.mail.draftNew', { body: 'x' }).catch(e => e)
  assert.equal(error.code, 'MAIL_OP_FAILED')
  assert.equal(h.owa.events.draftsCreated, 0)
})
