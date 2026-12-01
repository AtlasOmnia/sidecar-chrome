// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Live 2026-11-30: a new OWA compose body is [empty div, div#Signature]. draft_new must keep the signature,
// write the body above it, and verify only the text it wrote - also when OWA adds the signature after typing.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadOwa } = require('./fixtures/owa-dom')

for (const signature of ['open', 'late']) {
  test(`R36b draft_new keeps the compose signature (${signature}) and writes the body above it`, async () => {
    const h = loadOwa({ signature })
    const created = await h.send('chrome.mail.draftNew', { subject: 'S', body: 'Hello there.' })
    assert.match(created.draftId, /^d-[0-9a-f]{24}$/)
    const body = h.dom.doc.querySelector('[role="textbox"][contenteditable="true"]')
    assert.equal(body.querySelectorAll('#Signature').length, 1, 'one signature kept')
    assert.match(body.textContent, /^Hello there\.[\s\S]*Pat Example/)
    assert.equal(h.owa.events.sent, 0)
  })
}
