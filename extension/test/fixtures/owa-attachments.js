// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R36 synthetic confirmed shapes: direct first non-image document input -> compose listbox/option.
const { loadOwa } = require('./owa-dom')
const sizeLabel = size => size < 1024 ? `${size} bytes` : `${Math.ceil(size / 1024)} KB`
async function attachmentPage(mode = 'ok', saveControl = true) {
  const h = loadOwa({ saveControl, background: true, attachmentMode: mode })
  h.context.atob = s => Buffer.from(s, 'base64').toString('binary')
  h.context.File = class { constructor(parts, name, opts) { this.name = name; this.type = opts.type; this.size = parts.reduce((n, p) => n + p.length, 0) } }
  h.context.DataTransfer = class { constructor() { this.files = []; this.items = { add: f => this.files.push(f) } } }
  const draft = await h.send('chrome.mail.draftNew', { subject: 'Attachment fixture' })
  const root = h.owa.composes()[0]
  const chips = root.querySelector('[role="listbox"][aria-label="file attachments"]')
  const status = root.querySelector('[data-testid="fixture-attachment-status"]')
  const inputs = [...h.dom.body.querySelectorAll('input[type="file"][data-testid="local-computer-filein"]')]
  const input = inputs[1]
  let picker = 0
  for (const candidate of inputs) candidate.click = () => { picker++ }
  if (mode === 'no-input') for (const candidate of inputs) candidate.removeAttribute('data-testid')
  const attach = h.owa.ribbon.querySelector('button[aria-label="Attach file"]')
  return { h, root, chips, status, input, inputs, attach, draftId: draft.draftId,
    count: () => h.owa.events.uploads?.length || 0, picker: () => picker }
}
module.exports = { attachmentPage, sizeLabel }
