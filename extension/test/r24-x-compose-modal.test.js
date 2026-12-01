// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R24: X's compose modal (x.com/compose/post). The composer is a plain <textarea
// aria-label="What's happening?"> inside `div.pointer-events-none fixed inset-0` > `div.contents`
// > `div.pointer-events-none` wrappers whose dialog content sets pointer-events:auto again, while
// the timeline behind the modal (aria-hidden="true") holds a second textarea with the same name
// and a sidebar Post button. Lookups must follow the accessibility tree and only the element's own
// pointer-events decides interactivity.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadRichTextHarness } = require('./fixtures/richtext-dom')

const NAME = "What's happening?"

function xCompose({ dialogPointerEvents = 'auto', backgroundAttr = { 'aria-hidden': 'true' } } = {}) {
  return loadRichTextHarness(dom => {
    const el = dom.el
    const background = dom.body.appendChild(el('div', { id: 'react-root', ...backgroundAttr }))
    const sidebarPost = background.appendChild(el('nav')).appendChild(el('button', { id: 'sidebar-post' }, 'Post'))
    const timelineTextarea = background.appendChild(el('textarea', { id: 'timeline-ta', 'aria-label': NAME }))
    timelineTextarea.value = ''
    const layers = dom.body.appendChild(el('div', { id: 'layers', class: 'pointer-events-none fixed inset-0 z-50' }))
    layers.css = { pointerEvents: 'none' }
    const contents = layers.appendChild(el('div', { class: 'contents' }))
    contents.css = { display: 'contents' }
    const inner = contents.appendChild(el('div', { class: 'pointer-events-none' }))
    inner.css = { pointerEvents: 'none' }
    const dialog = inner.appendChild(el('div', { role: 'dialog', 'aria-modal': 'true', id: 'dialog' }))
    if (dialogPointerEvents) dialog.css = { pointerEvents: dialogPointerEvents }
    const dialogTextarea = dialog.appendChild(el('textarea', { id: 'dialog-ta', 'aria-label': NAME }))
    dialogTextarea.value = ''
    const dialogPost = dialog.appendChild(el('button', { id: 'dialog-post' }, 'Post'))
    const clicks = { dialog: 0, sidebar: 0 }
    sidebarPost.click = () => { clicks.sidebar++ }
    dialogPost.click = () => { clicks.dialog++ }
    return { background, sidebarPost, timelineTextarea, dialog, dialogTextarea, dialogPost, clicks }
  })
}

test('R24 role textbox name "What\'s happening?" resolves to the dialog textarea, not the aria-hidden timeline duplicate', async () => {
  const h = xCompose()
  const found = await h.send('chrome.findElement', { role: 'textbox', name: NAME })
  assert.equal(found.selector, 'textarea#dialog-ta')
})

test('R24 typeIntoField by role/name types into the dialog textarea inside pointer-events:none wrappers and reads back', async () => {
  const h = xCompose()
  const result = await h.run('chrome.typeIntoField', { role: 'textbox', name: NAME, text: 'gm from Sidecar', replace: true })
  assert.equal(h.dialogTextarea.value, 'gm from Sidecar')
  assert.equal(h.timelineTextarea.value, '')
  assert.ok(result)
})

test('R24 the nodeId from chrome.findElement types into the dialog textarea', async () => {
  const h = xCompose()
  const found = await h.send('chrome.findElement', { role: 'textbox', name: NAME })
  await h.run('chrome.typeIntoField', { nodeId: found.element.nodeId, text: 'via nodeId' })
  assert.equal(h.dialogTextarea.value, 'via nodeId')
})

test('R24 role button name Post resolves to the dialog button, and chrome.click by role/name clicks only it', async () => {
  const h = xCompose()
  const found = await h.send('chrome.findElement', { role: 'button', name: 'Post' })
  assert.equal(found.selector, 'button#dialog-post')
  await h.send('chrome.click', { role: 'button', name: 'Post' })
  assert.deepEqual({ ...h.clicks }, { dialog: 1, sidebar: 0 })
})

test('R24 a selector matching both textareas prefers the first usable (dialog) match', async () => {
  const h = xCompose()
  await h.run('chrome.typeIntoField', { selector: 'textarea', text: 'by selector' })
  assert.equal(h.dialogTextarea.value, 'by selector')
  assert.equal(h.timelineTextarea.value, '')
})

// Security: genuinely non-interactive targets still refuse.
test('R24 a textarea that inherits pointer-events:none (no auto re-enable) is still refused and not found', async () => {
  const h = xCompose({ dialogPointerEvents: null })
  await assert.rejects(h.run('chrome.typeIntoField', { selector: '#dialog-ta', text: 'x' }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
  assert.equal(h.dialogTextarea.value, '')
  await assert.rejects(h.send('chrome.findElement', { role: 'button', name: 'Post' }), /No element matched/)
  await assert.rejects(h.send('chrome.click', { selector: '#dialog-post' }), /not visible/)
  assert.equal(h.clicks.dialog, 0)
})

test('R24 an explicit target inside the aria-hidden background is still refused for typing and clicking', async () => {
  const h = xCompose()
  await assert.rejects(h.run('chrome.typeIntoField', { selector: '#timeline-ta', text: 'x' }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
  assert.equal(h.timelineTextarea.value, '')
  await assert.rejects(h.send('chrome.click', { selector: '#sidebar-post' }), /not usable/)
  assert.equal(h.clicks.sidebar, 0)
})

test('R24 an inert background is excluded from role/name lookup the same way', async () => {
  const h = xCompose({ backgroundAttr: { inert: '' } })
  const found = await h.send('chrome.findElement', { role: 'textbox', name: NAME })
  assert.equal(found.selector, 'textarea#dialog-ta')
  await assert.rejects(h.run('chrome.typeIntoField', { selector: '#timeline-ta', text: 'x' }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
})

test('R24 two usable matches keep the existing index semantics (first by default, index selects)', async () => {
  const h = xCompose({ backgroundAttr: {} })
  assert.equal((await h.send('chrome.findElement', { role: 'textbox', name: NAME })).selector, 'textarea#timeline-ta')
  assert.equal((await h.send('chrome.findElement', { role: 'textbox', name: NAME, index: 1 })).selector, 'textarea#dialog-ta')
})

test('R24 includeHidden still lists the aria-hidden duplicate first for find (explicit opt-in)', async () => {
  const h = xCompose()
  assert.equal((await h.send('chrome.findElement', { role: 'textbox', name: NAME, includeHidden: true })).selector, 'textarea#timeline-ta')
})
