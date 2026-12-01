// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R23: chrome.typeIntoField / chrome.type into rich-text contenteditable editors (X/Twitter's
// Draft.js composer, Lexical, ProseMirror/Slate-like, plain contenteditable, role=textbox
// wrappers) through the production content-script message listener, with every typing guard.
const test = require('node:test')
const assert = require('node:assert/strict')
const { attachEditor, loadRichTextHarness } = require('./fixtures/richtext-dom')

const settle = () => new Promise(resolve => setImmediate(resolve))

function composer(kind, { attrs = {}, async, wrap = false } = {}) {
  return loadRichTextHarness(dom => {
    const outside = dom.body.appendChild(dom.el('p', { id: 'outside' }, 'outside text'))
    const host = dom.el('div', { contenteditable: 'true', role: 'textbox', 'aria-label': "What's happening?", 'data-testid': 'tweetTextarea_0', ...attrs })
    let wrapper = null
    if (wrap) {
      wrapper = dom.body.appendChild(dom.el('div', { id: 'wrap', role: 'textbox', 'aria-label': 'Write a comment' }, dom.el('div', { class: 'toolbar' }, 'B I')))
      delete host.attrs.role; delete host.attrs['aria-label']
      wrapper.appendChild(host)
    } else dom.body.appendChild(host)
    const state = attachEditor(dom, host, kind, { async })
    return { host, outside, wrapper, state }
  })
}

const byName = { role: 'textbox', name: "What's happening?" }

for (const [kind, label] of [['draft', 'Draft.js-like (paste only, renders on a later task)'], ['lexical', 'Lexical-like (paste + beforeinput)'],
  ['beforeinput-only', 'ProseMirror/Slate-like (beforeinput only)'], ['plain', 'plain contenteditable (browser default editing)']]) {
  test(`R23 typeIntoField types into a ${label} and verifies the read-back`, async () => {
    const h = composer(kind)
    const result = await h.run('chrome.typeIntoField', { ...byName, text: 'Hello from Sidecar', replace: true })
    await settle()
    assert.equal(h.host.innerText, 'Hello from Sidecar')
    assert.equal(result.verified, true)
    assert.equal(result.inserted, 'Hello from Sidecar')
    assert.equal(h.outside.textContent, 'outside text')
    // Our own editing never quarantines the agent tab as user-used.
    assert.equal(h.userUsed, false)
    assert.deepEqual(h.sent.filter(m => m.type === 'sidecar:tab-user-used'), [])
  })

  test(`R23 typeIntoField inserts multi-line text as separate lines into a ${label}`, async () => {
    const h = composer(kind)
    const result = await h.run('chrome.typeIntoField', { ...byName, text: 'Line one\nLine two\nLine three' })
    await settle()
    assert.deepEqual(h.host.innerText.split('\n').filter(Boolean), ['Line one', 'Line two', 'Line three'])
    assert.equal(result.verified, true)
    assert.equal(h.userUsed, false)
  })

  test(`R23 replace:true replaces existing text in a ${label}; append keeps it`, async () => {
    const h = composer(kind)
    await h.run('chrome.typeIntoField', { ...byName, text: 'Old draft' })
    await settle()
    await h.run('chrome.typeIntoField', { ...byName, text: ' continued' })
    await settle()
    assert.equal(h.host.innerText, 'Old draft continued')
    await h.run('chrome.typeIntoField', { ...byName, text: 'Fresh', replace: true })
    await settle()
    assert.equal(h.host.innerText, 'Fresh')
  })
}

test('R23 the X-like Draft composer gets the text through its paste handler, never through DOM mutation', async () => {
  const h = composer('draft')
  await h.run('chrome.typeIntoField', { ...byName, text: 'gm', replace: true })
  assert.equal(h.state.paste, 1)
  assert.deepEqual(h.dom.execLog, [])
})

test('R23 chrome.type (clear) uses the same verified rich-text path', async () => {
  const h = composer('draft')
  const result = await h.run('chrome.type', { selector: '[data-testid=tweetTextarea_0]', text: 'typed', clear: true })
  await settle()
  assert.equal(h.host.innerText, 'typed')
  assert.equal(result.verified, true)
})

test('R23 the nodeId returned by chrome.findElement types into the contenteditable', async () => {
  const h = composer('lexical')
  const found = await h.send('chrome.findElement', { ...byName })
  assert.ok(found.element.nodeId)
  await h.run('chrome.typeIntoField', { nodeId: found.element.nodeId, text: 'via nodeId', replace: true })
  assert.equal(h.host.innerText, 'via nodeId')
})

test('R23 a role=textbox wrapper types into its single editable descendant only', async () => {
  const h = composer('beforeinput-only', { wrap: true })
  const result = await h.run('chrome.typeIntoField', { role: 'textbox', name: 'Write a comment', text: 'nested reply' })
  await settle()
  assert.equal(h.host.innerText, 'nested reply')
  assert.equal(h.wrapper.querySelector('div').textContent, 'B I')
  assert.equal(h.outside.textContent, 'outside text')
  assert.equal(result.verified, true)
})

test('R23 an ambiguous role=textbox wrapper (two editable descendants) refuses before focus', async () => {
  const h = loadRichTextHarness(dom => {
    const wrapper = dom.body.appendChild(dom.el('div', { role: 'textbox', 'aria-label': 'Two editors' }))
    const a = wrapper.appendChild(dom.el('div', { contenteditable: 'true' }))
    const b = wrapper.appendChild(dom.el('div', { contenteditable: 'true' }))
    return { a, b }
  })
  await assert.rejects(h.run('chrome.typeIntoField', { role: 'textbox', name: 'Two editors', text: 'x' }), { code: 'TYPING_TARGET_AMBIGUOUS' })
  assert.equal(h.a.textContent + h.b.textContent, '')
  assert.equal(h.a.focusCalls + h.b.focusCalls, 0)
})

for (const [label, attrs] of [['one-time code label', { 'aria-label': 'One-time verification code' }],
  ['autocomplete one-time-code', { autocomplete: 'one-time-code' }], ['data-private', { 'data-private': '' }],
  ['payment name', { name: 'cardNumber' }], ['password label', { 'aria-label': 'Password' }]]) {
  test(`R23 sensitive contenteditable (${label}) is refused before focus, events or text`, async () => {
    const h = composer('lexical', { attrs })
    const query = { selector: '[data-testid=tweetTextarea_0]', text: 'secret-ish' }
    await assert.rejects(h.run('chrome.typeIntoField', query), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
    assert.equal(h.host.innerText, '')
    assert.equal(h.host.focusCalls, 0)
    assert.equal(h.state.paste + h.state.beforeinput, 0)
  })
}

test('R23 a sensitive ancestor (data-sensitive wrapper) makes a nested editor sensitive', async () => {
  const h = loadRichTextHarness(dom => {
    const vault = dom.body.appendChild(dom.el('div', { 'data-sensitive': 'true', role: 'textbox', 'aria-label': 'Vault' }))
    const host = vault.appendChild(dom.el('div', { contenteditable: 'true' }))
    return { host }
  })
  await assert.rejects(h.run('chrome.typeIntoField', { role: 'textbox', name: 'Vault', text: 'x' }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
  assert.equal(h.host.focusCalls, 0)
})

test('R23 the editor element swapped after approval types nothing (target_changed)', async () => {
  const h = composer('lexical')
  const bindingId = h.bind('chrome.typeIntoField', { ...byName })
  const replacement = h.dom.el('div', { contenteditable: 'true', role: 'textbox', 'aria-label': "What's happening?", 'data-testid': 'tweetTextarea_0' })
  h.host.replaceWith(replacement)
  await assert.rejects(h.run('chrome.typeIntoField', { ...byName, text: 'late' }, { bindingId }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.equal(replacement.textContent + h.host.textContent, '')
  assert.equal(replacement.focusCalls + h.host.focusCalls, 0)
})

test('R23 the editable descendant of a bound wrapper swapped after approval types nothing', async () => {
  const h = composer('lexical', { wrap: true })
  const bindingId = h.bind('chrome.typeIntoField', { role: 'textbox', name: 'Write a comment' })
  const replacement = h.dom.el('div', { contenteditable: 'true' })
  h.host.replaceWith(replacement)
  await assert.rejects(h.run('chrome.typeIntoField', { role: 'textbox', name: 'Write a comment', text: 'late' }, { bindingId }), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  assert.equal(replacement.textContent, '')
  assert.equal(replacement.focusCalls, 0)
})

test('R23 an editor that claims the text but drops it fails editor_rejected_text without a second attempt or page text', async () => {
  const h = composer('rejecting')
  h.host.replaceChildren(h.dom.el('div', {}, 'private draft words'))
  const error = await h.run('chrome.typeIntoField', { ...byName, text: 'payload' }).then(() => null, e => e)
  assert.equal(error?.code, 'EDITOR_REJECTED_TEXT')
  assert.doesNotMatch(error.message, /private draft|payload/)
  assert.equal(h.host.innerText, 'private draft words')
  assert.deepEqual(h.dom.execLog, [])
})

test('R23 an editor that ignores every input method fails editor_rejected_text (never silently)', async () => {
  const h = loadRichTextHarness(dom => {
    const host = dom.body.appendChild(dom.el('div', { contenteditable: 'true', role: 'textbox', 'aria-label': 'Dead editor' }))
    // Swallows browser editing too (cancels the trusted beforeinput without changing anything).
    host.addEventListener('beforeinput', event => event.preventDefault())
    return { host }
  })
  await assert.rejects(h.run('chrome.typeIntoField', { role: 'textbox', name: 'Dead editor', text: 'payload' }), { code: 'EDITOR_REJECTED_TEXT' })
  assert.equal(h.host.innerText, '')
})

test('R23 a page that moves the selection out of the editor mid-typing stops before typing outside', async () => {
  const h = composer('plain')
  h.host.addEventListener('input', () => {
    const r = h.dom.doc.createRange(); r.selectNodeContents(h.outside); h.dom.selection.ranges = [r]
  })
  await assert.rejects(h.run('chrome.typeIntoField', { ...byName, text: 'one\ntwo' }), { code: 'EDITOR_REJECTED_TEXT' })
  assert.equal(h.outside.textContent, 'outside text')
})

test('R23 focus that does not land in the editor types nothing', async () => {
  const h = composer('plain')
  h.host.focus = function () { this.focusCalls++ } // a page that refuses focus
  await assert.rejects(h.run('chrome.typeIntoField', { ...byName, text: 'x' }), { code: 'EDITOR_REJECTED_TEXT' })
  assert.equal(h.host.innerText, '')
  assert.deepEqual(h.dom.execLog, [])
})

test('R23 a descendant inside an editor (not its editing host) is not a typing target', async () => {
  const h = composer('lexical')
  await assert.rejects(h.run('chrome.typeIntoField', { selector: 'span', text: 'x' }), { code: 'FORM_MUTATION_TARGET_UNUSABLE' })
  assert.equal(h.host.innerText, '')
})

test('R23 an X-like wrapper named by its own placeholder text keeps typing after the placeholder disappears', async () => {
  // The composer's accessible name comes from content (placeholder) that the editor removes once
  // text lands; after the first edit the bound element is pinned instead of re-running the query.
  const h = loadRichTextHarness(dom => {
    const wrapper = dom.body.appendChild(dom.el('div', { role: 'textbox' }))
    const placeholder = wrapper.appendChild(dom.el('div', { class: 'placeholder' }, "What's happening?"))
    const host = wrapper.appendChild(dom.el('div', { contenteditable: 'true' }))
    const state = attachEditor(dom, host, 'draft')
    host.addEventListener('paste', () => setImmediate(() => placeholder.parentNode && placeholder.parentNode.removeChild(placeholder)))
    return { wrapper, host, state }
  })
  const result = await h.run('chrome.typeIntoField', { role: 'textbox', name: "What's happening?", text: 'first line\nsecond line' })
  await settle()
  assert.equal(result.verified, true)
  assert.deepEqual(h.host.innerText.split('\n').filter(Boolean), ['first line', 'second line'])
})

test('R23 unattended typing stops before any text when the person uses the tab mid-command', async () => {
  const h = composer('draft')
  const focus = h.host.focus
  h.host.focus = function (...args) {
    focus.apply(this, args)
    setImmediate(() => {
      const key = new h.dom.KeyboardEvent('keydown', { key: 'a', bubbles: true })
      Object.defineProperty(key, 'isTrusted', { value: true })
      h.dom.body.dispatchEvent(key)
    })
  }
  await assert.rejects(h.run('chrome.typeIntoField', { ...byName, text: 'cron text', __hermesQuarantineRead: true }), { code: 'LOCAL_ACTION_USER_USED_TAB' })
  await settle()
  assert.equal(h.host.innerText, '')
  assert.equal(h.state.paste, 0)
})

test('R23 an expired deadline types nothing', async () => {
  const h = composer('lexical')
  await assert.rejects(h.run('chrome.typeIntoField', { ...byName, text: 'x', deadlineAt: Date.now() - 1 }), { code: 'DEADLINE_EXCEEDED' })
  assert.equal(h.host.innerText, '')
  assert.equal(h.host.focusCalls, 0)
})

test('R23 control: a trusted beforeinput outside a Sidecar command still marks the tab used', async () => {
  const h = composer('plain')
  const event = new h.dom.InputEvent('beforeinput', { inputType: 'insertText', data: 'k', bubbles: true, cancelable: true })
  Object.defineProperty(event, 'isTrusted', { value: true })
  h.host.dispatchEvent(event)
  assert.equal(h.userUsed, true)
})

test('R23 risk preflight: an ordinary editor is routine typing; a sensitive one is sensitive', async () => {
  for (const [attrs, sensitive] of [[{}, false], [{ 'aria-label': 'One-time verification code' }, true]]) {
    const h = composer('lexical', { attrs })
    const risk = await new Promise(resolve => h.message({ type: 'hermes-local-risk', commandId: 'chrome.typeIntoField', parameters: { selector: '[data-testid=tweetTextarea_0]', text: 'x' } }, {}, resolve))
    assert.equal(risk.result.sensitive, sensitive, JSON.stringify(attrs))
  }
})

test('R23 broker-client maps the rich-text failures to specific wire codes', async () => {
  const { brokerError } = await import('../src/broker-client.js')
  assert.equal(brokerError({ code: 'EDITOR_REJECTED_TEXT', message: 'x' }).code, 'editor_rejected_text')
  assert.equal(brokerError({ code: 'TYPING_TARGET_AMBIGUOUS', message: 'x' }).code, 'target_ambiguous')
  assert.equal(brokerError({ code: 'FORM_MUTATION_TARGET_UNUSABLE', message: 'x' }).code, 'target_not_editable')
})
