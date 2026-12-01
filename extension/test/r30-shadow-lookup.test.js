// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R30 (growth-profile cron, 2026-11-27/28): Reddit's submit page renders the title <textarea> and the Post button
// inside open shadow roots (faceplate-textarea-input, r-post-form-submit-button). Lookups only searched the light
// DOM and the nodeId registry used document.contains() (false for shadow nodes), so a granted cron click resolved
// to nothing: 0.2.2 answered needs_approval (unclassifiable target), 0.2.3+ target_not_found. Lookups now search
// open shadow roots after the light DOM; risk classification is unchanged (it already searched shadow roots), so
// shadow-DOM payment and password pages still ask.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadRichTextHarness } = require('./fixtures/richtext-dom')

function shadowPage(inner, { hostAttrs = {}, extra } = {}) {
  const h = loadRichTextHarness(dom => {
    const { el } = dom
    const form = dom.body.appendChild(el('r-post-composer-form', { id: 'post-submit-form' }))
    const title = form.appendChild(el('faceplate-textarea-input', { name: 'title', label: 'Title', ...hostAttrs }))
    const shadow = title.attachShadow({ mode: 'open' })
    shadow.appendChild(el('label', { for: 'innerTextArea' }, 'Title'))
    const textarea = shadow.appendChild(el('textarea', { id: 'innerTextArea', name: 'title' }))
    textarea.value = ''
    const submit = form.appendChild(el('r-post-form-submit-button', hostAttrs))
    const button = submit.attachShadow({ mode: 'open' }).appendChild(el('button', { id: 'inner-post-submit-button', type: 'submit' }, inner))
    let clicks = 0
    button.click = () => { clicks++ }
    button.addEventListener('click', () => { clicks++ })
    if (extra) extra(dom, form)
    return { textarea, button, clicks: () => clicks }
  }, { href: 'https://www.reddit.com/r/example/submit/' })
  h.context.URL = URL   // without URL the classifier throws and everything is (trivially) sensitive
  return h
}
const risk = (h, parameters, commandId = 'chrome.click') => new Promise(resolve =>
  h.message({ type: 'hermes-local-risk', commandId, parameters }, {}, response => resolve(response.result)))

test('R30 Reddit submit shape: a selector, a text and a nodeId reach the shadow-DOM title and Post button; not sensitive', async () => {
  const h = shadowPage('Post')
  const bySelector = await risk(h, { selector: 'textarea[name="title"]' })
  assert.equal(bySelector.targetNotFound, undefined, 'shadow textarea found by selector')
  assert.equal(bySelector.sensitive, false)
  const byText = await risk(h, { text: 'Post' }, 'chrome.clickByText')
  assert.equal(byText.targetNotFound, undefined, 'shadow Post button found by text')
  assert.equal(byText.sensitive, false)
  const found = await h.send('chrome.findElement', { selector: '#inner-post-submit-button' })
  const byNode = await risk(h, { nodeId: found.element.nodeId })
  assert.equal(byNode.targetNotFound, undefined, 'nodeId of a shadow element stays valid')
  await h.send('chrome.clickByText', { text: 'Post' })
  assert.ok(h.clicks() >= 1, 'the shadow Post button was clicked')
  await h.run('chrome.typeIntoField', { selector: 'textarea[name="title"]', text: 'R30 title', replace: true })
  assert.equal(h.textarea.value, 'R30 title')
})

test('R30 light-DOM matches still win over shadow matches (index semantics unchanged without shadow roots)', async () => {
  const h = shadowPage('Post', { extra: (dom, form) => { form.appendChild(dom.el('button', { id: 'light', type: 'button' }, 'Post')) } })
  const found = await h.send('chrome.findElement', { text: 'Post' })
  assert.equal(found.element.id, 'light')
})

test('R30 control: the same shadow Pay now / Log in buttons without a payment or password field are not sensitive', async () => {
  for (const label of ['Pay now', 'Log in']) {
    const detail = await risk(shadowPage(label), { text: label }, 'chrome.clickByText')
    assert.equal(detail.targetNotFound, undefined)
    assert.equal(detail.sensitive, false, label)
  }
})

test('R30 shadow-DOM payment page: the Pay click is still sensitive', async () => {
  const h = shadowPage('Pay now', { extra: (dom, form) => {
    const card = form.appendChild(dom.el('card-field'))
    card.attachShadow({ mode: 'open' }).appendChild(dom.el('input', { name: 'cardnumber', autocomplete: 'cc-number' }))
  } })
  const detail = await risk(h, { text: 'Pay now' }, 'chrome.clickByText')
  assert.equal(detail.targetNotFound, undefined)
  assert.equal(detail.sensitive, true)
})

test('R30 shadow-DOM password page: the submit click is still sensitive', async () => {
  const h = shadowPage('Log in', { extra: (dom, form) => {
    const pw = form.appendChild(dom.el('password-field'))
    pw.attachShadow({ mode: 'open' }).appendChild(dom.el('input', { type: 'password', name: 'pw' }))
  } })
  const detail = await risk(h, { selector: '#inner-post-submit-button' })
  assert.equal(detail.targetNotFound, undefined)
  assert.equal(detail.sensitive, true)
})

test('R30 a shadow element whose host is aria-hidden is not a lookup candidate and is never clicked', async () => {
  const h = shadowPage('Post', { hostAttrs: { 'aria-hidden': 'true' } })
  await assert.rejects(h.send('chrome.clickByText', { text: 'Post' }), e => ['LOCAL_ACTION_TARGET_NOT_FOUND', 'LOCAL_ACTION_TARGET_NOT_USABLE'].includes(e.code))
  await assert.rejects(h.send('chrome.click', { selector: '#inner-post-submit-button' }), e => ['LOCAL_ACTION_TARGET_NOT_FOUND', 'LOCAL_ACTION_TARGET_NOT_USABLE'].includes(e.code))
  assert.equal(h.clicks(), 0)
})
