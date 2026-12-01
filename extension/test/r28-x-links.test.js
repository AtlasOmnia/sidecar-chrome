// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R28: unattended clicks on X post links. Fixture markup mirrors a read-only live probe of
// x.com/AtlasOmnia (CfT/Chrome, Nov 2026): every `article a[href*="/AtlasOmnia/status/"]` sat in a
// kept-alive copy of the timeline under `<div hidden>` (display:none, zero-size rects): timestamp
// links `<a class="rounded-xs x-link ..." id="_R_..." data-base-ui-tooltip-trigger href="/AtlasOmnia/status/N">2h</a>`
// and `<a aria-label="View count" href=".../analytics"><span>126</span></a>`, each inside a
// `div[role=link]` post card. The click refusal there is correct (a hidden target); the defects were
// (a) it came back as invalid_args ("check the tool schema"), (b) a stale nodeId came back as
// invalid_args too, (c) chrome.clickByText's grant preflight turned "no visible match" into
// "sensitive", so a granted cron run always got needs_approval instead of target_not_found, and
// (d) chrome.findElement did not return a link's href.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadRichTextHarness } = require('./fixtures/richtext-dom')
const { workerFixture } = require('./fixtures/cron-worker')

const PAGE = 'https://x.com/AtlasOmnia'
const ZERO = () => ({ x: 0, y: 0, width: 0, height: 0, left: 0, top: 0, right: 0, bottom: 0 })
const SELECTOR = 'article a[href*="/AtlasOmnia/status/"]'

function post(dom, { id, label, hidden }) {
  const el = dom.el
  const article = el('article', {})
  const card = article.appendChild(el('div', { role: 'link', tabindex: '0' }))
  const header = card.appendChild(el('div', {}))
  const time = header.appendChild(el('a', { class: 'rounded-xs x-link disabled:cursor-not-allowed disabled:opacity-70', id: `_R_${id}_`, 'data-base-ui-tooltip-trigger': '', href: `/AtlasOmnia/status/${id}` }, label))
  const group = card.appendChild(el('div', { role: 'group' }))
  const views = group.appendChild(el('a', { class: 'x-link disabled:cursor-not-allowed', 'aria-label': 'View count', href: `/AtlasOmnia/status/${id}/analytics` }, el('span', {}, '126')))
  for (const a of [time, views]) {
    a.href = new URL(a.getAttribute('href'), PAGE).href
    a.clicks = 0
    // chrome.click calls element.click(); chrome.clickByText dispatches pointer/mouse events ending in `click`.
    a.click = () => { a.clicks++; dom.navigatedTo = a.href }
    a.addEventListener('click', () => { a.clicks++; dom.navigatedTo = a.href })
  }
  if (hidden) for (const node of [article, card, header, time, group, views]) node.getBoundingClientRect = ZERO
  return { article, time, views }
}

// keepAlive: the hidden copy X keeps mounted (probed). visible: a rendered copy of the same posts.
function xProfile({ visible = true, visibleInArticle = false, extra } = {}) {
  const h = loadRichTextHarness(dom => {
    const el = dom.el
    const keepAlive = dom.body.appendChild(el('div', { hidden: '' }))
    keepAlive.css = { display: 'none' }
    keepAlive.getBoundingClientRect = ZERO
    const hiddenPost = post(dom, { id: '2124210488603021601', label: '2h', hidden: true })
    keepAlive.appendChild(hiddenPost.article)
    let shown = null
    if (visible) {
      const timeline = dom.body.appendChild(el('section', { 'aria-label': "Timeline: Atlas Omnia's posts" }))
      shown = post(dom, { id: '2124210488603021601', label: '2h', hidden: false })
      if (visibleInArticle) timeline.appendChild(shown.article)
      else timeline.appendChild(shown.article.childNodes[0]) // the rendered card without an <article> wrapper
    }
    const button = dom.body.appendChild(el('button', { type: 'button', 'data-testid': 'SideNav_NewTweet_Button' }, 'Post'))
    button.clicks = 0
    button.click = () => { button.clicks++ }
    button.addEventListener('click', () => { button.clicks++ })
    const parts = { hiddenPost, shown, button }
    extra?.(dom, parts)
    return parts
  }, { href: PAGE })
  h.context.URL = URL
  return h
}

const risk = (h, commandId, parameters) => new Promise(resolve =>
  h.message({ type: 'hermes-local-risk', commandId, parameters }, {}, response => resolve({ ...response.result })))
const rejection = promise => promise.then(() => null, error => ({ code: error.code, message: error.message }))

test('R28 a click whose selector matches only the hidden kept-alive timeline is refused as target_not_usable (LOCAL_ACTION_TARGET_NOT_USABLE), not a schema error', async () => {
  const h = xProfile({ visible: false })
  const refused = await rejection(h.send('chrome.click', { selector: SELECTOR }))
  assert.equal(refused?.code, 'LOCAL_ACTION_TARGET_NOT_USABLE')
  assert.equal(h.hiddenPost.time.clicks, 0)
  // The guard itself is unchanged: hidden, invisible, disabled and non-actionable targets all keep refusing, now with the specific code.
  for (const [name, setup] of [
    ['aria-hidden ancestor', parts => parts.shown.article.setAttribute('aria-hidden', 'true')],
    ['display:none ancestor', parts => { parts.shown.article.css = { display: 'none' } }],
    ['aria-disabled', parts => parts.shown.time.setAttribute('aria-disabled', 'true')]
  ]) {
    const v = xProfile({ visibleInArticle: true, extra: (_dom, parts) => setup(parts) })
    const again = await rejection(v.send('chrome.click', { nodeId: (await v.send('chrome.findElement', { selector: 'section a[href*="/AtlasOmnia/status/"]', includeHidden: true })).element.nodeId }))
    assert.equal(again?.code, 'LOCAL_ACTION_TARGET_NOT_USABLE', name)
    assert.equal(v.shown.time.clicks, 0, name)
  }
})

test('R28 the same selector picks the visible post link over the hidden copy and clicks it', async () => {
  const h = xProfile({ visibleInArticle: true })
  await h.send('chrome.click', { selector: SELECTOR })
  assert.equal(h.shown.time.clicks, 1)
  assert.equal(h.hiddenPost.time.clicks, 0)
  assert.equal(h.dom.navigatedTo, 'https://x.com/AtlasOmnia/status/2124210488603021601')
})

test('R28 chrome.findElement returns a link\'s absolute href (read it, then chrome_navigate)', async () => {
  const h = xProfile()
  const found = await h.send('chrome.findElement', { role: 'link', text: '2h', exact: true })
  assert.equal(found.element.href, 'https://x.com/AtlasOmnia/status/2124210488603021601')
  assert.equal(found.element.rect.width > 0, true, 'the visible copy, not the hidden one')
  const button = await h.send('chrome.findElement', { role: 'button', text: 'Post' })
  assert.equal(Object.hasOwn(button.element, 'href'), false, 'only links carry href')
})

test('R28 a stale nodeId (the page re-rendered) is target_not_found, not invalid_args', async () => {
  const h = xProfile()
  const found = await h.send('chrome.findElement', { role: 'link', text: '2h' })
  h.shown.time.parentNode.removeChild(h.shown.time)
  const refused = await rejection(h.send('chrome.click', { nodeId: found.element.nodeId }))
  assert.equal(refused?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
  const missing = await rejection(h.send('chrome.click', { selector: 'a[href*="/nobody/status/"]' }))
  assert.equal(missing?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
  const noText = await rejection(h.send('chrome.clickByText', { text: 'Post your reply' }))
  assert.equal(noText?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
})

test('R28 clickByText and click share one risk classification of the same resolved element', async () => {
  const h = xProfile()
  const byText = await risk(h, 'chrome.clickByText', { role: 'link', text: '2h', exact: true })
  const bySelector = await risk(h, 'chrome.click', { selector: 'a[href*="/AtlasOmnia/status/"]' })
  assert.deepEqual({ risky: byText.risky, sensitive: byText.sensitive, destination: byText.destination }, { risky: false, sensitive: false, destination: null })
  assert.deepEqual(byText, bySelector)
  // "Post" in a button's text is not a risk signal for either tool (classification is structural).
  assert.deepEqual(await risk(h, 'chrome.clickByText', { text: 'Post' }), await risk(h, 'chrome.click', { selector: 'button[data-testid=SideNav_NewTweet_Button]' }))
  assert.equal((await risk(h, 'chrome.clickByText', { text: 'Post' })).sensitive, false)
})

test('R28 a click preflight with no visible match says targetNotFound (still risky/sensitive, never grant-coverable)', async () => {
  const h = xProfile({ visible: false })
  for (const [commandId, parameters] of [['chrome.clickByText', { role: 'link', text: '2h', exact: true }], ['chrome.clickByText', { text: 'Post your reply' }], ['chrome.click', { selector: 'a[href*="/nobody/"]' }]]) {
    const result = await risk(h, commandId, parameters)
    assert.equal(result.targetNotFound, true, JSON.stringify(parameters))
    assert.equal(result.risky, true)
    assert.equal(result.sensitive, true)
  }
  // Other preflight failures do not claim not-found.
  const typing = await risk(h, 'chrome.clipboard.pasteText', { text: 'hello' })
  assert.notEqual(typing.targetNotFound, true)
})

// ---------- real worker + content listener, unattended (cron) with a grant for x.com ----------
async function cronOnX(build = {}) {
  const f = await workerFixture({ profiles: { moderation: { grants: ['https://x.com'], mayUseMyTabs: false } } })
  const tab = (await f.run('chrome.tabs.create', { url: PAGE })).tab
  const h = xProfile(build)
  const original = f.chrome.tabs.sendMessage
  f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
    if (tabId === tab.id && ['hermes-local-risk', 'hermes-command'].includes(message.type)) { f.log.sent.push({ tabId, message, options }); return h.message(message, {}, cb) }
    return original(tabId, message, options, cb)
  }
  return { f, h, tab, commands: () => f.log.sent.filter(item => item.tabId === tab.id && item.message.type === 'hermes-command') }
}

test('R28 cron clickByText on a granted visible link is auto-approved and clicks it', async () => {
  const { f, h, tab } = await cronOnX()
  await f.run('chrome.clickByText', { tabId: tab.id, role: 'link', text: '2h', exact: true, visual: false })
  assert.equal(h.shown.time.clicks, 1)
  assert.equal(h.hiddenPost.time.clicks, 0)
  const log = f.gate.view().log.map(item => item.decision).join('\n')
  assert.match(log, /auto-approved \(site grant: moderation\)/)
})

test('R28 cron clickByText with no visible match is target_not_found before any approval, with no page effect', async () => {
  const { f, h, tab, commands } = await cronOnX({ visible: false })
  for (const args of [{ text: 'Post your reply' }, { role: 'link', text: '30s', exact: true }, { role: 'link', text: '2h', exact: true }]) {
    await assert.rejects(f.run('chrome.clickByText', { tabId: tab.id, ...args, visual: false }), { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' }, JSON.stringify(args))
  }
  assert.equal(commands().length, 0)
  assert.equal(h.hiddenPost.time.clicks, 0)
  assert.doesNotMatch(f.gate.view().log.map(item => item.decision).join('\n'), /needs approval/)
})

test('R28 cron click on the hidden-only selector reports target_not_usable; the visible-copy selector navigates', async () => {
  const hidden = await cronOnX({ visible: false })
  await assert.rejects(hidden.f.run('chrome.click', { tabId: hidden.tab.id, selector: SELECTOR, visual: false }), { code: 'LOCAL_ACTION_TARGET_NOT_USABLE' })
  assert.equal(hidden.h.hiddenPost.time.clicks, 0)
  const shown = await cronOnX({ visibleInArticle: true })
  await shown.f.run('chrome.click', { tabId: shown.tab.id, selector: SELECTOR, visual: false })
  assert.equal(shown.h.shown.time.clicks, 1)
  assert.equal(shown.h.dom.navigatedTo, 'https://x.com/AtlasOmnia/status/2124210488603021601')
})

test('R28 risky targets ask identically for click and clickByText: "Pay now" on a payment form still needs approval', async () => {
  const payment = (dom, parts) => {
    const el = dom.el
    const form = dom.body.appendChild(el('form', { action: '/i/pay' }))
    const card = form.appendChild(el('input', { type: 'text', autocomplete: 'cc-number', name: 'cardnumber' }))
    const pay = form.appendChild(el('button', { type: 'submit', id: 'pay' }, 'Pay now'))
    form.elements = [card, pay]
    for (const node of form.elements) node.form = form
    pay.clicks = 0
    pay.click = () => { pay.clicks++ }
    pay.addEventListener('click', () => { pay.clicks++ })
    parts.pay = pay
  }
  const { f, h, tab, commands } = await cronOnX({ extra: payment })
  await assert.rejects(f.run('chrome.clickByText', { tabId: tab.id, text: 'Pay now', visual: false }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  await assert.rejects(f.run('chrome.click', { tabId: tab.id, selector: 'button#pay', visual: false }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.equal(h.pay.clicks, 0)
  assert.equal(commands().length, 0)
  // The sensitive page makes every button ask for both tools alike ("Post" included); ordinary links stay routine.
  await assert.rejects(f.run('chrome.clickByText', { tabId: tab.id, text: 'Post', visual: false }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  await assert.rejects(f.run('chrome.click', { tabId: tab.id, selector: 'button[data-testid=SideNav_NewTweet_Button]', visual: false }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  await f.run('chrome.clickByText', { tabId: tab.id, role: 'link', text: '2h', exact: true, visual: false })
  assert.equal(h.shown.time.clicks, 1)
})

test('R28 the broker client maps the new click refusals to specific codes', async () => {
  const { brokerError } = await import('../src/broker-client.js')
  assert.equal(brokerError({ code: 'LOCAL_ACTION_TARGET_NOT_USABLE', message: 'Target element is not usable' }).code, 'target_not_usable')
  assert.equal(brokerError({ code: 'LOCAL_ACTION_TARGET_NOT_FOUND', message: 'x' }).code, 'target_not_found')
  assert.equal(brokerError({ code: 'VALIDATION_ERROR', message: 'x' }).code, 'invalid_args')
})
