// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R29: live findings on x.com/AtlasOmnia with 0.2.3 (cron caller, granted origin):
// (1) chrome.findElement {selector, index:N} returned the first usable match for every N;
// (2) a chrome.click whose page handler navigated the tab in place (X's router: history.pushState)
//     clicked, then failed target_changed, because the content script re-checked the approved document
//     URL (and the grant risk) AFTER the click; an agent retrying it could click twice;
// (3) chrome.findElement {text:<a phrase of a post>} found nothing: text lookups only considered
//     clickable/semantic elements and compared their whole textContent;
// (4) chrome.dom.snapshot gave no compact link list, so status hrefs past the html cap were invisible.
// Fixture markup mirrors X's profile timeline: a kept-alive hidden copy of the timeline first
// (`<div hidden>`, display:none, zero rects), then the rendered timeline with the pinned post first;
// post text is split across spans with an <a> mention and an <img alt> emoji.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadRichTextHarness } = require('./fixtures/richtext-dom')
const { workerFixture } = require('./fixtures/cron-worker')

const PAGE = 'https://x.com/AtlasOmnia'
const ZERO = () => ({ x: 0, y: 0, width: 0, height: 0, left: 0, top: 0, right: 0, bottom: 0 })
const SELECTOR = 'article a[href*="/AtlasOmnia/status/"]'
const POSTS = [
  { id: '2124300000000000001', time: 'Pinned', text: ['One user runs ', 'Hermes', ' agents with ', 'Vikunja', ' as their task board ', { img: '🚀' }] },
  { id: '2124300000000000002', time: '2h', text: ['Sidecar for Chrome ', { a: '@AtlasOmnia' }, ' 0.2.3 is out'] },
  { id: '2124300000000000003', time: '5h', text: ['Cron agents, granted sites only'] },
  { id: '2124300000000000004', time: '1d', text: ['Third-party review notes'] }
]

function timeline(dom, { hidden, navigate }) {
  const el = dom.el
  const links = []
  const articles = POSTS.map(post => {
    const article = el('article', { 'data-testid': 'tweet' })
    const card = article.appendChild(el('div', { role: 'link', tabindex: '0' }))
    const header = card.appendChild(el('div', {}))
    const time = header.appendChild(el('a', { class: 'x-link', href: `/AtlasOmnia/status/${post.id}` }, post.time))
    const body = card.appendChild(el('div', { 'data-testid': 'tweetText', lang: 'en' }))
    for (const part of post.text) {
      if (typeof part === 'string') body.appendChild(el('span', {}, part))
      else if (part.a) body.appendChild(el('a', { href: '/AtlasOmnia' }, part.a))
      else body.appendChild(el('img', { alt: part.img, draggable: 'false' }))
    }
    const group = card.appendChild(el('div', { role: 'group' }))
    const views = group.appendChild(el('a', { 'aria-label': 'View count', href: `/AtlasOmnia/status/${post.id}/analytics` }, el('span', {}, '126')))
    for (const a of [time, views, ...body.children.filter(c => c.tagName === 'A')]) {
      a.href = new URL(a.getAttribute('href'), PAGE).href
      a.clicks = 0
      // X's router: the click is handled in page and the URL changes in place (pushState).
      const follow = () => { a.clicks++; if (navigate) { dom.navigatedTo = a.href; dom.win.location.href = a.href } }
      a.click = follow
      a.addEventListener('click', event => { event.preventDefault(); follow() })
      links.push(a)
    }
    if (hidden) for (const node of [article, card, header, time, body, ...body.childNodes.filter(n => n.tagName), group, views, views.childNodes[0]]) node.getBoundingClientRect = ZERO
    return { article, card, time, views, body }
  })
  return { articles, links }
}

function xProfile({ visible = true, navigate = true, extra } = {}) {
  const h = loadRichTextHarness(dom => {
    const keepAlive = dom.body.appendChild(dom.el('div', { hidden: '' }))
    keepAlive.css = { display: 'none' }
    keepAlive.getBoundingClientRect = ZERO
    const hidden = timeline(dom, { hidden: true, navigate })
    for (const { article } of hidden.articles) keepAlive.appendChild(article)
    let shown = null
    if (visible) {
      const section = dom.body.appendChild(dom.el('section', { 'aria-label': "Timeline: Atlas Omnia's posts" }))
      shown = timeline(dom, { hidden: false, navigate })
      for (const { article } of shown.articles) section.appendChild(article)
    }
    const parts = { hidden, shown }
    extra?.(dom, parts)
    return parts
  }, { href: PAGE })
  h.context.URL = URL
  return h
}

const rejection = promise => promise.then(() => null, error => ({ code: error.code, message: error.message }))
const clicks = links => links.map(a => a.clicks)
// The approved-document parameters the worker attaches on a granted page (sendTabMessage).
const granted = (tool, extra = {}) => ({ __hermesApprovedDocumentUrl: PAGE, __hermesSiteGrant: true, __hermesGrantDestination: null, __hermesPolicyTool: tool, ...extra })

// ---------------------------------------------------------------- (1) selector + index
test('R29 findElement {selector, index:N} returns the Nth usable match in document order, skipping the hidden copy', async () => {
  const h = xProfile()
  const visibleMatches = h.shown.links.filter(a => /\/AtlasOmnia\/status\//.test(a.href))
  const hrefs = []
  for (let index = 0; index < visibleMatches.length; index++) {
    const found = await h.send('chrome.findElement', { selector: SELECTOR, index })
    hrefs.push(found.element.href)
    assert.equal(found.element.rect.width > 0, true, `index ${index} is a visible element`)
  }
  assert.deepEqual(hrefs, visibleMatches.map(a => a.href))
  assert.equal(new Set(hrefs).size, 8, 'four posts, two status links each: all distinct')
  assert.equal(hrefs[0], `${PAGE}/status/${POSTS[0].id}`, 'index 0 is still the pinned post')
  assert.equal(hrefs[2], `${PAGE}/status/${POSTS[1].id}`)
  // Without index: unchanged (the first usable match).
  assert.equal((await h.send('chrome.findElement', { selector: SELECTOR })).element.href, hrefs[0])
  // Out of range is target_not_found, never a wrap-around or the first match.
  const beyond = await rejection(h.send('chrome.findElement', { selector: SELECTOR, index: visibleMatches.length }))
  assert.equal(beyond?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
})

test('R29 selector index on a page with only the hidden copy: index 0 keeps the hidden refusal, a higher index is target_not_found', async () => {
  const h = xProfile({ visible: false })
  const first = await rejection(h.send('chrome.clickByText', { selector: SELECTOR, index: 0 }))
  assert.equal(first?.code, 'LOCAL_ACTION_TARGET_NOT_USABLE')
  const second = await rejection(h.send('chrome.findElement', { selector: SELECTOR, index: 1 }))
  assert.equal(second?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
  assert.deepEqual(clicks(h.hidden.links), h.hidden.links.map(() => 0))
})

test('R29 clickByText {selector, index} clicks the Nth usable match, and its risk preflight resolves the same element', async () => {
  const h = xProfile({ navigate: false })
  await h.send('chrome.clickByText', { selector: SELECTOR, index: 2 })
  const target = h.shown.articles[1].time
  assert.equal(target.clicks, 1)
  assert.equal(h.shown.articles[0].time.clicks, 0, 'not the pinned post')
  const preflight = await new Promise(resolve => h.message({ type: 'hermes-local-risk', commandId: 'chrome.clickByText', parameters: { selector: SELECTOR, index: 99 } }, {}, r => resolve(r.result)))
  assert.equal(preflight.targetNotFound, true, 'an out-of-range index is not found in the preflight too')
})

// ---------------------------------------------------------------- (2) click that navigates in place
test('R29 a click whose page handler navigates the tab in place reports ok with navigated/url (was target_changed after clicking)', async () => {
  const h = xProfile()
  const result = await h.send('chrome.click', { selector: SELECTOR, ...granted('chrome.click') })
  const target = h.shown.articles[0].time
  assert.equal(target.clicks, 1, 'clicked exactly once')
  assert.equal(result.action, 'click')
  assert.equal(result.navigated, true)
  assert.equal(result.url, `${PAGE}/status/${POSTS[0].id}`)
  assert.equal(result.element.href, target.href, 'the element as it was when clicked')

  const byText = xProfile()
  const second = await byText.send('chrome.clickByText', { role: 'link', text: '2h', exact: true, ...granted('chrome.clickByText') })
  assert.equal(byText.shown.articles[1].time.clicks, 1)
  assert.equal(second.action, 'clickByText')
  assert.equal(second.navigated, true)
  assert.equal(second.url, `${PAGE}/status/${POSTS[1].id}`)
})

test('R29 target_changed still means the document changed BEFORE the click: nothing is clicked', async () => {
  const h = xProfile()
  h.dom.win.location.href = `${PAGE}/with_replies` // the page moved on after approval, before dispatch
  for (const [tool, parameters] of [['chrome.click', { selector: SELECTOR }], ['chrome.clickByText', { role: 'link', text: '2h', exact: true }]]) {
    const refused = await rejection(h.send(tool, { ...parameters, ...granted(tool) }))
    assert.equal(refused?.code, 'LOCAL_ACTION_TARGET_CHANGED', tool)
  }
  assert.deepEqual(clicks(h.shown.links), h.shown.links.map(() => 0))
})

test('R29 a multi-click whose first click navigates stops there and reports the delivered clicks (no error, no further events)', async () => {
  const h = xProfile()
  const target = h.shown.articles[0].time
  h.dom.doc.elementFromPoint = () => target
  const result = await h.send('chrome.clickAt', { x: 10, y: 10, clickCount: 2, ...granted('chrome.clickAt') })
  assert.equal(target.clicks, 1)
  assert.equal(result.action, 'clickAt')
  assert.equal(result.navigated, true)
  assert.equal(result.clicks, 1)
  assert.equal(result.interrupted, true)
})

test('R29 a click that does not navigate reports no navigation', async () => {
  const h = xProfile({ navigate: false })
  const result = await h.send('chrome.click', { selector: SELECTOR, ...granted('chrome.click') })
  assert.equal(h.shown.articles[0].time.clicks, 1)
  assert.equal(result.navigated, undefined)
  assert.equal(result.url, undefined)
})

// ---------------------------------------------------------------- (3) visible text lookup
test('R29 findElement {text} finds post text split across spans, mention links and emoji images (smallest visible element)', async () => {
  const h = xProfile()
  const body = h.shown.articles[0].body
  const found = await h.send('chrome.findElement', { text: 'One user runs Hermes agents with Vikunja' })
  assert.equal(found.element.nodeId !== undefined, true)
  assert.equal(found.element.rect.width > 0, true, 'the rendered post, not the hidden copy')
  assert.equal(found.selector.includes('section'), true, found.selector)
  assert.match(found.element.text, /One user runs Hermes agents with Vikunja/)
  // The smallest element containing the phrase is the post text block itself (not the card, article or section).
  const again = await h.send('chrome.findElement', { nodeId: found.element.nodeId })
  assert.equal(again.element.tagName, 'div')
  assert.equal(body.getAttribute('data-testid'), 'tweetText')
  assert.equal(again.selector, found.selector)
  // Whitespace is collapsed and case ignored; <img alt> emoji count as text; a mention <a> joins the sentence.
  assert.match((await h.send('chrome.findElement', { text: '  as   their TASK board 🚀' })).element.text, /task board/)
  assert.match((await h.send('chrome.findElement', { text: 'Sidecar for Chrome @AtlasOmnia 0.2.3 is out' })).element.text, /0\.2\.3 is out/)
  // One span alone: the span.
  assert.equal((await h.send('chrome.findElement', { text: 'Vikunja' })).element.tagName, 'span')
  // index picks among the matches in document order.
  const second = await h.send('chrome.findElement', { text: 'agents', index: 1 })
  assert.match(second.element.text, /Cron agents/)
})

test('R29 text lookup semantics: exact:true requires the whole visible text; hidden-only, sensitive and clickable-text rules are kept', async () => {
  const h = xProfile({ extra: (dom) => {
    const secret = dom.body.appendChild(dom.el('div', { 'data-sensitive': 'true' }, 'recovery phrase alpha bravo'))
    secret.textContent = 'recovery phrase alpha bravo'
  } })
  const exactMiss = await rejection(h.send('chrome.findElement', { text: 'One user runs Hermes agents with Vikunja', exact: true }))
  assert.equal(exactMiss?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
  assert.equal((await h.send('chrome.findElement', { text: 'Cron agents, granted sites only', exact: true })).element.tagName, 'span')
  // A clickable element whose text equals the query still wins (R28 behaviour).
  assert.equal((await h.send('chrome.findElement', { role: 'link', text: '2h', exact: true })).element.href, `${PAGE}/status/${POSTS[1].id}`)
  assert.equal((await h.send('chrome.findElement', { text: '5h' })).element.tagName, 'a')
  // Sensitive regions are never searched (no oracle for their text).
  assert.equal((await rejection(h.send('chrome.findElement', { text: 'recovery phrase' })))?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
  // Only the hidden copy holds the text: not found.
  const hiddenOnly = xProfile({ visible: false })
  assert.equal((await rejection(hiddenOnly.send('chrome.findElement', { text: 'One user runs Hermes agents' })))?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
  // Clicks keep their exact clickable-text semantics: a phrase of a post is not a click target.
  const click = await rejection(h.send('chrome.clickByText', { text: 'One user runs Hermes agents with Vikunja' }))
  assert.equal(click?.code, 'LOCAL_ACTION_TARGET_NOT_FOUND')
})

// ---------------------------------------------------------------- (4) snapshot links
test('R29 chrome.dom.snapshot lists visible links (absolute href + text) before the html, skipping the hidden copy, even past the html cap', async () => {
  const h = xProfile({ extra: (dom) => {
    const head = dom.root.insertBefore(dom.el('head', {}), dom.body)
    head.appendChild(dom.el('style', {}, 'x'.repeat(200000))) // X inlines a large stylesheet before the timeline
  } })
  const snapshot = await h.send('chrome.dom.snapshot', {})
  assert.equal(snapshot.truncated.htmlTruncated, true)
  const keys = Object.keys(snapshot)
  assert.equal(keys.indexOf('links') >= 0 && keys.indexOf('links') < keys.indexOf('html'), true, keys.join(','))
  const statusLinks = snapshot.links.filter(link => /\/AtlasOmnia\/status\/\d+$/.test(link.href)).map(link => link.href)
  assert.deepEqual(statusLinks, POSTS.map(post => `${PAGE}/status/${post.id}`), 'every visible post, pinned first, no hidden duplicates')
  assert.equal(snapshot.links.find(link => link.href.endsWith(`${POSTS[1].id}`)).text, '2h')
  assert.equal(snapshot.links.find(link => link.href.endsWith(`${POSTS[0].id}/analytics`)).label, 'View count')
  assert.equal(snapshot.linkCount, statusLinks.length * 2 + 1)
})

// ---------------------------------------------------------------- real worker + content listener (cron, granted x.com)
async function cronOnX(build = {}, { afterCommand } = {}) {
  const f = await workerFixture({ profiles: { moderation: { grants: ['https://x.com'], mayUseMyTabs: false } } })
  const tab = (await f.run('chrome.tabs.create', { url: PAGE })).tab
  const h = xProfile(build)
  const original = f.chrome.tabs.sendMessage
  f.chrome.tabs.sendMessage = (tabId, message, options, cb) => {
    if (tabId === tab.id && ['hermes-local-risk', 'hermes-command'].includes(message.type)) {
      f.log.sent.push({ tabId, message, options })
      return h.message(message, {}, response => {
        if (message.type === 'hermes-command') afterCommand?.(f, response)
        cb(response)
      })
    }
    return original(tabId, message, options, cb)
  }
  return { f, h, tab, commands: () => f.log.sent.filter(item => item.tabId === tab.id && item.message.type === 'hermes-command') }
}

test('R29 cron chrome.click / clickByText on a granted X link that navigates in place: ok with navigated, clicked once', async () => {
  const { f, h, tab } = await cronOnX()
  const result = await f.run('chrome.click', { tabId: tab.id, selector: SELECTOR, visual: false })
  assert.equal(result.navigated, true)
  assert.equal(result.url, `${PAGE}/status/${POSTS[0].id}`)
  assert.equal(h.shown.articles[0].time.clicks, 1)

  const other = await cronOnX()
  const byText = await other.f.run('chrome.clickByText', { tabId: other.tab.id, selector: SELECTOR, index: 2, visual: false })
  assert.equal(byText.navigated, true)
  assert.equal(other.h.shown.articles[1].time.clicks, 1)
  assert.equal(other.h.shown.articles[0].time.clicks, 0)
})

test('R29 cron findElement {selector, index} on a granted page picks distinct posts', async () => {
  const { f, tab } = await cronOnX()
  const hrefs = []
  for (const index of [0, 2, 4, 6]) hrefs.push((await f.run('chrome.findElement', { tabId: tab.id, selector: SELECTOR, index, visual: false })).element.href)
  assert.deepEqual(hrefs, POSTS.map(post => `${PAGE}/status/${post.id}`))
  await assert.rejects(f.run('chrome.findElement', { tabId: tab.id, selector: SELECTOR, index: 8, visual: false }), { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })
  const text = await f.run('chrome.findElement', { tabId: tab.id, text: 'One user runs Hermes agents with Vikunja', visual: false })
  assert.match(text.element.text, /Vikunja/)
})

test('R29 a click already delivered is never reported as cancelled or timed out: action_delivered (do not retry)', async () => {
  const cancelled = await cronOnX({}, { afterCommand: f => f.context.cancelBrokerCommands() })
  await assert.rejects(cancelled.f.run('chrome.click', { tabId: cancelled.tab.id, selector: SELECTOR, visual: false }), { code: 'LOCAL_ACTION_ACTION_DELIVERED' })
  assert.equal(cancelled.h.shown.articles[0].time.clicks, 1)

  // The page's click handler runs past the command deadline: the click happened, so the answer says so.
  const slow = await cronOnX({ navigate: false, extra: (_dom, parts) => {
    const a = parts.shown.articles[0].time
    const click = a.click
    a.click = () => { click(); const until = slow.deadline + 50; while (Date.now() < until) {} }
  } })
  slow.deadline = Date.now() + 1500
  await assert.rejects(slow.f.run('chrome.click', { tabId: slow.tab.id, selector: SELECTOR, visual: false }, { deadlineMs: slow.deadline }), { code: 'LOCAL_ACTION_ACTION_DELIVERED' })
  assert.equal(slow.h.shown.articles[0].time.clicks, 1)

  const { brokerError } = await import('../src/broker-client.js')
  assert.equal(brokerError({ code: 'LOCAL_ACTION_ACTION_DELIVERED', message: 'x' }).code, 'action_delivered')
})

test('R29 negatives kept: a refused click (hidden, payment, ungranted) is not "delivered" and clicks nothing', async () => {
  const hidden = await cronOnX({ visible: false })
  await assert.rejects(hidden.f.run('chrome.click', { tabId: hidden.tab.id, selector: SELECTOR, visual: false }), { code: 'LOCAL_ACTION_TARGET_NOT_USABLE' })
  await assert.rejects(hidden.f.run('chrome.clickByText', { tabId: hidden.tab.id, selector: SELECTOR, index: 1, visual: false }), { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })

  const payment = (dom, parts) => {
    const form = dom.body.appendChild(dom.el('form', { action: '/i/pay' }))
    const card = form.appendChild(dom.el('input', { type: 'text', autocomplete: 'cc-number', name: 'cardnumber' }))
    const pay = form.appendChild(dom.el('button', { type: 'submit', id: 'pay' }, 'Pay now'))
    form.elements = [card, pay]
    for (const node of form.elements) node.form = form
    pay.clicks = 0
    pay.click = () => { pay.clicks++ }
    pay.addEventListener('click', () => { pay.clicks++ })
    parts.pay = pay
  }
  const pay = await cronOnX({ extra: payment })
  await assert.rejects(pay.f.run('chrome.clickByText', { tabId: pay.tab.id, selector: 'button', index: 0, visual: false }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  await assert.rejects(pay.f.run('chrome.clickByText', { tabId: pay.tab.id, text: 'Pay now', visual: false }), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  assert.equal(pay.h.pay.clicks, 0)
  assert.equal(pay.commands().length, 0)

  // Ungranted origin: cron is refused before any lookup or click.
  const f = await workerFixture({ profiles: { moderation: { grants: ['https://example.org'], mayUseMyTabs: false } } })
  const tab = (await f.run('chrome.tabs.create', { url: 'https://example.org/' })).tab
  f.tabs.get(tab.id).url = PAGE
  await assert.rejects(f.run('chrome.click', { tabId: tab.id, selector: SELECTOR, visual: false }), error => error.code !== undefined && error.code !== 'LOCAL_ACTION_ACTION_DELIVERED')
  assert.equal(f.log.sent.filter(item => item.message.type === 'hermes-command').length, 0)
})
