// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R31 Phase 0: the structure-only capture keeps anchors and leaks nothing. Synthetic page only (no live mailbox):
// secrets are planted in text, fields, text-like attributes, ids, classes, data-* values, URLs, a shadow root, a
// same-origin frame AND inside allowlisted attributes (data-testid, data-automationid, role, an allowlisted id).
import test from 'node:test'
import assert from 'node:assert/strict'
import { collectInPage, skeleton, makeHasher, leakCheck, routeTemplate, reduceAttributes } from './capture_structure.mjs'

const SECRETS = ['pat.example@private.example', 'Quarterly example log', 'Pat Example', '4155550123', 'private.example', 'hunter2-password',
  'Ticket 99887766', 'Re: schedule', 'pat@example.invalid', 'AAQkSECRETITEM1234567', 'secret-folder-Legal', 'tok_live_abcdefgh123']
const text = data => ({ nodeType: 3, data })
function el(tag, attrs = {}, children = [], extra = {}) {
  return { nodeType: 1, tagName: tag.toUpperCase(), attributes: Object.entries(attrs).map(([name, value]) => ({ name, value })), childNodes: children, ...extra }
}
function page() {
  const shadow = { nodeType: 11, childNodes: [el('button', { 'aria-label': 'Reply to Pat Example', role: 'button' }, [text('Reply')])] }
  const frameDoc = { nodeType: 9, documentElement: el('html', {}, [el('body', {}, [text('Re: schedule draft text')])]) }
  const crossOrigin = Object.defineProperty(el('iframe', { src: 'https://attachments.office.net/preview?token=tok_live_abcdefgh123' }), 'contentDocument', { get() { throw new Error('cross-origin') } })
  return el('html', { lang: 'en' }, [el('body', { class: 'msg-from-pat theme-dark' }, [
    el('button', { id: 'mectrl_main_trigger', 'aria-label': 'Account manager for pat.example@private.example', type: 'button' }, [el('span', { id: 'mectrl_currentAccount_secondary' }, [text('pat.example@private.example')])]),
    el('div', { role: 'tree', 'aria-label': 'Folders' }, [
      el('div', { role: 'treeitem', 'data-folder-name': 'secret-folder-Legal', 'aria-selected': 'true', 'aria-expanded': 'Quarterly example log' }, [text('Legal')])]),
    el('div', { role: 'listbox' }, [
      el('div', { role: 'option', 'data-convid': 'AAQkSECRETITEM1234567', 'aria-label': 'Unread From Pat Example, Quarterly example log', id: 'user-pat.example' }, [
        el('span', { title: 'pat@example.invalid' }, [text('Pat Example')]),
        el('span', { 'data-testid': 'subject' }, [text('Quarterly example log')]),
        el('span', { 'data-testid': 'pat.example@private.example' }, [text('x')]),
        el('span', { 'data-automationid': '4155550123' }, []),
        el('span', { role: 'Ticket 99887766 note' }, []),
        el('a', { href: 'https://outlook.office.com/mail/inbox/id/AAQkSECRETITEM1234567?login_hint=pat.example%40private.example' }, [text('open')]),
        el('a', { href: 'https://tracker.private.example/click?u=4155550123' }, [text('track')]),
        el('time', { datetime: '2026-11-27T14:05:00Z' }, [text('Thu')])])]),
    el('input', { 'aria-label': 'Search', type: 'search', value: 'hunter2-password', placeholder: 'Search Pat Example' }),
    el('textarea', { name: 'body' }, [text('Re: schedule')]),
    el('div', { id: 'divRplyFwdMsg' }, [text('From: Pat Example')]),
    el('div', { 'aria-label': 'Host' }, [], { shadowRoot: shadow }),
    el('iframe', { src: 'https://outlook.office.com/owa/frame' }, [], { contentDocument: frameDoc }),
    crossOrigin
  ])])
}

test('R31 capture: no planted secret, address, digit run or denied domain survives; leak check is clean', () => {
  const result = skeleton(collectInPage(page()), { origin: 'https://outlook.office.com/mail/inbox/id/AAQkSECRETITEM1234567' })
  const json = JSON.stringify(result)
  for (const secret of SECRETS) assert.ok(!json.toLowerCase().includes(secret.toLowerCase()), secret)
  assert.doesNotMatch(json, /@/)
  assert.doesNotMatch(json, /\d{7,}/)
  assert.deepEqual(leakCheck(result, { deny: SECRETS, denyDomains: ['private.example'] }), [])
})

test('R31 capture: adapter anchors survive (roles, data-testid, aria state, known ids, structure, shadow root, same-origin frame)', () => {
  const result = skeleton(collectInPage(page()), { origin: 'https://outlook.office.com/mail/' })
  const json = JSON.stringify(result)
  for (const anchor of ['"role":"tree"', '"role":"treeitem"', '"role":"listbox"', '"role":"option"', '"data-testid":"subject"', '"aria-selected":"true"',
    '"id":"mectrl_main_trigger"', '"id":"divRplyFwdMsg"', '"type":"search"', '"tag":"#shadow-root"', '"sameOrigin":true', '"sameOrigin":false', '"datetime":']) assert.ok(json.includes(anchor), anchor)
  assert.match(json, /"data-convid":"h:[a-p]{12}"/, 'attribute names stay; non-allowlisted values are keyed hashes')
  assert.match(json, /"aria-label":"len:\d+"/)
  assert.match(json, /"data-testid":"h:[a-p]{12}"/, 'an allowlisted attribute holding data is hashed')
  assert.match(json, /"aria-expanded":"len:\d+"/, 'a state attribute with a non-state value keeps its length only')
  assert.equal(result.crossOriginFrames, 1)
  assert.ok(json.includes('"https://outlook.office.com/mail/inbox/id/:id"'), 'same-origin URL as a route template, no query')
  assert.ok(!json.includes('"value":'), 'field values are never collected')
})

test('R31 capture: hashes are keyed (local key, never written) and consistent within a run', () => {
  const a = makeHasher(Buffer.alloc(32, 1)), b = makeHasher(Buffer.alloc(32, 2))
  assert.equal(a('x'), a('x'))
  assert.notEqual(a('x'), b('x'))
  const one = JSON.stringify(skeleton(collectInPage(page()), { hash: a })), two = JSON.stringify(skeleton(collectInPage(page()), { hash: b }))
  assert.notEqual(one, two)
  assert.deepEqual(reduceAttributes({ class: 'a b' }, a), { class: `${a('a')} ${a('b')}` })
})

test('R31 capture: route templates and the leak check catch what they must (negative controls)', () => {
  assert.equal(routeTemplate('https://outlook.office.com/mail/inbox/id/AAMkADk0%3D?x=1#y'), 'https://outlook.office.com/mail/inbox/id/:id')
  assert.equal(routeTemplate('javascript:alert(1)'), 'javascript:[opaque]')
  assert.ok(leakCheck({ a: 'mail me at x@y.example' }).length > 0)
  assert.ok(leakCheck({ a: 'case 12345678' }).length > 0)
  assert.ok(leakCheck({ a: 'see PRIVATE.example' }, { denyDomains: ['private.example'] }).length > 0)
  assert.ok(leakCheck({ a: 'Pat' }, { deny: ['pat'] }).length > 0)
  const hits = leakCheck({ a: 'x@y.example' }, { deny: ['Pat Example'] })
  assert.ok(!hits.join(' ').includes('Pat'), 'a leak report names patterns and lengths, never the denied text')
})
