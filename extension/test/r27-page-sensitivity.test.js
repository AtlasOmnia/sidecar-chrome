// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// R27 (0.2.1 review F1): the R26 fix exempted every non-data-entry form element from the sensitive-page
// check, so hosted-payment-field checkouts (card inputs in a cross-origin Stripe/Adyen/Braintree iframe)
// lost their only top-document signal: the "Pay with card" submit, a "Save card" submit, a "Card details"
// fieldset, a form-associated custom element. Only NON-SUBMIT buttons are exempt now, and an in-form (or
// visible on-page) payment iframe makes the page sensitive. X's type=button "Remove card preview" (R26)
// still does not make the Reply click sensitive.
const test = require('node:test')
const assert = require('node:assert/strict')
const { loadRichTextHarness } = require('./fixtures/richtext-dom')

function checkout(build, href = 'https://shop.example/checkout') {
  const h = loadRichTextHarness(dom => {
    const form = dom.body.appendChild(build(dom.el, dom))
    if (form && form.elements) for (const node of form.elements) node.form = form
    return { form }
  }, { href })
  h.context.URL = URL
  return h
}
const risk = (h, parameters = { selector: '#submit' }, commandId = 'chrome.click') => new Promise(resolve =>
  h.message({ type: 'hermes-local-risk', commandId, parameters }, {}, response => resolve(response.result)))

// The four page shapes of the review's probe (scratch/sc021/probe2.js, probe3.js): sensitive on v0.1.3, not on 0.2.1.
const SHAPES = {
  'Pay with card submit + Stripe card iframe': el => {
    const f = el('form', { action: 'https://shop.example/pay' })
    f.appendChild(el('div', { id: 'card-element' })).appendChild(el('iframe', { title: 'Secure card payment input frame', src: 'https://js.stripe.com/v3/elements-inner-card.html' }))
    const b = f.appendChild(el('button', { type: 'submit', id: 'submit' }, 'Pay with card'))
    f.elements = [b]
    return f
  },
  'Save card submit (aria-label) + iframe titled card': el => {
    const f = el('form', { action: 'https://shop.example/wallet' })
    f.appendChild(el('iframe', { title: 'card' }))
    const b = f.appendChild(el('button', { type: 'submit', id: 'submit', 'aria-label': 'Save card' }, 'Save'))
    f.elements = [b]
    return f
  },
  'Card details fieldset + Place order': el => {
    const f = el('form', { action: 'https://shop.example/pay' })
    const fs = f.appendChild(el('fieldset', { 'aria-label': 'Card details' }))
    fs.appendChild(el('iframe', { title: 'x' }))
    const b = f.appendChild(el('button', { type: 'submit', id: 'submit' }, 'Place order'))
    f.elements = [fs, b]
    return f
  },
  'form-associated custom element cc-number + Place order': el => {
    const f = el('form', { action: 'https://shop.example/pay' })
    const c = f.appendChild(el('cc-input', { name: 'cc-number' }))
    const b = f.appendChild(el('button', { type: 'submit', id: 'submit' }, 'Place order'))
    f.elements = [c, b]
    return f
  }
}

for (const [name, build] of Object.entries(SHAPES)) {
  test(`R27 F1 ${name}: the submit click is sensitive (asks; never grant-covered)`, async () => {
    const h = checkout(build)
    assert.equal(h.context.hasSensitivePageControls(h.form), true)
    const result = await risk(h)
    assert.equal(result.sensitive, true)
    assert.equal(result.risky, true)
  })
}

test('R27 F1 a Stripe Elements iframe (known payment host, neutral title) makes "Pay now" sensitive', async () => {
  for (const src of ['https://js.stripe.com/v3/elements-inner-payment.html', 'https://checkoutshopper-live.adyen.com/x/securedFields.html',
    'https://assets.braintreegateway.com/web/3.97.0/html/hosted-fields-frame.min.html', 'https://www.paypal.com/smart/buttons',
    'https://js.checkout.com/frames/v2/frame.html', 'https://web.squarecdn.com/v1/square.js', 'https://pci-connect.squareup.com/payments/hydrate']) {
    const h = checkout(el => {
      const f = el('form', { action: 'https://shop.example/pay' })
      f.appendChild(el('div', { id: 'payment-element' })).appendChild(el('iframe', { title: 'Secure input frame', src }))
      const b = f.appendChild(el('button', { type: 'submit', id: 'submit' }, 'Pay now'))
      f.elements = [b]
      return f
    })
    assert.equal((await risk(h)).sensitive, true, src)
  }
})

test('R27 F1 an iframe named/titled for payment makes the form sensitive, even when the submit is type=button', async () => {
  for (const attrs of [{ title: 'Secure payment input frame' }, { name: '__privateStripeFrame-card' }, { title: 'Credit card number' }]) {
    const h = checkout(el => {
      const f = el('form', { action: 'https://shop.example/pay' })
      f.appendChild(el('iframe', attrs))
      const b = f.appendChild(el('button', { type: 'button', id: 'submit' }, 'Pay now'))
      f.elements = [b]
      return f
    })
    assert.equal((await risk(h)).sensitive, true, JSON.stringify(attrs))
  }
})

test('R27 F1 a visible payment iframe outside the form (or with no form) still makes button clicks sensitive', async () => {
  const h = checkout((el, dom) => {
    dom.body.appendChild(el('div', { id: 'pay' })).appendChild(el('iframe', { src: 'https://js.stripe.com/v3/elements-inner-card.html', title: 'Secure input frame' }))
    return el('button', { id: 'submit' }, 'Continue')
  })
  assert.equal((await risk(h)).sensitive, true)
})

test('R27 F1 a hidden payment-host helper frame outside any form (Stripe.js controller) does not make the page sensitive', async () => {
  const h = checkout((el, dom) => {
    dom.body.appendChild(el('iframe', { name: '__privateStripeController1', src: 'https://js.stripe.com/v3/controller.html', 'aria-hidden': 'true' }))
    return el('button', { type: 'button', id: 'submit' }, 'Next page')
  }, 'https://news.example/article')
  assert.equal((await risk(h)).sensitive, false)
  assert.equal(h.context.hasSensitivePageControls(null), false)
})

test('R27 F1 an ordinary iframe (video, captcha) in a form does not make it sensitive', async () => {
  const h = checkout(el => {
    const f = el('form', { action: 'https://blog.example/comment' })
    f.appendChild(el('iframe', { title: 'YouTube video player', src: 'https://www.youtube.com/embed/x' }))
    f.appendChild(el('iframe', { title: 'reCAPTCHA', src: 'https://www.google.com/recaptcha/api2/anchor' }))
    const t = f.appendChild(el('textarea', { name: 'comment' }))
    const b = f.appendChild(el('button', { type: 'submit', id: 'submit' }, 'Post comment'))
    f.elements = [t, b]
    return f
  }, 'https://blog.example/post')
  assert.equal((await risk(h)).sensitive, false)
})

test('R27 F1 page-sensitivity signals: only non-submit buttons are exempt', () => {
  const h = checkout(el => el('div'))
  const el = h.dom.el
  const signal = h.context.isPageSensitivityField
  for (const attrs of [{ type: 'button' }, { type: 'reset' }, { type: 'file' }]) assert.equal(signal(el('input', attrs)), false, JSON.stringify(attrs))
  for (const type of ['button', 'reset', 'BUTTON']) assert.equal(signal(el('button', { type })), false, type)
  for (const attrs of [{ type: 'submit' }, { type: 'image' }, {}, { type: 'text' }, { type: 'hidden' }]) assert.equal(signal(el('input', attrs)), true, JSON.stringify(attrs))
  for (const attrs of [{ type: 'submit' }, {}, { type: 'menu' }]) assert.equal(signal(el('button', attrs)), true, `button ${JSON.stringify(attrs)}`)
  for (const tag of ['fieldset', 'object', 'output', 'cc-input', 'textarea', 'select']) assert.equal(signal(el(tag)), true, tag)
})

test('R27 F1 a fieldset whose legend names the card counts', async () => {
  const h = checkout(el => {
    const f = el('form', { action: 'https://shop.example/pay' })
    const fs = f.appendChild(el('fieldset'))
    fs.appendChild(el('legend', {}, 'Card details'))
    const b = f.appendChild(el('button', { type: 'submit', id: 'submit' }, 'Place order'))
    f.elements = [fs, b]
    return f
  })
  assert.equal((await risk(h)).sensitive, true)
})

// R26 must stay fixed: X's reply form with a link card ("Remove card preview" is type=button).
test('R27 F1 keeps R26: X Reply with a link card stays routine; a submit-type "Remove card preview" would count', async () => {
  const build = removeType => el => {
    const f = el('form', { action: 'https://x.com/compose/post?in_reply_to=1' })
    const t = f.appendChild(el('textarea', { 'aria-label': 'Post your reply' }))
    const rc = f.appendChild(el('div', { class: 'card' })).appendChild(el('button', { type: removeType, 'aria-label': 'Remove card preview' }))
    const file = f.appendChild(el('input', { type: 'file', 'aria-hidden': 'true' }))
    const r = f.appendChild(el('button', { type: 'button', id: 'submit' }, 'Reply'))
    f.elements = [t, rc, file, r]
    return f
  }
  const ok = checkout(build('button'), 'https://x.com/compose/post?in_reply_to=1')
  assert.equal((await risk(ok, { role: 'button', name: 'Reply' })).sensitive, false)
  const submit = checkout(build('submit'), 'https://x.com/compose/post?in_reply_to=1')
  assert.equal((await risk(submit, { role: 'button', name: 'Reply' })).sensitive, true)
})
