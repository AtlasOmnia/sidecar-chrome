// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const readContentScript = require('./fixtures/content-script-source')
const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')

const {
  REDACTED_VALUE,
  isSensitiveFieldName,
  hasSensitiveAutocomplete,
  isInputValueSensitive,
  isSensitiveNodeSnapshot,
  sanitizeToolResult,
  redactSensitiveFieldsInClone
} = require('../content-script')

class FakeElement {}

global.Element = FakeElement

function createElement(attributes = {}, props = {}) {
  const element = Object.create(FakeElement.prototype)
  Object.assign(element, props)
  element.getAttribute = (name) => attributes[name] || null
  return element
}

test('content script helper identifies sensitive field names', () => {
  assert.equal(isSensitiveFieldName('password'), true)
  assert.equal(isSensitiveFieldName('api_key'), true)
  assert.equal(isSensitiveFieldName('normalField'), false)
})

test('content script helper identifies sensitive autocomplete values', () => {
  assert.equal(hasSensitiveAutocomplete('current-password'), true)
  assert.equal(hasSensitiveAutocomplete('off'), false)
})

test('content script helper identifies sensitive input elements', () => {
  const passwordField = createElement({ autocomplete: 'new-password' }, {
    tagName: 'INPUT',
    type: 'text',
    name: 'password'
  })

  assert.equal(isInputValueSensitive(passwordField), true)

  const normalField = createElement({}, {
    tagName: 'INPUT',
    type: 'text',
    name: 'search'
  })
  assert.equal(isInputValueSensitive(normalField), false)
})

test('content script helper identifies sensitive accessibility nodes', () => {
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', name: 'password' }), true)
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', value: 'hidden-value', state: { hidden: true } }), true)
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'div', value: 'x' }), false)
})

test('content script redacts typing and clipboard values and preserves metadata', () => {
  const typeResult = sanitizeToolResult('chrome.type', {
    action: 'type',
    value: 'top-secret',
    inserted: 'top-secret'
  })

  assert.equal(typeResult.value, REDACTED_VALUE)
  assert.equal(typeResult.valueMeta.length, 10)
  assert.equal(typeResult.valueMeta.redacted, true)
  assert.equal(typeResult.inserted, REDACTED_VALUE)
  assert.equal(typeResult.insertedMeta.length, 10)

  const clipboardResult = sanitizeToolResult('chrome.clipboard.pasteText', {
    action: 'clipboard.pasteText',
    value: 'clipboard-secret',
    valueLength: 15
  })

  assert.equal(clipboardResult.value, REDACTED_VALUE)
  assert.equal(clipboardResult.valueMeta.length, 16)
  assert.equal(clipboardResult.valueMeta.present, true)
})

test('content script redacts sensitive DOM and accessibility node values', () => {
  const payload = {
    snapshot: {
      nodes: [
        {
          tagName: 'input',
          type: 'text',
          name: 'username',
          value: 'visible-username',
          state: { hidden: false },
          autocomplete: 'username'
        },
        {
          tagName: 'input',
          type: 'text',
          value: 'password-secret',
          name: 'password-field',
          state: { hidden: false }
        },
        {
          tagName: 'span',
          value: 'public-text'
        }
      ]
    },
    token: 'super-token'
  }

  const result = sanitizeToolResult('chrome.dom.snapshot', payload)

  assert.equal(result.snapshot.nodes[0].value, 'visible-username')
  assert.equal(result.snapshot.nodes[0].valueMeta, undefined)
  assert.equal(result.snapshot.nodes[1].value, REDACTED_VALUE)
  assert.equal(result.snapshot.nodes[1].valueMeta.present, true)
  assert.equal(result.snapshot.nodes[2].value, 'public-text')
  assert.equal(result.token, REDACTED_VALUE)
  assert.equal(result.tokenMeta.length, 11)
})

test('content script redacts sensitive values before serializing raw HTML', () => {
  const passwordSource = createElement({ autocomplete: 'current-password' }, {
    tagName: 'INPUT',
    type: 'password',
    name: 'password'
  })
  const ordinarySource = createElement({}, {
    tagName: 'INPUT',
    type: 'text',
    name: 'search'
  })
  const passwordClone = {
    tagName: 'INPUT',
    attributes: {},
    setAttribute(name, value) { this.attributes[name] = value }
  }
  const ordinaryClone = {
    tagName: 'INPUT',
    attributes: {},
    setAttribute(name, value) { this.attributes[name] = value }
  }
  const sourceRoot = {
    querySelectorAll() { return [passwordSource, ordinarySource] }
  }
  const clonedRoot = {
    querySelectorAll() { return [passwordClone, ordinaryClone] }
  }

  redactSensitiveFieldsInClone(sourceRoot, clonedRoot)

  assert.equal(passwordClone.attributes.value, REDACTED_VALUE)
  assert.equal(ordinaryClone.attributes.value, undefined)
})

function createContentScriptDeadlineHarness(tagName = 'BUTTON', options = {}) {
  let target = null
  class HarnessElement {
    constructor(tagName, options = {}) {
      this.tagName = tagName
      this.nodeType = 1
      this.parentElement = null
      this.type = options.type || 'text'
      this.href = options.href || ''
      this.attributeValues = options.attributes || {}
      this.attributes = Object.entries(this.attributeValues).map(([name, value]) => ({ name, value }))
      this.value = 'original'
      this.isContentEditable = false
      this.disabled = false
      this.selectionStart = 0
      this.selectionEnd = 0
      this.focusCalls = 0
      this.clickCalls = 0
      this.events = []
    }

    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(this.attributeValues, name)
        ? this.attributeValues[name]
        : null
    }

    getBoundingClientRect() {
      return { left: 0, top: 0, width: 120, height: 24 }
    }

    focus() {
      this.focusCalls += 1
    }

    click() {
      this.clickCalls += 1
    }

    closest() {
      return this
    }

    dispatchEvent(event) {
      this.events.push(event.type)
      return true
    }
  }

  class HarnessEvent {
    constructor(type, options = {}) {
      this.type = type
      Object.assign(this, options)
    }
  }

  const context = vm.createContext({
    Element: HarnessElement,
    Node: { ELEMENT_NODE: 1 },
    Event: HarnessEvent,
    KeyboardEvent: HarnessEvent,
    MouseEvent: HarnessEvent,
    PointerEvent: HarnessEvent,
    window: {
      getComputedStyle: () => ({ visibility: 'visible', display: 'block' }),
      getSelection: () => ({ rangeCount: 0, toString: () => '' })
    },
    document: {
      contains: () => true,
      querySelector: () => target,
      querySelectorAll: () => [],
      body: null,
      documentElement: null,
      activeElement: null
    },
    console,
    CSS: { escape: value => String(value) },
    module: { exports: {} },
    exports: {},
    setTimeout,
    clearTimeout
  })
  const source = readContentScript()
  vm.runInContext(source, context)
  target = new HarnessElement(tagName, options)
  context.document.activeElement = target
  const nodeId = context.ensureNodeId(target)
  const originalDateNow = vm.runInContext('Date.now', context)
  context.__originalDateNow = originalDateNow
  context.__deadlineNow = () => 1000
  vm.runInContext('Date.now = () => __deadlineNow()', context)
  return {
    context,
    target,
    nodeId,
    restore() {
      vm.runInContext('Date.now = __originalDateNow', context)
    }
  }
}

function createContentScriptClickHarness(options = {}) {
  let target = null
  const defaultRect = { x: 10, y: 20, left: 10, top: 20, right: 130, bottom: 44, width: 120, height: 24 }
  const style = {
    display: 'block',
    visibility: 'visible',
    opacity: '1',
    ...(options.style || {})
  }

  class HarnessElement {
    constructor(tagName, config = {}) {
      this.tagName = tagName
      this.nodeType = 1
      this.parentElement = null
      this.children = []
      this.id = config.id || ''
      this.className = config.className || ''
      this.textContent = config.textContent || ''
      this.type = config.type === undefined ? '' : config.type
      this.href = config.href || ''
      this.name = config.name || ''
      this.computedStyle = { ...config.style }
      this.value = config.value === undefined ? '' : config.value
      this.hidden = config.hidden === true
      this.inert = config.inert === true
      this.disabled = config.disabled === true
      this.tabIndex = 0
      this.attributeValues = { ...(config.attributes || {}) }
      this.attributes = Object.entries(this.attributeValues).map(([name, value]) => ({ name, value }))
      this.focusCalls = 0
      this.clickCalls = 0
      this.events = []
      this.rectReads = 0
    }

    getAttribute(name) {
      return Object.prototype.hasOwnProperty.call(this.attributeValues, name)
        ? this.attributeValues[name]
        : null
    }

    hasAttribute(name) {
      return Object.prototype.hasOwnProperty.call(this.attributeValues, name)
    }

    getBoundingClientRect() {
      this.rectReads += 1
      if (this === target && typeof options.onRect === 'function') options.onRect(this, this.rectReads)
      return options.rect || defaultRect
    }

    focus() {
      this.focusCalls += 1
      if (typeof options.onFocus === 'function') options.onFocus(this)
    }

    scrollIntoView() {}

    click() {
      this.clickCalls += 1
      if (typeof options.onClick === 'function') options.onClick(this)
    }

    dispatchEvent(event) {
      this.events.push(event.type)
      if (typeof options.onDispatch === 'function') options.onDispatch(this, event)
      return true
    }

    closest(selector) {
      let current = this
      while (current) {
        const matches = String(selector).split(',').some((part) => {
          const candidate = part.trim().toLowerCase()
          if (candidate === 'label') return current.tagName.toLowerCase() === 'label'
          if (candidate === '[role=button]') return current.getAttribute('role') === 'button'
          if (candidate === '[onclick]') return current.hasAttribute('onclick')
          if (candidate === '[tabindex]') return current.hasAttribute('tabindex')
          return candidate === current.tagName.toLowerCase()
        })
        if (matches) return current
        current = current.parentElement
      }
      return null
    }
  }

  const documentElement = new HarnessElement('HTML', {})
  const ancestorElements = []
  target = new HarnessElement(options.tagName || 'BUTTON', options)
  let child = target
  for (const ancestorConfig of options.ancestors || []) {
    const parent = new HarnessElement(ancestorConfig.tagName || 'DIV', ancestorConfig)
    parent.children.push(child)
    child.parentElement = parent
    ancestorElements.push(parent)
    child = parent
  }
  documentElement.children.push(child)
  child.parentElement = documentElement

  const windowObject = {
    location: { href: 'https://example.test/' },
    parent: null,
    top: null,
    name: '',
    innerWidth: 1280,
    innerHeight: 720,
    scrollX: 0,
    scrollY: 0,
    devicePixelRatio: 1,
    getComputedStyle: element => ({
      display: 'block',
      visibility: 'visible',
      opacity: '1',
      pointerEvents: 'auto',
      ...style,
      ...(element?.computedStyle || {})
    }),
    getSelection: () => ({ rangeCount: 0, toString: () => '' })
  }
  windowObject.parent = windowObject
  windowObject.top = windowObject

  const documentObject = {
    contains(value) {
      let current = value
      while (current) {
        if (current === documentElement) return true
        current = current.parentElement
      }
      return false
    },
    querySelector: selector => selector === (options.selector || '#target') ? target : null,
    querySelectorAll: () => [],
    elementFromPoint: () => target,
    getElementById: () => null,
    createRange: () => ({
      selectNodeContents() {},
      collapse() {},
      setStart() {},
      setEnd() {}
    }),
    body: documentElement,
    documentElement,
    activeElement: null,
    title: 'Test page',
    dir: ''
  }

  class HarnessEvent {
    constructor(type, eventOptions = {}) {
      this.type = type
      Object.assign(this, eventOptions)
    }
  }

  const context = vm.createContext({
    Element: HarnessElement,
    Node: { ELEMENT_NODE: 1 },
    Event: HarnessEvent,
    KeyboardEvent: HarnessEvent,
    MouseEvent: HarnessEvent,
    PointerEvent: HarnessEvent,
    URL,
    window: windowObject,
    document: documentObject,
    console,
    module: { exports: {} },
    exports: {},
    setTimeout,
    clearTimeout
  })
  const source = readContentScript()
  vm.runInContext(source, context)
  context.document.activeElement = target
  const nodeId = context.ensureNodeId(target)
  return { context, target, ancestors: ancestorElements, nodeId }
}

function assertStableClickTargetBlock(error) {
  assert.equal(error?.message, 'Target element is not usable')
  assert.equal(error?.message.includes('#target'), false)
  assert.equal(error?.message.includes('Run safe action'), false)
  return true
}

function assertStableClickVisibilityBlock(error) {
  assert.equal(error?.message, 'Target element is not visible')
  assert.equal(error?.message.includes('#target'), false)
  assert.equal(error?.message.includes('Run safe action'), false)
  return true
}

function assertStableGuardedClickRiskBlock(error) {
  assert.equal(error?.code, 'BLOCKED_RISKY_TARGET')
  assert.equal(error?.message, 'Target is not safe for guarded click')
  assert.equal(error?.message.includes('Confirm'), false)
  assert.equal(error?.message.includes('submit'), false)
  return true
}

function invokePointerClick(harness, mode, extraParameters = {}) {
  const parameters = mode === 'clickByText'
    ? { nodeId: harness.nodeId, visual: false, clickCount: 2, button: 0, ...extraParameters }
    : { x: 20, y: 30, visual: false, clickCount: 2, button: 0, ...extraParameters }
  return harness.context.handleCommand({
    commandId: mode === 'clickByText' ? 'chrome.clickByText' : 'chrome.clickAt',
    parameters
  })
}

const clickStateCases = [
  { name: 'target hidden property', options: { hidden: true } },
  { name: 'target hidden attribute', options: { attributes: { hidden: '' } } },
  { name: 'target aria-hidden case-normalized', options: { attributes: { 'aria-hidden': '  TrUe  ' } } },
  { name: 'target inert property', options: { inert: true } },
  { name: 'target inert attribute', options: { attributes: { inert: '' } } }
]

const clickAncestorCases = [
  { name: 'hidden ancestor', options: { ancestors: [{ attributes: { hidden: '' } }] } },
  { name: 'aria-hidden ancestor', options: { ancestors: [{ attributes: { 'aria-hidden': ' TRUE ' } }] } },
  { name: 'inert ancestor property', options: { ancestors: [{ inert: true }] } },
  { name: 'inert ancestor attribute', options: { ancestors: [{ attributes: { inert: '' } }] } }
]

test('content script rejects hidden, aria-hidden, and inert native click targets before element.click', () => {
  for (const testCase of clickStateCases) {
    const harness = createContentScriptClickHarness(testCase.options)
    assert.throws(
      () => harness.context.runClick({ nodeId: harness.nodeId, visual: false }),
      assertStableClickTargetBlock,
      testCase.name
    )
    assert.equal(harness.target.clickCalls, 0, testCase.name)
    assert.equal(harness.target.focusCalls, 0, testCase.name)
    assert.deepEqual(harness.target.events, [], testCase.name)
  }
})

test('content script rejects hidden, aria-hidden, and inert ancestors before native element.click', () => {
  for (const testCase of clickAncestorCases) {
    const harness = createContentScriptClickHarness(testCase.options)
    assert.throws(
      () => harness.context.runClick({ nodeId: harness.nodeId, visual: false }),
      assertStableClickTargetBlock,
      testCase.name
    )
    assert.equal(harness.target.clickCalls, 0, testCase.name)
    assert.equal(harness.target.focusCalls, 0, testCase.name)
    assert.deepEqual(harness.target.events, [], testCase.name)
  }
})

test('content script rejects hidden, aria-hidden, and inert targets before pointer event dispatch', () => {
  for (const testCase of [...clickStateCases, ...clickAncestorCases]) {
    for (const mode of ['clickByText', 'clickAt']) {
      const harness = createContentScriptClickHarness(testCase.options)
      assert.throws(
        () => invokePointerClick(harness, mode),
        assertStableClickTargetBlock,
        `${testCase.name} ${mode}`
      )
      assert.equal(harness.target.clickCalls, 0, `${testCase.name} ${mode}`)
      assert.equal(harness.target.focusCalls, 0, `${testCase.name} ${mode}`)
      assert.deepEqual(harness.target.events, [], `${testCase.name} ${mode}`)
    }
  }
})

test('content script rechecks native and pointer targets after focus before mutation', () => {
  for (const state of [
    { name: 'aria-hidden', apply: element => { element.attributeValues['aria-hidden'] = 'true' } },
    { name: 'inert', apply: element => { element.inert = true } }
  ]) {
    const nativeHarness = createContentScriptClickHarness({
      onFocus: state.apply
    })
    assert.throws(
      () => nativeHarness.context.runClick({ nodeId: nativeHarness.nodeId, visual: false }),
      assertStableClickTargetBlock,
      `native ${state.name}`
    )
    assert.equal(nativeHarness.target.focusCalls, 1, `native ${state.name}`)
    assert.equal(nativeHarness.target.clickCalls, 0, `native ${state.name}`)
    assert.deepEqual(nativeHarness.target.events, [], `native ${state.name}`)

    for (const mode of ['clickByText', 'clickAt']) {
      const pointerHarness = createContentScriptClickHarness({
        onFocus: state.apply
      })
      assert.throws(
        () => invokePointerClick(pointerHarness, mode),
        assertStableClickTargetBlock,
        `${mode} ${state.name}`
      )
      assert.equal(pointerHarness.target.focusCalls, 1, `${mode} ${state.name}`)
      assert.equal(pointerHarness.target.clickCalls, 0, `${mode} ${state.name}`)
      assert.deepEqual(pointerHarness.target.events, [], `${mode} ${state.name}`)
    }
  }
})

test('content script guarded native clicks recheck current risk metadata after focus and before click', () => {
  const cases = [
    {
      name: 'button becomes submit input',
      options: {
        onFocus(element) {
          element.tagName = 'INPUT'
          element.type = 'submit'
        }
      }
    },
    {
      name: 'name becomes Confirm',
      options: {
        onFocus(element) {
          element.name = 'Confirm'
        }
      }
    },
    {
      name: 'visible text becomes Confirm',
      options: {
        onFocus(element) {
          element.textContent = 'Confirm'
        }
      }
    },
    {
      name: 'class becomes submit_button',
      options: {
        onFocus(element) {
          element.className = 'submit_button'
        }
      }
    }
  ]

  for (const testCase of cases) {
    const harness = createContentScriptClickHarness(testCase.options)
    assert.throws(
      () => harness.context.runClick({
        nodeId: harness.nodeId,
        visual: false,
        guardedRisk: true
      }),
      assertStableGuardedClickRiskBlock,
      testCase.name
    )
    assert.equal(harness.target.focusCalls, 1, testCase.name)
    assert.equal(harness.target.clickCalls, 0, testCase.name)
    assert.deepEqual(harness.target.events, [], testCase.name)
  }

  for (const type of ['password', 'file', 'hidden']) {
    const harness = createContentScriptClickHarness({
      tagName: 'INPUT',
      type
    })
    assert.throws(
      () => harness.context.runClick({
        nodeId: harness.nodeId,
        visual: false,
        guardedRisk: true
      }),
      assertStableGuardedClickRiskBlock,
      `initial ${type} input`
    )
    assert.equal(harness.target.clickCalls, 0, `initial ${type} input`)
  }

  const preclickHarness = createContentScriptClickHarness({
    onRect(element, reads) {
      if (reads === 2) element.id = 'confirm-action'
    }
  })
  assert.throws(
    () => preclickHarness.context.runClick({
      nodeId: preclickHarness.nodeId,
      visual: false,
      guardedRisk: true
    }),
    assertStableGuardedClickRiskBlock,
    'preclick identity mutation'
  )
  assert.equal(preclickHarness.target.clickCalls, 0)
})

test('content script guarded clicks reject unsafe links and allow safe links on native and pointer paths', () => {
  const unsafeLinks = [
    'javascript:alert(1)',
    'data:text/html,confirm',
    'vbscript:Execute(1)',
    'file:///tmp/report',
    'blob:https://example.test/id'
  ]
  for (const href of unsafeLinks) {
    for (const mode of ['native', 'clickByText', 'clickAt']) {
      const harness = createContentScriptClickHarness({
        tagName: 'A',
        href,
        attributes: { href }
      })
      const invoke = mode === 'native'
        ? () => harness.context.runClick({ nodeId: harness.nodeId, visual: false, guardedRisk: true })
        : () => invokePointerClick(harness, mode, { guardedRisk: true })
      assert.throws(invoke, assertStableGuardedClickRiskBlock, `${mode} ${href}`)
      assert.equal(harness.target.clickCalls, 0, `${mode} ${href}`)
      assert.deepEqual(harness.target.events, [], `${mode} ${href}`)
    }
  }

  for (const href of ['/next', 'https://example.test/next', '#result']) {
    const nativeHarness = createContentScriptClickHarness({
      tagName: 'A',
      href,
      attributes: { href }
    })
    nativeHarness.context.runClick({ nodeId: nativeHarness.nodeId, visual: false, guardedRisk: true })
    assert.equal(nativeHarness.target.clickCalls, 1, `native ${href}`)

    for (const mode of ['clickByText', 'clickAt']) {
      const pointerHarness = createContentScriptClickHarness({
        tagName: 'A',
        href,
        attributes: { href }
      })
      invokePointerClick(pointerHarness, mode, { guardedRisk: true })
      assert.equal(pointerHarness.target.clickCalls, 0, `${mode} ${href}`)
      assert.equal(pointerHarness.target.events.length, 12, `${mode} ${href}`)
    }
  }
})

test('content script guarded clicks reject opacity and pointer-events none on targets and ancestors', () => {
  const blockedCases = [
    { name: 'target opacity zero', options: { style: { opacity: '0' } } },
    { name: 'target pointer-events none', options: { style: { pointerEvents: 'none' } } },
    { name: 'ancestor opacity zero', options: { ancestors: [{ style: { opacity: '0' } }] } },
    // R24: pointer-events inherits, so a none ancestor without a re-enable makes the target compute none.
    { name: 'ancestor pointer-events none inherited by the target', options: { style: { pointerEvents: 'none' }, ancestors: [{ style: { pointerEvents: 'none' } }] } }
  ]

  for (const testCase of blockedCases) {
    const nativeHarness = createContentScriptClickHarness(testCase.options)
    assert.throws(
      () => nativeHarness.context.runClick({ nodeId: nativeHarness.nodeId, visual: false, guardedRisk: true }),
      assertStableClickVisibilityBlock,
      `native ${testCase.name}`
    )
    assert.equal(nativeHarness.target.clickCalls, 0, `native ${testCase.name}`)

    for (const mode of ['clickByText', 'clickAt']) {
      const pointerHarness = createContentScriptClickHarness(testCase.options)
      assert.throws(
        () => invokePointerClick(pointerHarness, mode, { guardedRisk: true }),
        assertStableClickVisibilityBlock,
        `${mode} ${testCase.name}`
      )
      assert.equal(pointerHarness.target.clickCalls, 0, `${mode} ${testCase.name}`)
      assert.deepEqual(pointerHarness.target.events, [], `${mode} ${testCase.name}`)
    }
  }

  const positiveHarness = createContentScriptClickHarness({
    style: { opacity: '1', pointerEvents: 'auto' },
    ancestors: [{ style: { opacity: '1', pointerEvents: 'auto' } }]
  })
  positiveHarness.context.runClick({ nodeId: positiveHarness.nodeId, visual: false, guardedRisk: true })
  assert.equal(positiveHarness.target.clickCalls, 1)

  // R24: a pointer-events:none ancestor (X's modal layer) whose target re-enables pointer-events
  // (computed auto) leaves the target interactive.
  const reenabledHarness = createContentScriptClickHarness({
    style: { pointerEvents: 'auto' },
    ancestors: [{ style: { pointerEvents: 'none' } }]
  })
  reenabledHarness.context.runClick({ nodeId: reenabledHarness.nodeId, visual: false, guardedRisk: true })
  assert.equal(reenabledHarness.target.clickCalls, 1)
})

test('content script guarded native and pointer clicks stop when the deadline expires during final dispatch checks', () => {
  let now = 1000
  const nativeHarness = createContentScriptClickHarness({
    onRect(element, reads) {
      if (reads === 2) now = 2000
    }
  })
  nativeHarness.context.__testNow = () => now
  vm.runInContext('Date.now = () => __testNow()', nativeHarness.context)
  assert.throws(
    () => nativeHarness.context.runClick({
      nodeId: nativeHarness.nodeId,
      visual: false,
      guardedRisk: true,
      deadlineAt: 1500
    }),
    error => error?.code === 'DEADLINE_EXCEEDED'
  )
  assert.equal(nativeHarness.target.clickCalls, 0)

  now = 1000
  const pointerHarness = createContentScriptClickHarness({
    onDispatch(_element, event) {
      if (event.type === 'pointerover') now = 2000
    }
  })
  pointerHarness.context.__testNow = () => now
  vm.runInContext('Date.now = () => __testNow()', pointerHarness.context)
  assert.throws(
    () => invokePointerClick(pointerHarness, 'clickByText', {
      guardedRisk: true,
      deadlineAt: 1500
    }),
    error => error?.code === 'DEADLINE_EXCEEDED'
  )
  assert.deepEqual(pointerHarness.target.events, ['pointerover'])
})

test('content script preserves safe visible actionable native and pointer clicks', () => {
  const nativeHarness = createContentScriptClickHarness()
  const nativeResult = nativeHarness.context.runClick({ nodeId: nativeHarness.nodeId, visual: false })
  assert.equal(nativeResult.action, 'click')
  assert.equal(nativeHarness.target.focusCalls, 1)
  assert.equal(nativeHarness.target.clickCalls, 1)

  const expectedEvents = [
    'pointerover', 'pointermove', 'pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click',
    'pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click'
  ]
  for (const mode of ['clickByText', 'clickAt']) {
    const pointerHarness = createContentScriptClickHarness()
    const pointerResult = invokePointerClick(pointerHarness, mode)
    assert.equal(pointerResult.action, mode)
    assert.equal(pointerHarness.target.focusCalls, 1, mode)
    assert.equal(pointerHarness.target.clickCalls, 0, mode)
    assert.deepEqual(pointerHarness.target.events, expectedEvents, mode)
  }
})

test('content script blocks nonactionable DOM clicks and preserves actionable controls', () => {
  const blockedCases = [
    { name: 'div role group', tagName: 'DIV', options: { attributes: { role: 'group' } } },
    { name: 'roleless div', tagName: 'DIV' },
    { name: 'text input', tagName: 'INPUT', options: { type: 'text' } },
    { name: 'label', tagName: 'LABEL' }
  ]
  for (const testCase of blockedCases) {
    const harness = createContentScriptDeadlineHarness(testCase.tagName, testCase.options)
    try {
      assert.throws(
        () => harness.context.runClick({ nodeId: harness.nodeId, visual: false }),
        error => error?.message === 'Target element is not actionable',
        testCase.name
      )
      assert.equal(harness.target.clickCalls, 0, testCase.name)
      assert.equal(harness.target.focusCalls, 0, testCase.name)
    } finally {
      harness.restore()
    }
  }

  const actionableCases = [
    { name: 'button', tagName: 'BUTTON' },
    { name: 'anchor with href', tagName: 'A', options: { href: '/next', attributes: { href: '/next' } } },
    { name: 'checkbox input', tagName: 'INPUT', options: { type: 'checkbox' } },
    { name: 'radio input', tagName: 'INPUT', options: { type: 'radio' } },
    { name: 'button input', tagName: 'INPUT', options: { type: 'button' } },
    { name: 'select', tagName: 'SELECT' },
    { name: 'option', tagName: 'OPTION' },
    { name: 'summary', tagName: 'SUMMARY' },
    { name: 'custom button role', tagName: 'DIV', options: { attributes: { role: 'button' } } }
  ]
  for (const testCase of actionableCases) {
    const harness = createContentScriptDeadlineHarness(testCase.tagName, testCase.options)
    try {
      const result = harness.context.runClick({ nodeId: harness.nodeId, visual: false })
      assert.equal(result.action, 'click', testCase.name)
      assert.equal(harness.target.clickCalls, 1, testCase.name)
    } finally {
      harness.restore()
    }
  }
})

test('content script rejects an expired click before element.click mutates the page', () => {
  const harness = createContentScriptDeadlineHarness()
  try {
    assert.throws(
      () => harness.context.runClick({ nodeId: harness.nodeId, visual: false, deadlineAt: 900 }),
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(harness.target.clickCalls, 0)
    assert.equal(harness.target.focusCalls, 0)
  } finally {
    harness.restore()
  }
})

test('content script rejects an expired type before input mutation', () => {
  const harness = createContentScriptDeadlineHarness('INPUT')
  try {
    assert.throws(
      () => harness.context.runTypeIntoField({
        nodeId: harness.nodeId,
        text: 'replacement',
        replace: true,
        visual: false,
        deadlineAt: 900
      }),
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(harness.target.value, 'original')
    assert.equal(harness.target.focusCalls, 0)
    assert.deepEqual(harness.target.events, [])
  } finally {
    harness.restore()
  }
})

function createContentScriptSnapshotHarness(rawName, options = {}) {
  class HarnessElement {
    constructor() {
      this.tagName = options.tagName || 'INPUT'
      this.nodeType = 1
      this.parentElement = null
      this.id = ''
      this.className = ''
      this.textContent = ''
      this.type = options.type === undefined ? 'text' : options.type
      this.name = rawName
      this.value = options.value === undefined ? '' : options.value
      this.selectionStart = options.selectionStart === undefined ? 0 : options.selectionStart
      this.selectionEnd = options.selectionEnd === undefined ? 0 : options.selectionEnd
      this.hidden = false
      this.disabled = false
      this.required = false
      this.readOnly = false
      this.isContentEditable = false
      this.tabIndex = 0
      this.attributes = [{ name: 'name', value: rawName }]
    }

    getAttribute(name) {
      return name === 'name' ? rawName : null
    }

    getBoundingClientRect() {
      return { x: 0, y: 0, left: 0, top: 0, right: 120, bottom: 24, width: 120, height: 24 }
    }

    closest() {
      return null
    }
  }

  const field = new HarnessElement()
  const root = {
    querySelectorAll() {
      return [field]
    }
  }
  const context = vm.createContext({
    Element: HarnessElement,
    Node: { ELEMENT_NODE: 1 },
    window: {
      location: { href: 'https://example.test/' },
      parent: null,
      name: '',
      innerWidth: 1280,
      innerHeight: 720,
      scrollX: 0,
      scrollY: 0,
      devicePixelRatio: 1,
      getComputedStyle: () => ({ visibility: 'visible', display: 'block' })
    },
    document: {
      body: root,
      documentElement: null,
      activeElement: null,
      title: 'Test page',
      dir: '',
      querySelectorAll: () => [],
      contains: () => true
    },
    console,
    module: { exports: {} },
    exports: {}
  })
  const source = readContentScript()
  vm.runInContext(source, context)
  return { context, field }
}

test('content normalization exposes only numeric selection offsets for supported fields', () => {
  const cases = [
    { tagName: 'INPUT', type: 'text', value: 'ABCDE', selectionStart: 1, selectionEnd: 4, selected: 'BCD' },
    { tagName: 'TEXTAREA', type: '', value: 'ABCDE', selectionStart: 1, selectionEnd: 4, selected: 'BCD' }
  ]

  for (const testCase of cases) {
    const harness = createContentScriptSnapshotHarness('display-name', testCase)
    const normalized = harness.context.normalizeElement(harness.field)
    assert.equal(normalized.selection.start, 1, testCase.tagName)
    assert.equal(normalized.selection.end, 4, testCase.tagName)
    assert.deepEqual(JSON.parse(JSON.stringify(normalized.selection)), { start: 1, end: 4 }, testCase.tagName)
    assert.equal(Object.prototype.hasOwnProperty.call(normalized.selection, 'text'), false, testCase.tagName)
    assert.equal(JSON.stringify(normalized.selection).includes(testCase.selected), false, testCase.tagName)
  }

  const numberHarness = createContentScriptSnapshotHarness('quantity', {
    tagName: 'INPUT',
    type: 'number',
    value: '123',
    selectionStart: null,
    selectionEnd: null
  })
  const numberSelection = numberHarness.context.normalizeElement(numberHarness.field).selection
  assert.equal(numberSelection.start, 3)
  assert.equal(numberSelection.end, 3)

  const buttonHarness = createContentScriptSnapshotHarness('button', {
    tagName: 'BUTTON',
    type: 'button',
    value: 'not-editable'
  })
  assert.equal(Object.prototype.hasOwnProperty.call(
    buttonHarness.context.normalizeElement(buttonHarness.field),
    'selection'
  ), false)
})

test('content snapshot preserves raw HTML names separately from accessible names', () => {
  for (const rawName of ['otp', 'credential']) {
    const harness = createContentScriptSnapshotHarness(rawName)
    const snapshot = harness.context.handleCommand({
      commandId: 'chrome.accessibility.snapshot',
      parameters: { maxNodes: 25, includeHidden: false }
    })
    assert.equal(snapshot.nodes.length, 1, rawName)
    const [node] = snapshot.nodes
    assert.equal(node.rawName, rawName, rawName)
    assert.equal(node.name, '', rawName)
    assert.ok(node.value === null || node.value === REDACTED_VALUE, rawName)
    assert.equal(node.text, '', rawName)
    assert.equal(Object.prototype.hasOwnProperty.call(node, 'defaultValue'), false, rawName)
  }
})
test('content classifier recognizes normalized sensitive names without substring false positives', () => {
  const sensitiveNames = [
    'otp',
    'OTP',
    'oneTimePassword',
    'one_time_password',
    'one-time-password',
    'one time password',
    'onetimepassword',
    'credential',
    'credentials',
    'authorization',
    'authorizationCode',
    'privateKey',
    'private_key',
    'private-key',
    'private key',
    'privatekey',
    'sessionKey',
    'session_key',
    'session-key',
    'session key',
    'sessionkey',
    'apiKey',
    'apikey',
    'creditCard',
    'creditcard',
    'cardNumber',
    'cardnumber',
    'accountNumber',
    'accountnumber',
    'routingNumber',
    'routingnumber',
    'socialSecurityNumber',
    'socialsecuritynumber',
    'paymentMethod',
    'payment_method',
    'CVV',
    'CVC',
    'PIN',
    'password',
    'passcode',
    'token',
    'secret'
  ]
  for (const name of sensitiveNames) {
    assert.equal(isSensitiveFieldName(name), true, name)
  }
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', rawName: 'otp', type: 'text' }), true)
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', htmlName: 'privateKey', type: 'text' }), true)

  const safeNames = [
    'spin',
    'spindle',
    'spinField',
    'monkey',
    'hockey',
    'tokenize',
    'display name',
    'author',
    'authenticationish',
    'credentialize'
  ]
  for (const name of safeNames) {
    assert.equal(isSensitiveFieldName(name), false, name)
  }
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', rawName: 'spin', type: 'text' }), false)
})

test('content classifier completes required vocabulary with safe collapsed-prefix boundaries', () => {
  const sensitiveNames = [
    'account',
    'card',
    'routing',
    'social',
    'api',
    'private',
    'session',
    'billingaccountnumber',
    'myapikey',
    'usercredential',
    'privateKey',
    'private_key',
    'private-key',
    'private key',
    'privatekey',
    'sessionKey',
    'session_key',
    'session-key',
    'session key',
    'sessionkey',
    'authorization',
    'authorizationCode',
    'authorization_code',
    'authorization-code',
    'authorization code',
    'authorizationcode',
    'credential',
    'credentials',
    'otp',
    'OTP',
    'payment',
    'apiKey',
    'api_key',
    'api-key',
    'creditCard',
    'credit_card',
    'accountNumber',
    'account_number',
    'routingNumber',
    'routing_number',
    'socialSecurityNumber',
    'social_security_number',
    'oneTimeCode',
    'one_time_code',
    'oneTimePassword',
    'one_time_password'
  ]
  const benignNames = [
    'spin',
    'spindle',
    'monkey',
    'hockey',
    'tokenize',
    'display name',
    'discard',
    'cardigan',
    'socialite',
    'sessional',
    'privateer',
    'apiary',
    'accounting'
  ]

  for (const name of sensitiveNames) {
    assert.equal(isSensitiveFieldName(name), true, name)
  }
  for (const name of benignNames) {
    assert.equal(isSensitiveFieldName(name), false, name)
  }
})


function createContentScriptMutationHarness(options = {}) {
  let target = null
  const defaultRect = { x: 0, y: 0, left: 0, top: 0, right: 120, bottom: 24, width: 120, height: 24 }
  const defaultStyle = {
    display: 'block',
    visibility: 'visible',
    opacity: '1',
    pointerEvents: 'auto'
  }

  class HarnessElement {
    constructor(tagName, config = {}) {
      this.tagName = tagName
      this.nodeType = 1
      this.parentElement = null
      this.children = []
      this.id = config.id || ''
      this.className = config.className || ''
      this.textContent = config.textContent || ''
      this.type = config.type === undefined ? 'text' : config.type
      this.name = config.name || ''
      this.computedStyle = { ...(config.style || {}) }
      this.value = config.value === undefined ? 'original' : config.value
      this.selectionStart = config.selectionStart === undefined ? 0 : config.selectionStart
      this.selectionEnd = config.selectionEnd === undefined ? 0 : config.selectionEnd
      this.hidden = config.hidden === true
      this.disabled = config.disabled === true
      this.readOnly = config.readOnly === true
      this.inert = config.inert === true
      this.required = false
      this.isContentEditable = config.isContentEditable === true
      this.isConnected = config.isConnected !== false
      this.tabIndex = 0
      this.attributeValues = { ...(config.attributes || {}) }
      this.attributes = Object.entries(this.attributeValues).map(([name, value]) => ({ name, value }))
      this.focusCalls = 0
      this.events = []
      this.rectReads = 0
    }

    getAttribute(name) {
      if (typeof options.onAttribute === 'function') options.onAttribute(this, name)
      return Object.prototype.hasOwnProperty.call(this.attributeValues, name)
        ? this.attributeValues[name]
        : null
    }

    hasAttribute(name) {
      return Object.prototype.hasOwnProperty.call(this.attributeValues, name)
    }

    getBoundingClientRect() {
      this.rectReads += 1
      if (this === target && typeof options.onRect === 'function') options.onRect(this, this.rectReads)
      return options.rect || defaultRect
    }

    focus() {
      this.focusCalls += 1
      if (typeof options.onFocus === 'function') options.onFocus(this)
    }

    dispatchEvent(event) {
      this.events.push(event.type)
      return true
    }

    closest() {
      return null
    }
  }

  class HarnessEvent {
    constructor(type, eventOptions = {}) {
      this.type = type
      Object.assign(this, eventOptions)
    }
  }

  const documentElement = new HarnessElement('HTML')
  const ancestorElements = []
  target = new HarnessElement(options.tagName || 'INPUT', options)
  let child = target
  for (const ancestorConfig of options.ancestors || []) {
    const parent = new HarnessElement(ancestorConfig.tagName || 'DIV', ancestorConfig)
    parent.children.push(child)
    child.parentElement = parent
    ancestorElements.push(parent)
    child = parent
  }
  documentElement.children.push(child)
  child.parentElement = documentElement

  const windowObject = {
    location: { href: 'https://example.test/' },
    parent: null,
    top: null,
    name: '',
    innerWidth: 1280,
    innerHeight: 720,
    scrollX: 0,
    scrollY: 0,
    devicePixelRatio: 1,
    getComputedStyle: element => {
      if (typeof options.onComputedStyle === 'function') options.onComputedStyle(element)
      return { ...defaultStyle, ...(element?.computedStyle || {}) }
    },
    getSelection: () => ({ rangeCount: 0, toString: () => '' })
  }
  windowObject.parent = windowObject
  windowObject.top = windowObject
  const documentObject = {
    contains(value) {
      let current = value
      while (current) {
        if (current === documentElement) return true
        current = current.parentElement
      }
      return false
    },
    querySelector: selector => selector === (options.selector || '#target') ? target : null,
    querySelectorAll: () => [],
    getElementById: () => null,
    createRange: () => ({
      selectNodeContents() {},
      collapse() {},
      setStart() {},
      setEnd() {}
    }),
    body: documentElement,
    documentElement,
    activeElement: null,
    title: 'Test page',
    dir: ''
  }
  const context = vm.createContext({
    Element: HarnessElement,
    Node: { ELEMENT_NODE: 1 },
    Event: HarnessEvent,
    KeyboardEvent: HarnessEvent,
    MouseEvent: HarnessEvent,
    PointerEvent: HarnessEvent,
    CSS: { escape: value => String(value) },
    window: windowObject,
    document: documentObject,
    console,
    module: { exports: {} },
    exports: {},
    setTimeout,
    clearTimeout
  })
  const script = readContentScript()
  vm.runInContext(script, context)
  context.document.activeElement = target
  const nodeId = context.ensureNodeId(target)
  return { context, target, ancestors: ancestorElements, nodeId }
}

function assertStableFormMutationBlock(error) {
  assert.equal(error?.code, 'FORM_MUTATION_TARGET_UNUSABLE')
  assert.equal(error?.message, 'Target is not safe for form mutation')
  assert.equal(error?.message.includes('original'), false)
  assert.equal(error?.message.includes('replacement'), false)
  return true
}

test('content script blocks unsafe form mutation targets before focus and assignment', () => {
  const cases = [
    { name: 'readonly property', options: { readOnly: true } },
    { name: 'readonly attribute', options: { attributes: { readonly: '' } } },
    { name: 'aria readonly', options: { attributes: { 'aria-readonly': 'true' } } },
    { name: 'disabled property', options: { disabled: true } },
    { name: 'aria disabled', options: { attributes: { 'aria-disabled': 'true' } } },
    { name: 'hidden property', options: { hidden: true } },
    { name: 'hidden attribute', options: { attributes: { hidden: '' } } },
    { name: 'aria hidden', options: { attributes: { 'aria-hidden': 'true' } } },
    { name: 'inert property', options: { inert: true } },
    { name: 'inert attribute', options: { attributes: { inert: '' } } },
    { name: 'display none', options: { style: { display: 'none' } } },
    { name: 'visibility hidden', options: { style: { visibility: 'hidden' } } },
    { name: 'opacity zero', options: { style: { opacity: '0' } } },
    { name: 'zero width', options: { rect: { width: 0, height: 24 } } },
    { name: 'zero height', options: { rect: { width: 120, height: 0 } } },
    { name: 'invalid geometry', options: { rect: { width: '120', height: 24 } } },
    { name: 'disconnected element', options: { isConnected: false, selector: '#target' } },
    { name: 'password type', options: { type: 'password' } },
    { name: 'hidden type', options: { type: 'hidden' } },
    { name: 'file type', options: { type: 'file' } },
    { name: 'sensitive autocomplete', options: { attributes: { autocomplete: 'current-password' } } },
    { name: 'sensitive name', options: { name: 'password' } }
  ]

  for (const testCase of cases) {
    const harness = createContentScriptMutationHarness(testCase.options)
    try {
      assert.throws(
        () => harness.context.runTypeIntoField({
          nodeId: harness.nodeId,
          selector: testCase.options.selector,
          text: 'replacement',
          replace: true,
          visual: false
        }),
        assertStableFormMutationBlock,
        testCase.name
      )
      assert.equal(harness.target.value, 'original', testCase.name)
      assert.equal(harness.target.focusCalls, 0, testCase.name)
      assert.deepEqual(harness.target.events, [], testCase.name)
    } finally {
      delete harness.context
    }
  }
})

test('content script blocks form mutation when the target or any ancestor is hidden, inert, or effectively invisible', () => {
  const cases = [
    { name: 'target pointer events none', options: { style: { pointerEvents: 'none' } } },
    { name: 'hidden ancestor property', options: { ancestors: [{ hidden: true }] } },
    { name: 'hidden ancestor attribute', options: { ancestors: [{ attributes: { hidden: '' } }] } },
    { name: 'aria-hidden ancestor', options: { ancestors: [{ attributes: { 'aria-hidden': ' TRUE ' } }] } },
    { name: 'inert ancestor property', options: { ancestors: [{ inert: true }] } },
    { name: 'inert ancestor attribute', options: { ancestors: [{ attributes: { inert: '' } }] } },
    { name: 'display none ancestor', options: { ancestors: [{ style: { display: 'none' } }] } },
    { name: 'visibility hidden ancestor', options: { ancestors: [{ style: { visibility: 'hidden' } }] } },
    { name: 'visibility collapse ancestor', options: { ancestors: [{ style: { visibility: 'collapse' } }] } },
    { name: 'opacity zero ancestor', options: { ancestors: [{ style: { opacity: '0' } }] } },
    // R24: pointer-events inherits; the target computes none unless it re-enables (see the next test).
    { name: 'pointer events none ancestor inherited by the target', options: { style: { pointerEvents: 'none' }, ancestors: [{ style: { pointerEvents: 'none' } }] } }
  ]

  for (const testCase of cases) {
    const harness = createContentScriptMutationHarness(testCase.options)
    assert.throws(
      () => harness.context.runTypeIntoField({
        nodeId: harness.nodeId,
        text: 'replacement',
        replace: true,
        visual: false
      }),
      assertStableFormMutationBlock,
      testCase.name
    )
    assert.equal(harness.target.value, 'original', testCase.name)
    assert.equal(harness.target.focusCalls, 0, testCase.name)
    assert.deepEqual(harness.target.events, [], testCase.name)
  }
})

test('R24 content script types into a target that re-enables pointer-events under a pointer-events:none ancestor', () => {
  const harness = createContentScriptMutationHarness({
    style: { pointerEvents: 'auto' },
    ancestors: [{ style: { pointerEvents: 'none' } }, { style: { pointerEvents: 'none' } }]
  })
  harness.context.runTypeIntoField({ nodeId: harness.nodeId, text: 'replacement', replace: true, visual: false })
  assert.equal(harness.target.value, 'replacement')
})

test('content script rechecks nested ancestor safety after focus before final form assignment', () => {
  const harness = createContentScriptMutationHarness({
    ancestors: [
      { style: { opacity: '1', pointerEvents: 'auto' } },
      { style: { display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto' } }
    ],
    onFocus(element) {
      element.parentElement.parentElement.computedStyle.display = 'none'
    }
  })

  assert.throws(
    () => harness.context.runTypeIntoField({
      nodeId: harness.nodeId,
      text: 'replacement',
      replace: true,
      visual: false
    }),
    assertStableFormMutationBlock
  )
  assert.equal(harness.target.value, 'original')
  assert.equal(harness.target.focusCalls, 1)
  assert.deepEqual(harness.target.events, [])
})

test('content script rejects deadline races before clear and final value assignments', () => {
  const cases = [
    {
      name: 'replace true clear path',
      parameters: { replace: true, selectionStart: 0, selectionEnd: 0 }
    },
    {
      name: 'replace false selection path',
      parameters: { replace: false, selectionStart: 1, selectionEnd: 4 }
    }
  ]

  for (const testCase of cases) {
    let now = 1000
    let armed = false
    let expired = false
    let harness = null
    let currentValue = 'original'
    let assignments = 0
    const options = {
      value: 'original',
      selectionStart: testCase.parameters.selectionStart,
      selectionEnd: testCase.parameters.selectionEnd,
      onAttribute(element, name) {
        if (element === harness?.target && armed && !expired && name === 'contenteditable') {
          now = 2000
          expired = true
        }
      }
    }
    harness = createContentScriptMutationHarness(options)
    Object.defineProperty(harness.target, 'value', {
      configurable: true,
      enumerable: true,
      get() {
        armed = true
        return currentValue
      },
      set(value) {
        assignments += 1
        currentValue = value
      }
    })
    harness.context.__deadlineNow = () => now
    vm.runInContext('Date.now = () => __deadlineNow()', harness.context)

    assert.throws(
      () => harness.context.runTypeIntoField({
        nodeId: harness.nodeId,
        text: 'replacement',
        ...testCase.parameters,
        visual: false,
        deadlineAt: 1500
      }),
      error => error?.code === 'DEADLINE_EXCEEDED',
      testCase.name
    )
    assert.equal(expired, true, testCase.name)
    assert.equal(currentValue, 'original', testCase.name)
    assert.equal(assignments, 0, testCase.name)
    assert.equal(harness.target.focusCalls, 1, testCase.name)
    assert.deepEqual(harness.target.events, [], testCase.name)
  }
})

test('content script rechecks form safety after focus and before final assignment', () => {
  const focusHarness = createContentScriptMutationHarness({
    onFocus(element) {
      element.readOnly = true
    }
  })
  assert.throws(
    () => focusHarness.context.runTypeIntoField({
      nodeId: focusHarness.nodeId,
      text: 'replacement',
      replace: true,
      visual: false
    }),
    assertStableFormMutationBlock
  )
  assert.equal(focusHarness.target.value, 'original')
  assert.equal(focusHarness.target.focusCalls, 1)
  assert.deepEqual(focusHarness.target.events, [])

  const assignmentHarness = createContentScriptMutationHarness({ value: 'original', selectionStart: 1, selectionEnd: 1 })
  let currentValue = 'original'
  let valueReads = 0
  Object.defineProperty(assignmentHarness.target, 'value', {
    configurable: true,
    enumerable: true,
    get() {
      valueReads += 1
      if (valueReads === 1) this.readOnly = true
      return currentValue
    },
    set(value) {
      currentValue = value
    }
  })
  assert.throws(
    () => assignmentHarness.context.runTypeIntoField({
      nodeId: assignmentHarness.nodeId,
      text: 'replacement',
      replace: false,
      visual: false
    }),
    assertStableFormMutationBlock
  )
  assert.equal(currentValue, 'original')
  assert.equal(assignmentHarness.target.focusCalls, 1)
  assert.deepEqual(assignmentHarness.target.events, [])
})

test('content script preserves safe visible input and textarea replacement and selection', () => {
  const visibleAncestors = [
    { style: { display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto' } },
    { style: { display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto' } }
  ]
  const inputHarness = createContentScriptMutationHarness({
    value: 'original',
    selectionStart: 0,
    selectionEnd: 0,
    ancestors: visibleAncestors
  })
  const inputResult = inputHarness.context.runTypeIntoField({
    nodeId: inputHarness.nodeId,
    text: 'replacement',
    replace: true,
    visual: false
  })
  assert.equal(inputResult.value, 'replacement')
  assert.equal(inputHarness.target.value, 'replacement')
  assert.equal(inputHarness.target.focusCalls, 1)
  assert.deepEqual(inputHarness.target.events, ['input', 'change'])

  const textareaHarness = createContentScriptMutationHarness({
    tagName: 'TEXTAREA',
    value: 'original',
    selectionStart: 1,
    selectionEnd: 4,
    ancestors: visibleAncestors
  })
  const textareaResult = textareaHarness.context.runTypeIntoField({
    nodeId: textareaHarness.nodeId,
    text: 'X',
    replace: false,
    visual: false
  })
  assert.equal(textareaResult.value, 'oXinal')
  assert.equal(textareaHarness.target.value, 'oXinal')
  assert.equal(textareaResult.selection.type, 'field')
  assert.equal(textareaResult.selection.start, 2)
  assert.equal(textareaResult.selection.end, 2)
  assert.equal(textareaResult.selection.text, '')
  assert.deepEqual(textareaHarness.target.events, ['input', 'change'])
})

// R23: a contenteditable target no longer takes the value-assignment path. It types only through
// the editor's own input paths (test/r23-richtext-typing.test.js); without them it fails closed,
// never assigning textContent and never firing synthetic input/change.
test('content script never assigns a contenteditable value; without editing support it fails closed', async () => {
  const harness = createContentScriptMutationHarness({
    tagName: 'DIV',
    isContentEditable: true,
    textContent: 'original'
  })
  await assert.rejects(
    async () => harness.context.runTypeIntoField({
      nodeId: harness.nodeId,
      text: 'replacement',
      replace: true,
      visual: false
    }),
    error => ['EDITOR_REJECTED_TEXT', 'FORM_MUTATION_TARGET_UNUSABLE'].includes(error?.code) && !/original|replacement/.test(error.message)
  )
  assert.equal(harness.target.textContent, 'original')
  assert.deepEqual(harness.target.events, [])
})

test('content classifier aligns class metadata sensitivity while preserving benign CSS classes', () => {
  const makeInput = (className) => createElement({
    class: className
  }, {
    tagName: 'INPUT',
    type: 'text',
    name: 'display name',
    className
  })

  assert.equal(isInputValueSensitive(makeInput('api-key')), true)
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', type: 'text', className: 'api-key' }), true)
  assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', type: 'text', class: 'api-key' }), true)

  for (const className of ['cardigan', 'apiary', 'profile-card']) {
    assert.equal(isInputValueSensitive(makeInput(className)), false, className)
    assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', type: 'text', className }), false, className)
    assert.equal(isSensitiveNodeSnapshot({ tagName: 'input', type: 'text', class: className }), false, className)
  }

  const attributeOnlyInput = createElement({ class: 'api-key' }, {
    tagName: 'INPUT',
    type: 'text',
    name: 'display name',
    className: ''
  })
  assert.equal(isInputValueSensitive(attributeOnlyInput), true)
})

test('content script rejects affirmative contenteditable properties and attributes before input or textarea mutation', () => {
  const affirmativeCases = [
    { name: 'contentEditable boolean true', property: true },
    { name: 'contentEditable string true', property: 'true' },
    { name: 'contentEditable plaintext-only', property: 'plaintext-only' },
    { name: 'contentEditable empty attribute value', property: '' },
    { name: 'contenteditable attribute empty', options: { attributes: { contenteditable: '' } } },
    { name: 'isContentEditable property true', options: { isContentEditable: true } }
  ]

  for (const tagName of ['INPUT', 'TEXTAREA']) {
    for (const testCase of affirmativeCases) {
      const harness = createContentScriptMutationHarness({
        tagName,
        ...(testCase.options || {})
      })
      if (testCase.property !== undefined) harness.target.contentEditable = testCase.property

      assert.throws(
        () => harness.context.runTypeIntoField({
          nodeId: harness.nodeId,
          text: 'replacement',
          replace: true,
          visual: false
        }),
        assertStableFormMutationBlock,
        `${tagName}/${testCase.name}`
      )
      assert.equal(harness.target.value, 'original', `${tagName}/${testCase.name}`)
      assert.equal(harness.target.focusCalls, 0, `${tagName}/${testCase.name}`)
      assert.deepEqual(harness.target.events, [], `${tagName}/${testCase.name}`)
    }
  }
})

test('content script preserves false or absent contenteditable evidence for input and textarea mutation', () => {
  const safeCases = [
    { name: 'contentEditable boolean false', property: false },
    { name: 'contentEditable string false', property: 'false' },
    { name: 'contenteditable attribute false', options: { attributes: { contenteditable: 'false' } } },
    { name: 'null contentEditable', property: null },
    { name: 'absent contenteditable evidence', options: {} }
  ]

  for (const tagName of ['INPUT', 'TEXTAREA']) {
    for (const testCase of safeCases) {
      const harness = createContentScriptMutationHarness({
        tagName,
        ...(testCase.options || {})
      })
      if (testCase.property !== undefined) harness.target.contentEditable = testCase.property

      const result = harness.context.runTypeIntoField({
        nodeId: harness.nodeId,
        text: 'replacement',
        replace: true,
        visual: false
      })
      assert.equal(result.value, 'replacement', `${tagName}/${testCase.name}`)
      assert.equal(harness.target.value, 'replacement', `${tagName}/${testCase.name}`)
      assert.equal(harness.target.focusCalls, 1, `${tagName}/${testCase.name}`)
      assert.deepEqual(harness.target.events, ['input', 'change'], `${tagName}/${testCase.name}`)
    }
  }
})


function configureMutationHarnessLabel(harness, text, options = {}) {
  const fieldId = options.fieldId || 'computed-field'
  const labelId = options.labelId || 'computed-label'
  const label = {
    id: labelId,
    tagName: 'LABEL',
    textContent: text,
    getAttribute(name) {
      return name === 'for' ? fieldId : null
    }
  }
  harness.target.id = fieldId
  harness.target.closest = selector => selector === 'label' ? label : null
  if (options.ariaLabelledBy) {
    harness.target.attributeValues['aria-labelledby'] = options.ariaLabelledBy
    harness.target.attributes = Object.entries(harness.target.attributeValues)
      .map(([name, value]) => ({ name, value }))
  }
  const originalQuerySelector = harness.context.document.querySelector
  const originalGetElementById = harness.context.document.getElementById
  harness.context.CSS = { escape: value => String(value) }
  harness.context.document.querySelector = selector => (
    selector === `label[for="${fieldId}"]`
      ? label
      : originalQuerySelector(selector)
  )
  harness.context.document.getElementById = id => (
    id === labelId ? label : originalGetElementById(id)
  )
  return label
}

function configureNativeDisabledMatching(harness) {
  harness.target.matches = selector => {
    if (selector !== ':disabled') return false
    if (harness.target.disabled || harness.target.hasAttribute('disabled')) return true
    return harness.ancestors.some(ancestor => (
      ancestor.tagName.toLowerCase() === 'fieldset' && ancestor.disabled
    ))
  }
}

test('content script rejects effectively disabled fieldset descendants before focus and assignment', () => {
  const harness = createContentScriptMutationHarness({
    value: 'original',
    ancestors: [{ tagName: 'FIELDSET', disabled: true }]
  })
  configureNativeDisabledMatching(harness)

  assert.equal(harness.target.disabled, false)
  assert.equal(harness.target.matches(':disabled'), true)
  assert.throws(
    () => harness.context.runTypeIntoField({
      nodeId: harness.nodeId,
      text: 'replacement',
      replace: true,
      visual: false
    }),
    assertStableFormMutationBlock
  )
  assert.equal(harness.target.value, 'original')
  assert.equal(harness.target.focusCalls, 0)
  assert.deepEqual(harness.target.events, [])
})

test('content script rejects aria-disabled ancestors before focus and assignment', () => {
  const harness = createContentScriptMutationHarness({
    value: 'original',
    ancestors: [{ attributes: { 'aria-disabled': ' TRUE ' } }]
  })
  configureNativeDisabledMatching(harness)

  assert.equal(harness.target.matches(':disabled'), false)
  assert.throws(
    () => harness.context.runTypeIntoField({
      nodeId: harness.nodeId,
      text: 'replacement',
      replace: true,
      visual: false
    }),
    assertStableFormMutationBlock
  )
  assert.equal(harness.target.value, 'original')
  assert.equal(harness.target.focusCalls, 0)
  assert.deepEqual(harness.target.events, [])
})

test('content script trusts native :disabled matching for fieldset legend exceptions', () => {
  const harness = createContentScriptMutationHarness({
    value: 'original',
    ancestors: [{ tagName: 'FIELDSET', disabled: true }]
  })
  harness.target.matches = selector => selector === ':disabled' ? false : false

  const result = harness.context.runTypeIntoField({
    nodeId: harness.nodeId,
    text: 'replacement',
    replace: true,
    visual: false
  })
  assert.equal(result.value, 'replacement')
  assert.equal(harness.target.value, 'replacement')
  assert.equal(harness.target.focusCalls, 1)
  assert.deepEqual(harness.target.events, ['input', 'change'])
})

test('content script rechecks native and aria disabled ancestors after focus before assignment', () => {
  const cases = [
    {
      name: 'fieldset becomes disabled',
      options: { ancestors: [{ tagName: 'FIELDSET' }] },
      apply(harness) {
        harness.ancestors[0].disabled = true
      }
    },
    {
      name: 'ancestor becomes aria-disabled',
      options: { ancestors: [{ attributes: {} }] },
      apply(harness) {
        harness.ancestors[0].attributeValues['aria-disabled'] = 'true'
      }
    }
  ]

  for (const testCase of cases) {
    let harness = null
    harness = createContentScriptMutationHarness({
      value: 'original',
      ...testCase.options,
      onFocus() {
        testCase.apply(harness)
      }
    })
    configureNativeDisabledMatching(harness)

    assert.throws(
      () => harness.context.runTypeIntoField({
        nodeId: harness.nodeId,
        text: 'replacement',
        replace: true,
        visual: false
      }),
      assertStableFormMutationBlock,
      testCase.name
    )
    assert.equal(harness.target.value, 'original', testCase.name)
    assert.equal(harness.target.focusCalls, 1, testCase.name)
    assert.deepEqual(harness.target.events, [], testCase.name)
  }
})

test('content script rejects a sensitive associated label and preserves the value-free error', () => {
  const harness = createContentScriptMutationHarness({
    value: 'original',
    name: 'display name'
  })
  configureMutationHarnessLabel(harness, 'Password')

  assert.throws(
    () => harness.context.runTypeIntoField({
      nodeId: harness.nodeId,
      text: 'replacement',
      replace: true,
      visual: false
    }),
    assertStableFormMutationBlock
  )
  assert.equal(harness.target.value, 'original')
  assert.equal(harness.target.focusCalls, 0)
  assert.deepEqual(harness.target.events, [])
})

test('content script rejects sensitive resolved aria-labelledby names', () => {
  for (const text of ['API Key', 'Password']) {
    const harness = createContentScriptMutationHarness({
      value: 'original',
      name: 'display name'
    })
    configureMutationHarnessLabel(harness, text, {
      ariaLabelledBy: 'computed-label'
    })

    assert.throws(
      () => harness.context.runTypeIntoField({
        nodeId: harness.nodeId,
        text: 'replacement',
        replace: true,
        visual: false
      }),
      assertStableFormMutationBlock,
      text
    )
    assert.equal(harness.target.value, 'original', text)
    assert.equal(harness.target.focusCalls, 0, text)
    assert.deepEqual(harness.target.events, [], text)
  }
})

test('content script rechecks computed label sensitivity after focus', () => {
  let label = null
  const harness = createContentScriptMutationHarness({
    value: 'original',
    name: 'display name',
    onFocus() {
      label.textContent = 'Password'
    }
  })
  label = configureMutationHarnessLabel(harness, 'Display name')

  assert.throws(
    () => harness.context.runTypeIntoField({
      nodeId: harness.nodeId,
      text: 'replacement',
      replace: true,
      visual: false
    }),
    assertStableFormMutationBlock
  )
  assert.equal(harness.target.value, 'original')
  assert.equal(harness.target.focusCalls, 1)
  assert.deepEqual(harness.target.events, [])
})

test('content script preserves a benign computed label for form mutation', () => {
  const harness = createContentScriptMutationHarness({
    value: 'original',
    name: 'display name'
  })
  configureMutationHarnessLabel(harness, 'Display name')

  const result = harness.context.runTypeIntoField({
    nodeId: harness.nodeId,
    text: 'replacement',
    replace: true,
    visual: false
  })
  assert.equal(result.value, 'replacement')
  assert.equal(harness.target.value, 'replacement')
  assert.equal(harness.target.focusCalls, 1)
  assert.deepEqual(harness.target.events, ['input', 'change'])
})

function assertStableInvalidSelectionBlock(error) {
  assert.equal(error?.code, 'FORM_MUTATION_TARGET_UNUSABLE')
  assert.equal(error?.message, 'Target is not safe for form mutation')
  assert.equal(error?.message.includes('abcdef'), false)
  assert.equal(error?.message.includes('replacement'), false)
  return true
}

test('content script rejects unsafe explicit selection bounds before assignment', () => {
  const cases = [
    { name: 'start and end exceed live value', selectionStart: 99, selectionEnd: 100 },
    { name: 'negative start', selectionStart: -1, selectionEnd: 2 },
    { name: 'fractional start', selectionStart: 1.5, selectionEnd: 2 },
    { name: 'NaN start', selectionStart: Number.NaN, selectionEnd: 2 },
    { name: 'infinite end', selectionStart: 1, selectionEnd: Number.POSITIVE_INFINITY },
    { name: 'start after end', selectionStart: 4, selectionEnd: 2 },
    { name: 'end exceeds live value', selectionStart: 2, selectionEnd: 99 }
  ]

  for (const testCase of cases) {
    const harness = createContentScriptMutationHarness({
      value: 'abcdef',
      selectionStart: 0,
      selectionEnd: 0
    })
    assert.throws(
      () => harness.context.runTypeIntoField({
        nodeId: harness.nodeId,
        text: 'X',
        replace: false,
        selectionStart: testCase.selectionStart,
        selectionEnd: testCase.selectionEnd,
        visual: false
      }),
      assertStableInvalidSelectionBlock,
      testCase.name
    )
    assert.equal(harness.target.value, 'abcdef', testCase.name)
    assert.equal(harness.target.focusCalls, 1, testCase.name)
    assert.deepEqual(harness.target.events, [], testCase.name)
  }
})

test('content script preserves valid selection deletion, replacement, and append', () => {
  const replacementHarness = createContentScriptMutationHarness({
    value: 'abcdef',
    selectionStart: 1,
    selectionEnd: 3
  })
  const replacement = replacementHarness.context.runTypeIntoField({
    nodeId: replacementHarness.nodeId,
    text: 'X',
    replace: false,
    selectionStart: 1,
    selectionEnd: 3,
    visual: false
  })
  assert.equal(replacement.value, 'aXdef')
  assert.equal(replacement.selection.start, 2)
  assert.equal(replacement.selection.end, 2)
  assert.deepEqual(replacementHarness.target.events, ['input', 'change'])

  const deletionHarness = createContentScriptMutationHarness({
    value: 'abcdef',
    selectionStart: 2,
    selectionEnd: 4
  })
  const deletion = deletionHarness.context.runTypeIntoField({
    nodeId: deletionHarness.nodeId,
    text: '',
    replace: false,
    selectionStart: 2,
    selectionEnd: 4,
    visual: false
  })
  assert.equal(deletion.value, 'abef')
  assert.equal(deletion.selection.start, 2)
  assert.equal(deletion.selection.end, 2)
  assert.deepEqual(deletionHarness.target.events, ['input', 'change'])

  const appendHarness = createContentScriptMutationHarness({
    value: 'abcdef',
    selectionStart: 6,
    selectionEnd: 6
  })
  const append = appendHarness.context.runTypeIntoField({
    nodeId: appendHarness.nodeId,
    text: '!',
    replace: false,
    selectionStart: 6,
    selectionEnd: 6,
    visual: false
  })
  assert.equal(append.value, 'abcdef!')
  assert.equal(append.selection.start, 7)
  assert.equal(append.selection.end, 7)
  assert.deepEqual(appendHarness.target.events, ['input', 'change'])
})

test('content script validates explicit selection against the current live value after focus', () => {
  let currentValue = 'abcdef'
  let assignments = 0
  let harness = null
  harness = createContentScriptMutationHarness({
    value: currentValue,
    selectionStart: 0,
    selectionEnd: 6,
    onFocus() {
      currentValue = 'a'
    }
  })
  Object.defineProperty(harness.target, 'value', {
    configurable: true,
    enumerable: true,
    get() {
      return currentValue
    },
    set(value) {
      assignments += 1
      currentValue = value
    }
  })

  assert.throws(
    () => harness.context.runTypeIntoField({
      nodeId: harness.nodeId,
      text: 'X',
      replace: false,
      selectionStart: 0,
      selectionEnd: 6,
      visual: false
    }),
    assertStableInvalidSelectionBlock
  )
  assert.equal(currentValue, 'a')
  assert.equal(assignments, 0)
  assert.equal(harness.target.focusCalls, 1)
  assert.deepEqual(harness.target.events, [])
})


test('content classifier recognizes bounded collapsed sensitive single-word identifiers across metadata without false positives', () => {
  const sensitiveNames = [
    'mypassword',
    'usertoken',
    'mysecret',
    'billingaccount',
    'myotp',
    'primarypassword',
    'sessiontoken',
    'mypin',
    'userpin'
  ]
  const benignNames = [
    'passwordless',
    'tokenize',
    'spin',
    'spindle',
    'monkey',
    'hockey',
    'accounting',
    'accountant',
    'secretarial',
    'sessional',
    'privateer',
    'apiary',
    'cardamom',
    'mydisplayname',
    'otpish',
    'pinwheel'
  ]
  const metadataKeys = ['name', 'rawName', 'id', 'label', 'className', 'class']

  for (const name of sensitiveNames) {
    assert.equal(isSensitiveFieldName(name), true, name)
    for (const key of metadataKeys) {
      assert.equal(
        isSensitiveNodeSnapshot({ tagName: 'input', type: 'text', role: 'textbox', [key]: name }),
        true,
        `${key}/${name}`
      )
    }
  }

  for (const name of benignNames) {
    assert.equal(isSensitiveFieldName(name), false, name)
    for (const key of metadataKeys) {
      assert.equal(
        isSensitiveNodeSnapshot({ tagName: 'input', type: 'text', role: 'textbox', [key]: name }),
        false,
        `${key}/${name}`
      )
    }
  }
})

test('content mutation guard blocks collapsed sensitive identifiers before assignment', () => {
  const cases = [
    { name: 'collapsed raw name', options: { name: 'mypassword' } },
    { name: 'collapsed id', options: { id: 'usertoken' } },
    { name: 'collapsed className', options: { className: 'mysecret' } },
    { name: 'collapsed aria label', options: { attributes: { 'aria-label': 'billingaccount' } } },
    { name: 'collapsed placeholder', options: { attributes: { placeholder: 'myotp' } } },
    { name: 'collapsed title', options: { attributes: { title: 'primarypassword' } } },
    { name: 'existing compound raw name', options: { name: 'sessiontoken' } }
  ]

  for (const testCase of cases) {
    const harness = createContentScriptMutationHarness(testCase.options)
    harness.context.CSS = { escape: value => String(value) }
    try {
      assert.throws(
        () => harness.context.runTypeIntoField({
          nodeId: harness.nodeId,
          text: 'replacement',
          replace: true,
          visual: false
        }),
        assertStableFormMutationBlock,
        testCase.name
      )
      assert.equal(harness.target.value, 'original', testCase.name)
      assert.equal(harness.target.focusCalls, 0, testCase.name)
      assert.deepEqual(harness.target.events, [], testCase.name)
    } finally {
      delete harness.context
    }
  }
})
