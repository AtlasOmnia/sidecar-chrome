// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Ported from Hermes for Chrome test/extension/background-lifecycle.test.js:
// the tool-implementation cases (content-script targeting, deadlines, screenshot).
// Native-host, gateway, bridge and direct-chat lifecycle cases are not ported:
// that transport does not exist in Sidecar for Chrome (see broker-client.test.js).
const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const test = require('node:test')
const assert = require('node:assert')
const { pathToFileURL } = require('node:url')

const EXT = path.resolve(__dirname, '..')
const BACKGROUND_PATH = path.join(EXT, 'background.js')
const load = name => import(pathToFileURL(path.join(EXT, name)).href)
let IMPORT_STUBS
test.before(async () => {
  IMPORT_STUBS = {
    ...(await require('./fixtures/background-imports')()),
    createBrokerClient() { return { start: async () => {}, reconnect: async () => {}, stop() {}, status: () => ({ state: 'offline', lastError: null }) } }
  }
})

function createBackgroundContext(options = {}) {
  const backgroundCode = fs.readFileSync(BACKGROUND_PATH, 'utf8').replace(/^\uFEFF/, '').replace(/^import .*$/mg, '')
  const stored = { ...require('./fixtures/background-imports').LINKED }
  const session = { sidecarBrowserSession: 'ab'.repeat(16) }
  const chrome = {
    runtime: {
      id: 'fixture',
      getURL: p => `chrome-extension://fixture/${p}`,
      getContexts: async () => [],
      onMessage: { addListener() {} },
      onConnect: { addListener() {} },
      onStartup: { addListener() {} },
      onInstalled: { addListener() {} },
      lastError: null
    },
    storage: {
      local: { async get() { return { ...stored } }, async set(value) { Object.assign(stored, value) } },
      session: { async get() { return { ...session } }, async set(value) { Object.assign(session, value) } },
      onChanged: { addListener() {} }
    }
  }
  const context = vm.createContext({
    ...globalThis,
    ...IMPORT_STUBS,
    chrome,
    URL,
    console,
    __HERMES_SKIP_AUTO_INITIALIZE__: options.skipAutoInitialize !== false
  })
  vm.runInContext(backgroundCode, context)
  return { context }
}

test('content-script target skips non-injectable active tabs', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const fake = installCommandTargetChrome(context, [
    { id: 10, windowId: 1, active: true, url: 'chrome-extension://fixture/sidepanel.html' },
    { id: 11, windowId: 1, active: false, url: 'https://example.test/' }
  ])
  const parameters = { maxNodes: 75, includeHidden: true }

  const result = await context.handleAccessibilitySnapshot(parameters)

  assert.equal(result.tabId, 11)
  assert.equal(fake.sent.length, 1)
  assert.equal(fake.sent[0].tabId, 11)
  assert.equal(fake.sent[0].message.type, 'hermes-command')
  assert.equal(fake.sent[0].message.commandId, 'chrome.accessibility.snapshot')
  assert.deepEqual(fake.sent[0].message.parameters, parameters)
})

test('content-script target rejects an explicit non-injectable tab before messaging or injection', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const fake = installCommandTargetChrome(context, [
    { id: 20, windowId: 1, active: true, url: 'chrome-extension://fixture/sidepanel.html' }
  ])

  await assert.rejects(
    () => context.handleAccessibilitySnapshot({ tabId: 20 }),
    (error) => error?.code === 'COMMAND_TARGET_UNSUPPORTED'
  )
  assert.equal(fake.sent.length, 0)
  assert.equal(fake.executeScriptCalls, 0)
})

test('content-script target returns COMMAND_TARGET_UNSUPPORTED when no injectable tab exists', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const fake = installCommandTargetChrome(context, [
    { id: 30, windowId: 1, active: true, url: 'chrome://settings/' },
    { id: 31, windowId: 1, active: false, url: 'about:blank' }
  ])

  await assert.rejects(
    () => context.handleAccessibilitySnapshot({}),
    (error) => error?.code === 'COMMAND_TARGET_UNSUPPORTED'
  )
  assert.equal(fake.sent.length, 0)
  assert.equal(fake.executeScriptCalls, 0)
})

test('normal content-script target forwards the accessibility envelope and resolves its result', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const fake = installCommandTargetChrome(context, [
    { id: 40, windowId: 1, active: true, url: 'https://example.test/' }
  ])
  const parameters = { rootSelector: '#main', maxNodes: 25 }

  const result = await context.handleAccessibilitySnapshot(parameters)

  assert.deepEqual(result, {
    tabId: 40,
    commandId: 'chrome.accessibility.snapshot',
    parameters
  })
  assert.equal(fake.sent.length, 1)
  assert.deepEqual(fake.sent[0].message, {
    type: 'hermes-command',
    commandId: 'chrome.accessibility.snapshot',
    parameters
  })
})

test('expired navigate and click commands are rejected before handler dispatch', async () => {
  for (const commandId of ['chrome.navigate', 'chrome.click']) {
    const { context } = createBackgroundContext({ skipAutoInitialize: true })
    let navigationCalls = 0
    if (commandId === 'chrome.navigate') {
      context.chrome.tabs = {
        update(_tabId, _properties, callback) {
          navigationCalls += 1
          callback({ id: 12 })
        }
      }
    } else {
      const fake = installCommandTargetChrome(context, [
        { id: 12, windowId: 1, active: true, url: 'https://example.test/' }
      ])
      context.__deadlineTestSent = fake.sent
    }

    await assert.rejects(
      async () => context.handleCommand(commandId, {
        tabId: 12,
        url: 'https://example.test/next',
        deadlineAt: Date.now() - 1
      }, `expired-${commandId}`),
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(navigationCalls, 0)
    assert.equal(context.__deadlineTestSent?.length || 0, 0)
  }
})

test('background rejects a tabs.update mutation when the deadline expires after command entry', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const originalNow = vm.runInContext('Date.now', context)
  let nowCalls = 0
  context.__deadlineNow = () => (nowCalls++ === 0 ? 1000 : 2000)
  context.__originalDateNow = originalNow
  vm.runInContext('Date.now = () => __deadlineNow()', context)
  let updateCalls = 0
  context.chrome.tabs = {
    get(tabId, callback) { callback({ id: tabId, discarded: false }) },
    update(_tabId, _properties, callback) {
      updateCalls += 1
      callback({ id: 12 })
    }
  }
  try {
    const command = context.handleCommand('chrome.tabs.activate', {
      tabId: 12,
      deadlineAt: 1500
    }, 'activate-expiring')

    await assert.rejects(
      () => command,
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(updateCalls, 0)
  } finally {
    vm.runInContext('Date.now = __originalDateNow', context)
  }
})

test('background refuses content-script injection retry after the command deadline expires', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const originalNow = vm.runInContext('Date.now', context)
  let currentMs = 1000
  context.__deadlineNow = () => currentMs
  context.__originalDateNow = originalNow
  vm.runInContext('Date.now = () => __deadlineNow()', context)
  let sendCalls = 0
  let executeScriptCalls = 0
  context.chrome.tabs = {
    get(_tabId, callback) {
      callback({ id: 12, windowId: 1, active: true, url: 'https://example.test/' })
    },
    sendMessage(_tabId, _message, optionsOrCallback, maybeCallback) {
      const callback = typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback
      sendCalls += 1
      if (sendCalls === 1) {
        context.chrome.runtime.lastError = { message: 'Receiving end does not exist' }
        currentMs = 2000
        callback()
        context.chrome.runtime.lastError = null
        return
      }
      callback({ success: true, result: { ok: true } })
    }
  }
  context.chrome.scripting = {
    executeScript(...args) {
      executeScriptCalls += 1
      const callback = args.at(-1)
      context.chrome.runtime.lastError = null
      if (typeof callback === 'function') callback([])
    }
  }
  try {
    await assert.rejects(
      () => context.handleCommand('chrome.click', {
        tabId: 12,
        nodeId: 'button-1',
        deadlineAt: 1500,
        timeoutMs: 1000
      }, 'click-retry-expiring'),
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(sendCalls, 1)
    assert.equal(executeScriptCalls, 0)
  } finally {
    vm.runInContext('Date.now = __originalDateNow', context)
  }
})


test('screenshot rejects when target-tab lookup crosses command deadline before capture', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const originalNow = vm.runInContext('Date.now', context)
  let currentMs = 1000
  context.__deadlineNow = () => currentMs
  context.__originalDateNow = originalNow
  vm.runInContext('Date.now = () => __deadlineNow()', context)
  let lookupStarted = false
  const calls = installScreenshotChrome(context, {
    tab: { id: 12, windowId: 7, active: true },
    onGet(_tabId, callback) {
      lookupStarted = true
      setImmediate(() => {
        currentMs = 2000
        callback({ id: 12, windowId: 7, active: true })
      })
    }
  })

  try {
    await assert.rejects(
      () => context.handleCommand('chrome.screenshot', {
        tabId: 12,
        deadlineAt: 1500
      }, 'screenshot-lookup-expiring'),
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(lookupStarted, true)
    assert.equal(calls.get.length, 1)
    assert.equal(calls.capture.length, 0)
  } finally {
    vm.runInContext('Date.now = __originalDateNow', context)
  }
})

test('screenshot rejects after inactive target activation crosses command deadline', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const originalNow = vm.runInContext('Date.now', context)
  let currentMs = 1000
  context.__deadlineNow = () => currentMs
  context.__originalDateNow = originalNow
  vm.runInContext('Date.now = () => __deadlineNow()', context)
  const calls = installScreenshotChrome(context, {
    tab: { id: 13, windowId: 8, active: false },
    onUpdate(_tabId, _properties, callback) {
      currentMs = 2000
      callback()
    }
  })

  try {
    await assert.rejects(
      () => context.handleCommand('chrome.screenshot', {
        tabId: 13,
        deadlineAt: 1500
      }, 'screenshot-activation-expiring'),
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(calls.update.length, 1)
    assert.deepEqual(calls.update[0], {
      tabId: 13,
      properties: { active: true }
    })
    assert.equal(calls.capture.length, 0)
  } finally {
    vm.runInContext('Date.now = __originalDateNow', context)
  }
})

test('screenshot performs the final deadline check immediately before capture', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const originalNow = vm.runInContext('Date.now', context)
  let currentMs = 1000, queryCalls = 0
  context.__deadlineNow = () => currentMs
  context.__originalDateNow = originalNow
  vm.runInContext('Date.now = () => __deadlineNow()', context)
  const calls = installScreenshotChrome(context, {
    tab: { id: 14, windowId: 9, active: true }
  })
  // Advance time at the final active-tab lookup, not at an incidental Date.now call
  // (the shared capture-budget queue also reads the clock).
  const query = context.chrome.tabs.query
  context.chrome.tabs.query = (...args) => {
    if (++queryCalls === 2) currentMs = 2000
    return query(...args)
  }

  try {
    await assert.rejects(
      () => context.handleCommand('chrome.screenshot', {
        tabId: 14,
        deadlineAt: 1500
      }, 'screenshot-final-check-expiring'),
      error => error?.code === 'DEADLINE_EXCEEDED'
    )
    assert.equal(queryCalls, 2)
    assert.equal(calls.capture.length, 0)

    const backgroundSource = fs.readFileSync(BACKGROUND_PATH, 'utf8')
    assert.match(
      backgroundSource,
      /assertCommandDeadline\(parameters\)\r?\n\s*chrome\.tabs\.captureVisibleTab/
    )
  } finally {
    vm.runInContext('Date.now = __originalDateNow', context)
  }
})

test('valid active and inactive screenshots capture once with the original result data', async () => {
  const activeContext = createBackgroundContext({ skipAutoInitialize: true }).context
  const activeCalls = installScreenshotChrome(activeContext, {
    tab: { id: 15, windowId: 10, active: true }
  })
  const activeResult = await activeContext.handleCommand('chrome.screenshot', {
    tabId: 15,
    deadlineAt: Date.now() + 10000
  }, 'screenshot-active-valid')

  assert.equal(activeResult.tabId, 15)
  assert.equal(activeResult.windowId, 10)
  assert.equal(activeResult.dataUrl, 'data:image/png;base64,AAAA')
  assert.equal(activeCalls.get.length, 1)
  assert.equal(activeCalls.update.length, 0)
  assert.deepEqual(activeCalls.capture, [{
    windowId: 10,
    options: { format: 'png' }
  }])

  const inactiveContext = createBackgroundContext({ skipAutoInitialize: true }).context
  const inactiveCalls = installScreenshotChrome(inactiveContext, {
    tab: { id: 16, windowId: 11, active: false }
  })
  const inactiveResult = await inactiveContext.handleCommand('chrome.screenshot', {
    tabId: 16,
    deadlineAt: Date.now() + 10000
  }, 'screenshot-inactive-valid')

  assert.equal(inactiveResult.tabId, 16)
  assert.equal(inactiveResult.windowId, 11)
  assert.equal(inactiveResult.dataUrl, 'data:image/png;base64,AAAA')
  assert.equal(inactiveCalls.get.length, 2) // R9 binds the unresolved activation to its live window.
  assert.deepEqual(inactiveCalls.update, [{
    tabId: 16,
    properties: { active: true }
  }])
  assert.deepEqual(inactiveCalls.capture, [{
    windowId: 11,
    options: { format: 'png' }
  }])
})

test('broker command preserves content parameters while propagating the broker deadline', async () => {
  const { context } = createBackgroundContext({ skipAutoInitialize: true })
  const fake = installCommandTargetChrome(context, [
    { id: 40, windowId: 1, active: true, url: 'https://example.test/' }
  ])
  const deadlineMs = Date.now() + 10000
  await context.dispatchBrokerCommand({
    type: 'command',
    id: '22222222-2222-4222-8222-222222222222',
    tool: 'chrome.accessibility.snapshot',
    profile: 'test',
    caller: 'chat',
    args: {
      tabId: 40,
      userValue: 'keep-me',
      deadlineAt: 'user-parameter',
      timeoutMs: 5000
    },
    deadlineMs
  })

  assert.equal(fake.sent.length, 1)
  assert.equal(fake.sent[0].message.parameters.userValue, 'keep-me')
  assert.equal(fake.sent[0].message.parameters.deadlineAt, deadlineMs)
  assert.equal(fake.sent[0].message.parameters.timeoutMs, 5000)
})

function installScreenshotChrome(context, { tab, onGet, onUpdate }) {
  const calls = {
    get: [],
    update: [],
    capture: []
  }
  context.chrome.tabs = {
    get(tabId, callback) {
      calls.get.push(tabId)
      if (onGet) {
        onGet(tabId, callback)
        return
      }
      callback(tab)
    },
    update(tabId, properties, callback) {
      calls.update.push({ tabId, properties })
      if (onUpdate) {
        onUpdate(tabId, properties, callback)
        return
      }
      if (properties.active) tab.active = true
      callback()
    },
    // Active-tab pre/post capture checks (SECURITY-DECISIONS-R1 B11).
    query(query, callback) {
      callback(tab.active && (query.windowId === undefined || query.windowId === tab.windowId) ? [tab] : [])
    },
    captureVisibleTab(windowId, options, callback) {
      calls.capture.push({ windowId, options })
      callback('data:image/png;base64,AAAA')
    }
  }
  return calls
}

function installCommandTargetChrome(context, tabs) {
  const sent = []
  const calls = []
  const tabById = new Map(tabs.map((tab) => [tab.id, tab]))
  const originalScripting = context.chrome.scripting
  let executeScriptCalls = 0
  context.chrome.tabs = {
    query(query, callback) {
      calls.push({ type: 'query', query: { ...query } })
      let result = tabs.slice()
      if (query?.active) result = result.filter((tab) => tab.active === true)
      if (query?.currentWindow) result = result.filter((tab) => tab.windowId === 1)
      callback(result)
    },
    get(tabId, callback) {
      calls.push({ type: 'get', tabId })
      const tab = tabById.get(Number(tabId))
      if (!tab) {
        context.chrome.runtime.lastError = { message: 'tab not found' }
        callback()
        context.chrome.runtime.lastError = null
        return
      }
      callback(tab)
    },
    sendMessage(tabId, message, optionsOrCallback, maybeCallback) {
      const callback = typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback
      sent.push({ tabId, message, options: typeof optionsOrCallback === 'function' ? undefined : optionsOrCallback })
      callback({
        success: true,
        result: { tabId, commandId: message.commandId, parameters: message.parameters }
      })
    }
  }
  context.chrome.scripting = {
    ...(originalScripting || {}),
    executeScript(...args) {
      executeScriptCalls += 1
      const callback = args.at(-1)
      // Document binding read (location.href) answers like Chrome; injections answer [].
      const details = args[0]
      if (typeof callback === 'function') callback(details?.func ? (details.target.frameIds || [0]).map(frameId => ({ frameId, documentId: `doc-${details.target.tabId}`, result: tabById.get(details.target.tabId)?.url })) : [])
    }
  }
  return {
    sent,
    calls,
    get executeScriptCalls() {
      return executeScriptCalls
    }
  }
}
