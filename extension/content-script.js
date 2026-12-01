// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
function isString(value) {
  return typeof value === 'string'
}

// Missing policy is an initialization failure, never a plaintext fallback.
const { REDACTED_VALUE, isSensitiveFieldName, isSensitiveClassName, normalizeSecretLength, addSecretMetadata, hasSensitiveAutocomplete, normalizeSensitiveMetadata, applySecretRedaction, redactPageString, sanitizeFieldResult, isSensitiveNodeSnapshot } = globalThis.HermesRedactionPolicy ||
  (typeof require === 'function' ? require('./redaction-policy.js') : (() => { throw new Error('Shared redaction policy unavailable') })())
const MIN_COMMAND_TIMEOUT_MS = 250
const ACTIONABLE_CLICK_ROLES = Object.freeze([
  'button',
  'link',
  'checkbox',
  'radio',
  'switch',
  'tab',
  'menuitem',
  'menuitemcheckbox',
  'menuitemradio',
  'option'
])
const ACTIONABLE_CLICK_INPUT_TYPES = Object.freeze([
  'checkbox',
  'radio',
  'button',
  'submit',
  'reset'
])
const GUARDED_CLICK_RISKY_TYPES = Object.freeze([
  'password',
  'submit',
  'reset',
  'file',
  'image',
  'hidden'
])
const GUARDED_CLICK_RISKY_SEMANTICS = Object.freeze([
  'buy',
  'purchase',
  'pay',
  'checkout',
  'delete',
  'remove',
  'erase',
  'publish',
  'post',
  'send',
  'submit',
  'approve',
  'authorize',
  'allow',
  'grant',
  'install',
  'upload',
  'sign in',
  'log in',
  'confirm'
])
const GUARDED_CLICK_RISKY_SEMANTIC_PATTERN = new RegExp(
  `\\b(?:${GUARDED_CLICK_RISKY_SEMANTICS.map(value => value.replace(/ /g, '[\\s-]+')).join('|')})\\b`,
  'i'
)
const GUARDED_CLICK_SAFE_LINK_PROTOCOLS = Object.freeze(['http:', 'https:'])
const GUARDED_CLICK_LINK_BASE_URL = 'https://hermes.invalid/'
const EDITABLE_FIELD_INPUT_TYPES = Object.freeze([
  '',
  'text',
  'search',
  'email',
  'url',
  'tel',
  'number'
])
const FORM_MUTATION_SAFE_INPUT_TYPES = EDITABLE_FIELD_INPUT_TYPES

function isNonEmptyString(value) {
  return isString(value) && value.trim().length > 0
}

function isObject(value) {
  return Object.prototype.toString.call(value) === '[object Object]'
}

function createDeadlineExceededError(deadlineAt) {
  return Object.assign(new Error('Command deadline exceeded'), {
    code: 'DEADLINE_EXCEEDED',
    details: { deadlineAt }
  })
}

function assertDeadline(parameters = {}) {
  if (parameters.__hermesPolicyAuto === true && parameters.__hermesPolicyTool) assertLocalPolicyRisk(parameters.__hermesPolicyTool, parameters)
  if (parameters.__hermesSiteGrant === true && parameters.__hermesPolicyTool) assertSiteGrantRisk(parameters.__hermesPolicyTool, parameters)
  assertApprovedUrl(parameters)
  const deadlineAt = parameters?.deadlineAt
  if (Number.isFinite(deadlineAt) && deadlineAt - Date.now() < MIN_COMMAND_TIMEOUT_MS) {
    throw createDeadlineExceededError(deadlineAt)
  }
}

// The bound document must still show the approved URL. 0.4.2: a mail adapter operation may also be on another route of
// the same mail app and origin, but only after its own first click or search submit (mailRouteAllowed): the real app
// routes /mail/ -> /mail/inbox/id/:id when a message is opened in the same document.
function assertApprovedUrl(parameters = {}) {
  if (typeof parameters.__hermesApprovedDocumentUrl === 'string' &&
      (typeof location === 'undefined' || (location.href !== parameters.__hermesApprovedDocumentUrl && !mailRouteAllowed(parameters, location.href)))) {
    throw Object.assign(new Error('Approved document URL changed; action not performed'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
  }
}
const mailRouteStates = new WeakMap()   // mail command parameters -> { adapter, approved, armed }
function mailRouteAllowed(parameters, href) {
  const state = mailRouteStates.get(parameters)
  if (!state?.armed) return false
  try { return state.adapter.sameApp(state.approved, href) === true } catch (_error) { return false }
}

function isElementInstance(value) {
  return typeof Element !== 'undefined' && value instanceof Element
}

function readElementAttributeSafely(element, name) {
  if (!element || typeof element.getAttribute !== 'function') return null
  try {
    const value = element.getAttribute(name)
    return isString(value) ? value : null
  } catch (_error) {
    return null
  }
}

function elementTreeRoot(element) {
  return element?.getRootNode?.() || (typeof document === 'undefined' ? null : document)
}

function labelledByElement(element, id) {
  const root = elementTreeRoot(element)
  return root?.getElementById?.(id) || root?.querySelector?.(`#${CSS.escape(id)}`) || null
}

function readResolvedAriaLabelledByText(element) {
  const labelledBy = readElementAttributeSafely(element, 'aria-labelledby')
  if (!labelledBy) {
    return ''
  }
  try {
    return normalizeSensitiveMetadata(labelledBy
      .split(/\s+/)
      .map((id) => labelledByElement(element, id)?.textContent || '')
      .join(' '))
  } catch (_error) {
    return ''
  }
}

function readComputedSensitiveMetadata(element) {
  const values = [
    readElementAttributeSafely(element, 'aria-label'),
    readElementAttributeSafely(element, 'title'),
    readElementAttributeSafely(element, 'placeholder'),
    element?.ariaLabel,
    element?.title,
    element?.placeholder,
    readResolvedAriaLabelledByText(element)
  ]
  try {
    values.push(computeLabelText(element))
  } catch (_error) {
    // Some test or embedded DOMs do not expose complete label APIs.
  }
  try {
    values.push(computeAccessibleName(element))
  } catch (_error) {
    // Some test or embedded DOMs do not expose complete accessibility APIs.
  }
  return values.map(normalizeSensitiveMetadata)
}

function readRawHtmlName(element) {
  if (!isElementInstance(element)) {
    return ''
  }
  const attributeName = readElementAttributeSafely(element, 'name')
  return isString(attributeName) ? attributeName : (isString(element.name) ? element.name : '')
}

function isInputValueSensitive(element) {
  if (!isElementInstance(element)) {
    return false
  }

  const tagName = element.tagName?.toLowerCase()
  if (tagName !== 'input' && tagName !== 'textarea' && !element.isContentEditable &&
      readElementAttributeSafely(element, 'data-sensitive') === null &&
      readElementAttributeSafely(element, 'data-private') === null) {
    return false
  }

  if (isExplicitlySensitive(element)) return true

  const type = String(element.type || '').toLowerCase()
  if (tagName === 'input' && (type === 'password' || type === 'hidden')) {
    return true
  }

  if (element.hidden || element.getAttribute('aria-hidden') === 'true') {
    return true
  }

  if (hasSensitiveAutocomplete(element.getAttribute('autocomplete'))) {
    return true
  }

  const fields = [
    readRawHtmlName(element),
    element.name,
    element.id,
    readElementAttributeSafely(element, 'aria-label'),
    readElementAttributeSafely(element, 'placeholder'),
    readElementAttributeSafely(element, 'title'),
    ...readComputedSensitiveMetadata(element)
  ].map(normalizeSensitiveMetadata)

  return fields.some(isSensitiveFieldName) ||
    [element.className, readElementAttributeSafely(element, 'class')]
      .map(normalizeSensitiveMetadata)
      .some(isSensitiveClassName)
}

// One sensitivity policy for DOM values, rendered text, ranges and tool results.
// data-sensitive is an explicit opt-in; a false marker cannot exempt a password.
function isExplicitlySensitive(element) {
  return ['data-sensitive', 'data-private'].some(name => {
    const marker = readElementAttributeSafely(element, name)
    return marker !== null && !['false', '0'].includes(marker.toLowerCase().trim())
  })
}

function composedParent(node) {
  return node?.parentElement || node?.getRootNode?.()?.host || null
}

function hasSensitiveTextAncestor(node) {
  let element = isElementInstance(node) ? node : node?.parentElement
  while (isElementInstance(element)) {
    if (isInputValueSensitive(element)) return true
    element = composedParent(element)
  }
  return false
}

function deepActiveElement() {
  let element = typeof document === 'undefined' ? null : document.activeElement
  while (element?.shadowRoot?.activeElement) element = element.shadowRoot.activeElement
  return element
}

function sensitiveElements(root = typeof document === 'undefined' ? null : document) {
  if (!root) return []
  const elements = [root, ...Array.from(root.querySelectorAll?.('*') || [])]
  const result = []
  for (const element of elements) {
    if (hasSensitiveTextAncestor(element)) result.push(element)
    if (element.shadowRoot) result.push(...sensitiveElements(element.shadowRoot))
  }
  return result
}

function isSensitiveSelection(element = deepActiveElement(), selection = window.getSelection()) {
  if (hasSensitiveTextAncestor(element) || hasSensitiveTextAncestor(selection?.anchorNode) ||
      hasSensitiveTextAncestor(selection?.focusNode)) return true
  if (!selection?.rangeCount) return false
  // Check every range, not just its endpoints: a range can span a secret field.
  const fields = sensitiveElements()
  for (let index = 0; index < selection.rangeCount; index += 1) {
    try {
      const range = selection.getRangeAt(index)
      for (const field of fields) {
        if (range.intersectsNode(field)) return true
        // Document ranges may be retargeted to an open shadow host.
        let host = field.getRootNode?.()?.host
        while (host) {
          if (range.intersectsNode(host)) return true
          host = host.getRootNode?.()?.host
        }
      }
    } catch (_error) {
      // Unavailable/detached range provenance is not proof of a public selection.
      return true
    }
  }
  return false
}

function readSafePageText(element) {
  if (!element) return ''
  if (hasSensitiveTextAncestor(element)) return element.textContent ? REDACTED_VALUE : ''
  if (!element.childNodes) return element.textContent || ''
  return Array.from(element.childNodes).map(node => (
    node.nodeType === 1 ? readSafePageText(node) : (node.textContent || '')
  )).join('')
}

function createRedactionContext() {
  const secrets = new Set()
  for (const element of sensitiveElements()) {
    for (const value of [element.value, element.defaultValue, element.textContent,
      readElementAttributeSafely(element, 'value')]) {
      if (isString(value) && value && value !== REDACTED_VALUE) secrets.add(value)
    }
    if (isString(element.value) && Number.isInteger(element.selectionStart) &&
        Number.isInteger(element.selectionEnd)) {
      const selected = element.value.slice(element.selectionStart, element.selectionEnd)
      if (selected) secrets.add(selected)
    }
  }
  const selection = typeof window === 'undefined' ? null : window.getSelection?.()
  if (selection?.rangeCount && isSensitiveSelection(deepActiveElement(), selection)) {
    const selected = selection.toString()
    if (selected) secrets.add(selected)
  }
  return { secrets }
}

function sanitizeToolResult(toolName, payload, context = createRedactionContext(), sensitiveText = false) {
  return sanitizeFieldResult(toolName, payload, context, sensitiveText)
}

function safeSerialize(value) {
  try {
    return JSON.parse(JSON.stringify(value))
  } catch (_error) {
    if (isString(value)) {
      return value
    }
    return String(value)
  }
}

const nodeIdRegistry = new Map()
const elementToNodeId = new WeakMap()
let nodeSequence = 0
let visualClearTimer = null

function ensureNodeId(element) {
  if (!element || !(element instanceof Element)) return null
  const existing = elementToNodeId.get(element)
  if (existing) return existing
  nodeSequence += 1
  const nodeId = `h${nodeSequence.toString(36)}-${hashString(cssPath(element) || element.tagName || 'node')}`
  elementToNodeId.set(element, nodeId)
  nodeIdRegistry.set(nodeId, element)
  return nodeId
}

// R30: connected to THIS frame's document, directly or through (open or closed) shadow-root hosts.
// document.contains() is false for every node inside a shadow root (Reddit's submit form).
function isInThisDocument(element) {
  if (!element || element.isConnected === false) return false
  if (element.isConnected === undefined || typeof element.getRootNode !== 'function') {
    // DOM fixtures only (Chrome always defines Node.isConnected and getRootNode).
    try { return typeof document?.contains === 'function' && document.contains(element) } catch (_error) { return false }
  }
  if (element.isConnected !== true) return false
  let root = element.getRootNode?.()
  for (let depth = 0; root && root !== document && root.host && depth < 64; depth++) root = root.host.getRootNode?.()
  return root === document
}

// R30: selector lookups search the light DOM first (unchanged results and index order on pages without shadow
// roots), then open shadow roots in document order. Closed shadow roots stay unreachable.
function deepQuerySelector(selector) {
  return document.querySelector(selector) || deepQueryAll(document, selector)[0] || null
}

function getNodeById(nodeId) {
  if (!isNonEmptyString(nodeId)) return null
  const element = nodeIdRegistry.get(nodeId)
  if (element && isInThisDocument(element)) {
    return element
  }
  nodeIdRegistry.delete(nodeId)
  return null
}

function hashString(value) {
  const text = String(value || '')
  let hash = 0
  for (let index = 0; index < text.length; index += 1) {
    hash = ((hash << 5) - hash + text.charCodeAt(index)) | 0
  }
  return Math.abs(hash).toString(36)
}

function ensureVisualLayer() {
  let layer = document.getElementById('hermes-visual-layer')
  if (layer) return layer

  layer = document.createElement('div')
  layer.id = 'hermes-visual-layer'
  layer.setAttribute('aria-hidden', 'true')
  layer.style.cssText = [
    'position:fixed',
    'inset:0',
    'z-index:2147483647',
    'pointer-events:none',
    'contain:layout style paint',
    'font-family:Arial,Helvetica,sans-serif'
  ].join(';')
  document.documentElement.appendChild(layer)

  const cursor = document.createElement('div')
  cursor.id = 'hermes-visual-cursor'
  cursor.style.cssText = [
    'position:fixed',
    'width:18px',
    'height:18px',
    'border:2px solid #111827',
    'background:#facc15',
    'border-radius:999px',
    'box-shadow:0 0 0 3px rgba(250,204,21,.35),0 8px 18px rgba(0,0,0,.25)',
    'transform:translate(-50%,-50%)',
    'transition:left 180ms ease,top 180ms ease,opacity 120ms ease',
    'opacity:0'
  ].join(';')
  layer.appendChild(cursor)

  const banner = document.createElement('div')
  banner.id = 'hermes-visual-banner'
  banner.textContent = 'Sidecar'
  banner.style.cssText = [
    'position:fixed',
    'top:8px',
    'right:8px',
    'padding:5px 8px',
    'border:1px solid rgba(17,24,39,.18)',
    'background:rgba(255,255,255,.92)',
    'color:#111827',
    'border-radius:5px',
    'font-size:12px',
    'font-weight:700',
    'line-height:1',
    'box-shadow:0 6px 18px rgba(0,0,0,.16)',
    'opacity:0',
    'transition:opacity 120ms ease'
  ].join(';')
  layer.appendChild(banner)

  const outline = document.createElement('div')
  outline.id = 'hermes-visual-page-outline'
  outline.style.cssText = [
    'position:fixed',
    'inset:3px',
    'border:2px solid rgba(37,99,235,.72)',
    'border-radius:8px',
    'box-shadow:inset 0 0 0 1px rgba(255,255,255,.7)',
    'opacity:0',
    'transition:opacity 120ms ease'
  ].join(';')
  layer.appendChild(outline)

  return layer
}

function scheduleVisualClear(delayMs = 2200) {
  if (visualClearTimer) clearTimeout(visualClearTimer)
  visualClearTimer = setTimeout(() => {
    clearVisuals({ keepCursor: false })
  }, clamp(delayMs, 250, 10000))
}

function showActivePageMarker(delayMs) {
  const layer = ensureVisualLayer()
  const banner = layer.querySelector('#hermes-visual-banner')
  const outline = layer.querySelector('#hermes-visual-page-outline')
  banner.style.opacity = '1'
  outline.style.opacity = '1'
  scheduleVisualClear(delayMs)
}

function clearVisuals(options = {}) {
  assertDeadline(options)
  const layer = document.getElementById('hermes-visual-layer')
  if (!layer) {
    return { action: 'visual.clear', cleared: false }
  }
  layer.querySelectorAll('.hermes-visual-highlight').forEach((node) => node.remove())
  const banner = layer.querySelector('#hermes-visual-banner')
  const outline = layer.querySelector('#hermes-visual-page-outline')
  if (banner) banner.style.opacity = '0'
  if (outline) outline.style.opacity = '0'
  if (!options.keepCursor) {
    const cursor = layer.querySelector('#hermes-visual-cursor')
    if (cursor) cursor.style.opacity = '0'
  }
  return { action: 'visual.clear', cleared: true }
}

function createHighlightRect(rect, options = {}) {
  const layer = ensureVisualLayer()
  layer.querySelectorAll('.hermes-visual-highlight').forEach((node) => node.remove())
  const highlight = document.createElement('div')
  highlight.className = 'hermes-visual-highlight'
  const color = options.color || '#2563eb'
  highlight.style.cssText = [
    'position:fixed',
    `left:${Math.round(rect.left)}px`,
    `top:${Math.round(rect.top)}px`,
    `width:${Math.max(1, Math.round(rect.width))}px`,
    `height:${Math.max(1, Math.round(rect.height))}px`,
    `border:3px solid ${color}`,
    'border-radius:6px',
    `box-shadow:0 0 0 4px ${hexToRgba(color, 0.18)},0 8px 20px rgba(0,0,0,.18)`,
    'background:rgba(37,99,235,.06)',
    'transition:opacity 140ms ease,transform 140ms ease',
    'transform:scale(1)',
    'opacity:1'
  ].join(';')
  layer.appendChild(highlight)
  showActivePageMarker(options.clearAfterMs)
  return highlight
}

function hexToRgba(hex, alpha) {
  const fallback = `rgba(37,99,235,${alpha})`
  if (!/^#[0-9a-f]{6}$/i.test(hex)) return fallback
  const value = Number.parseInt(hex.slice(1), 16)
  const r = (value >> 16) & 255
  const g = (value >> 8) & 255
  const b = value & 255
  return `rgba(${r},${g},${b},${alpha})`
}

function moveVisualCursorTo(x, y, options = {}) {
  const layer = ensureVisualLayer()
  const cursor = layer.querySelector('#hermes-visual-cursor')
  cursor.style.transitionDuration = `${clamp(options.durationMs || 180, 0, 2000)}ms`
  cursor.style.left = `${Math.round(x)}px`
  cursor.style.top = `${Math.round(y)}px`
  cursor.style.opacity = '1'
  showActivePageMarker(options.clearAfterMs)
  return {
    action: 'visual.cursor.move',
    coordinates: {
      x: Math.round(x),
      y: Math.round(y),
      coordinateSpace: 'viewport'
    }
  }
}

function centerOfRect(rect) {
  return {
    x: rect.left + rect.width / 2,
    y: rect.top + rect.height / 2
  }
}

function applyVisualFeedbackForElement(element, options = {}) {
  if (!element || !(element instanceof Element)) return null
  assertDeadline(options)
  element.scrollIntoView?.({ block: 'center', inline: 'center', behavior: options.scrollBehavior || 'auto' })
  const rect = element.getBoundingClientRect()
  assertDeadline(options)
  createHighlightRect(rect, options)
  const center = centerOfRect(rect)
  assertDeadline(options)
  moveVisualCursorTo(center.x, center.y, options)
  return {
    highlighted: true,
    coordinates: {
      x: Math.round(center.x),
      y: Math.round(center.y),
      coordinateSpace: 'viewport'
    }
  }
}

function runVisualCursorMove(parameters) {
  const x = Number(parameters.x ?? parameters.coords?.x)
  const y = Number(parameters.y ?? parameters.coords?.y)
  if (!Number.isFinite(x) || !Number.isFinite(y)) {
    throw new Error('visual.cursor.move requires numeric x and y')
  }
  assertDeadline(parameters)
  return moveVisualCursorTo(x, y, parameters)
}

function runVisualHighlightElement(parameters) {
  const element = resolveTarget(parameters)
  assertDeadline(parameters)
  const visual = applyVisualFeedbackForElement(element, parameters)
  return {
    action: 'visual.highlightElement',
    element: normalizeElement(element),
    visual
  }
}

function runVisualHighlightRect(parameters) {
  const x = Number(parameters.x)
  const y = Number(parameters.y)
  const width = Number(parameters.width)
  const height = Number(parameters.height)
  if (![x, y, width, height].every(Number.isFinite)) {
    throw new Error('visual.highlightRect requires numeric x, y, width, and height')
  }
  const rect = {
    left: x,
    top: y,
    width,
    height
  }
  assertDeadline(parameters)
  createHighlightRect(rect, parameters)
  const center = centerOfRect(rect)
  assertDeadline(parameters)
  moveVisualCursorTo(center.x, center.y, parameters)
  return {
    action: 'visual.highlightRect',
    rect: normalizeRect({
      x,
      y,
      left: x,
      top: y,
      right: x + width,
      bottom: y + height,
      width,
      height
    })
  }
}

// R28: a lookup that finds nothing is target_not_found, never a schema error (invalid_args told agents
// to fix arguments that were fine). A missing or syntactically invalid selector stays a validation error.
function targetNotFoundError(message) {
  return Object.assign(new Error(message), { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })
}

function findElementBySelector(selector) {
  if (!isNonEmptyString(selector)) {
    throw new Error('selector is required')
  }
  const element = deepQuerySelector(selector)
  if (!element) {
    throw targetNotFoundError(`No element found for selector: ${selector}`)
  }
  return element
}

function findElement(selector) {
  return findElementBySelector(selector)
}

function isSupportedEditableFieldElement(element) {
  const tagName = typeof element?.tagName === 'string' ? element.tagName.toLowerCase() : ''
  if (tagName === 'textarea') return true
  if (tagName !== 'input') return false
  const type = isNonEmptyString(element.type) ? element.type.toLowerCase() : ''
  return EDITABLE_FIELD_INPUT_TYPES.includes(type)
}

function normalizeEditableSelection(element) {
  if (!isSupportedEditableFieldElement(element) || !isString(element.value)) return null
  const valueLength = element.value.length
  const rawStart = element.selectionStart
  const rawEnd = element.selectionEnd
  if (rawStart === null || rawEnd === null) {
    return { start: valueLength, end: valueLength }
  }
  if (!Number.isSafeInteger(rawStart) ||
      !Number.isSafeInteger(rawEnd) ||
      rawStart < 0 ||
      rawEnd < 0 ||
      rawStart > rawEnd ||
      rawEnd > valueLength) {
    return null
  }
  return { start: rawStart, end: rawEnd }
}

function normalizeElement(element) {
  const rawValue = element.isContentEditable ? element.textContent : (isString(element.value) ? element.value : null)
  const rawName = readRawHtmlName(element)
  const isSensitiveInput = hasSensitiveTextAncestor(element)
  const rect = element.getBoundingClientRect()
  const normalized = {
    nodeId: ensureNodeId(element),
    tagName: element.tagName.toLowerCase(),
    id: element.id || null,
    className: element.className || '',
    text: readSafePageText(element),
    type: isNonEmptyString(element.type) ? element.type.toLowerCase() : null,
    autocomplete: element.getAttribute('autocomplete') || null,
    value: isSensitiveInput ? REDACTED_VALUE : rawValue,
    role: element.getAttribute('role') || inferRole(element),
    name: computeAccessibleName(element, true),
    rawName: rawName || null,
    label: computeLabelText(element, true),
    placeholder: element.getAttribute('placeholder') || null,
    title: element.getAttribute('title') || null,
    rect: normalizeRect(rect),
    focusable: isFocusableElement(element),
    disabled: !!element.disabled || element.getAttribute('aria-disabled') === 'true',
    state: readElementState(element),
    attributes: readAriaAttributes(element)
  }
  // R28: links carry their absolute URL, so an agent can read it and use chrome.navigate.
  const tag = normalized.tagName
  if ((tag === 'a' || tag === 'area') && readElementAttributeSafely(element, 'href') !== null && isNonEmptyString(element.href)) {
    normalized.href = element.href
  }
  const selection = normalizeEditableSelection(element)
  if (selection) {
    normalized.selection = selection
  }
  if (isSensitiveInput) {
    normalized.sensitive = true
    addSecretMetadata(normalized, 'value', rawValue)
  }
  return normalized
}


function waitForSelector(selector, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const timeout = clamp(timeoutMs, 200, 60000)

    if (deepQuerySelector(selector)) {
      const element = deepQuerySelector(selector)
      resolve({
        found: true,
        selector,
        element: normalizeElement(element)
      })
      return
    }

    const timer = setTimeout(() => {
      observer.disconnect()
      reject(new Error(`Timeout waiting for selector: ${selector}`))
    }, timeout)

    const observer = new MutationObserver(() => {
      const element = deepQuerySelector(selector)
      if (!element) {
        return
      }
      clearTimeout(timer)
      observer.disconnect()
      resolve({
        found: true,
        selector,
        element: normalizeElement(element)
      })
    })

    observer.observe(document.documentElement || document, {
      childList: true,
      subtree: true
    })
  })
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, Number(value) || 0))
}

function redactSensitiveFieldsInClone(sourceRoot, clonedRoot) {
  const context = createRedactionContext()
  // Include the root as well as descendants; redact text for any sensitive editable.
  const sourceFields = [sourceRoot, ...Array.from(sourceRoot.querySelectorAll('*'))]
  const clonedFields = [clonedRoot, ...Array.from(clonedRoot.querySelectorAll('*'))]
  sourceFields.forEach((sourceField, index) => {
    const clonedField = clonedFields[index]
    if (!clonedField) return
    // Scrub before HTML escaping/truncation; post-serialization matching alone
    // misses values containing &, quotes and angle brackets.
    for (const attribute of Array.from(clonedField.attributes || [])) {
      const value = redactPageString(attribute.value, context)
      if (value !== attribute.value) clonedField.setAttribute(attribute.name, value)
    }
    for (const node of Array.from(clonedField.childNodes || [])) {
      if (node.nodeType === 3) node.textContent = redactPageString(node.textContent, context)
    }
    const tag = sourceField.tagName?.toLowerCase()
    const rawValue = sourceField.isContentEditable || !isString(sourceField.value) ? sourceField.textContent : sourceField.value
    const sensitive = hasSensitiveTextAncestor(sourceField)
    if (!sensitive && !(['input', 'textarea'].includes(tag) || sourceField.isContentEditable)) return
    if (!sensitive && !isString(rawValue)) return
    const field = sanitizeFieldResult('chrome.dom.snapshot', { sensitive, value: rawValue }, context)
    clonedField.setAttribute('value', field.value)
    if (field.valueMeta) {
      clonedField.setAttribute('data-hermes-value-length', String(field.valueMeta.length))
      clonedField.setAttribute('data-hermes-value-present', String(field.valueMeta.present))
    }
    if (tag !== 'input') clonedField.textContent = field.value
  })
}

// R29: the visible links of the page, compact and ahead of the html. X's html puts a large inline
// stylesheet before the timeline, so the capped html never reached the post links. Only rendered links
// (hidden copies such as X's kept-alive timeline are skipped), http(s) only, absolute href, visible text
// (sensitive regions redacted as everywhere else) and aria-label. Duplicates (same href and text) once.
const SNAPSHOT_MAX_LINKS = 200
function snapshotLinks() {
  const links = []
  const seen = new Set()
  let count = 0
  for (const anchor of Array.from(document.querySelectorAll('a[href]'))) {
    if (!isUsableLookupCandidate(anchor)) continue
    let href
    try { href = new URL(anchor.href || readElementAttributeSafely(anchor, 'href'), location.href) } catch (_error) { continue }
    if (!['http:', 'https:'].includes(href.protocol)) continue
    const text = readSafePageText(anchor).replace(/\s+/g, ' ').trim().slice(0, 120)
    const key = `${href.href}\n${text}`
    if (seen.has(key)) continue
    seen.add(key)
    count += 1
    if (links.length >= SNAPSHOT_MAX_LINKS) continue
    const label = readElementAttributeSafely(anchor, 'aria-label')
    links.push({ href: href.href, text, ...(isNonEmptyString(label) ? { label: label.slice(0, 120) } : {}) })
  }
  return { links, count }
}

function snapshotRange(length = 120000) {
  const sourceRoot = document.documentElement
  let html = ''
  if (sourceRoot) {
    const clonedRoot = sourceRoot.cloneNode(true)
    redactSensitiveFieldsInClone(sourceRoot, clonedRoot)
    html = clonedRoot.outerHTML || ''
  }
  const { links, count } = snapshotLinks()
  return {
    url: window.location.href,
    title: document.title,
    doctype:
      document.doctype && document.doctype.name
        ? document.doctype.name
        : 'html',
    nodeCount: document.querySelectorAll('*').length,
    frame: frameMetadata(),
    documentMeta: documentMetadata(),
    linkCount: count,
    links,
    html: html.slice(0, Math.max(1200, Number(length))),
    truncated: {
      htmlTruncated: html.length > Math.max(1200, Number(length)),
      linksTruncated: count > links.length
    }
  }
}

function normalizeRect(rect) {
  return {
    x: Math.round(rect.x),
    y: Math.round(rect.y),
    width: Math.round(rect.width),
    height: Math.round(rect.height),
    top: Math.round(rect.top),
    right: Math.round(rect.right),
    bottom: Math.round(rect.bottom),
    left: Math.round(rect.left)
  }
}

function frameMetadata() {
  let depth = 0
  let cursor = window
  while (cursor && cursor !== cursor.parent) {
    try {
      const parent = cursor.parent
      if (!parent) {
        break
      }
      cursor = parent
      depth += 1
      if (depth > 128) {
        break
      }
    } catch (_error) {
      break
    }
  }

  return {
    url: window.location.href,
    name: window.name || '',
    isTop: window === window.top,
    depth
  }
}

function documentMetadata() {
  return {
    lang: document.documentElement?.lang || '',
    direction: document.dir || document.documentElement?.dir || '',
    viewport: {
      width: window.innerWidth,
      height: window.innerHeight,
      scrollX: window.scrollX,
      scrollY: window.scrollY,
      devicePixelRatio: window.devicePixelRatio
    },
    activeElement: deepActiveElement() ? normalizeElementShallow(deepActiveElement()) : null
  }
}

function normalizeElementShallow(element) {
  return {
    nodeId: ensureNodeId(element),
    tagName: element.tagName?.toLowerCase() || '',
    id: element.id || null,
    role: element.getAttribute?.('role') || inferRole(element),
    name: computeAccessibleName(element, true),
    sensitive: hasSensitiveTextAncestor(element)
  }
}

function inferRole(element) {
  if (!element || !element.tagName) return null
  const tag = element.tagName.toLowerCase()
  if (tag === 'button') return 'button'
  if (tag === 'a' && element.href) return 'link'
  if (tag === 'input') {
    const type = (element.type || 'text').toLowerCase()
    if (type === 'checkbox') return 'checkbox'
    if (type === 'radio') return 'radio'
    if (type === 'button' || type === 'submit') return 'button'
    return 'textbox'
  }
  if (tag === 'textarea') return 'textbox'
  if (tag === 'select') return 'combobox'
  if (tag === 'img') return 'img'
  if (tag === 'iframe') return 'iframe'
  if (isEditingHost(element)) return 'textbox'
  return null
}

function computeAccessibleName(element, redact = false) {
  if (!element || !(element instanceof Element)) return ''
  const ariaLabel = element.getAttribute('aria-label')
  if (ariaLabel) return ariaLabel.trim()
  const labelledBy = element.getAttribute('aria-labelledby')
  if (labelledBy) {
    const text = labelledBy
      .split(/\s+/)
      .map((id) => redact ? readSafePageText(labelledByElement(element, id)) : (labelledByElement(element, id)?.textContent || ''))
      .join(' ')
      .trim()
    if (text) return text
  }
  if (element.id) {
    const label = elementTreeRoot(element)?.querySelector?.(`label[for="${CSS.escape(element.id)}"]`)
    if (label?.textContent) return (redact ? readSafePageText(label) : label.textContent).trim()
  }
  // R19 (F20-04): target matching (never redacted output) also names a control by the
  // <label> wrapping it, without the control's own text.
  if (!redact && typeof element.closest === 'function') {
    const wrapping = element.closest('label')
    const text = wrapping && wrapping !== element ? labelTextExcluding(wrapping, element).replace(/\s+/g, ' ').trim() : ''
    if (text) return text.slice(0, 160)
  }
  if (element.alt) return String(element.alt).trim()
  if (element.title) return String(element.title).trim()
  if (element.placeholder) return String(element.placeholder).trim()
  return (redact ? readSafePageText(element) : (element.textContent || '')).replace(/\s+/g, ' ').trim().slice(0, 160)
}

function labelTextExcluding(node, excluded, depth = 0) {
  if (!node || node === excluded || depth > 32) return ''
  if (node.nodeType === 3) return node.textContent || ''
  return Array.from(node.childNodes || []).map(child => labelTextExcluding(child, excluded, depth + 1)).join('')
}

function computeLabelText(element, redact = false) {
  if (!element || !(element instanceof Element)) return ''
  const labels = []
  if (element.id) {
    const explicit = elementTreeRoot(element)?.querySelector?.(`label[for="${CSS.escape(element.id)}"]`)
    if (explicit?.textContent) labels.push(redact ? readSafePageText(explicit) : explicit.textContent)
  }
  const closest = element.closest('label')
  if (closest?.textContent) labels.push(redact ? readSafePageText(closest) : closest.textContent)
  return labels.join(' ').replace(/\s+/g, ' ').trim().slice(0, 240)
}

function readAriaAttributes(element) {
  if (!element || !(element instanceof Element)) return {}
  const output = {}
  for (const attribute of element.attributes || []) {
    if (attribute.name.startsWith('aria-')) {
      output[attribute.name] = attribute.value
    }
  }
  return output
}

function readElementState(element) {
  if (!element || !(element instanceof Element)) return {}
  return {
    checked: typeof element.checked === 'boolean' ? element.checked : ariaBoolean(element, 'aria-checked'),
    selected: typeof element.selected === 'boolean' ? element.selected : ariaBoolean(element, 'aria-selected'),
    expanded: ariaBoolean(element, 'aria-expanded'),
    pressed: ariaBoolean(element, 'aria-pressed'),
    required: !!element.required || ariaBoolean(element, 'aria-required'),
    invalid: element.getAttribute('aria-invalid') || null,
    readonly: !!element.readOnly || ariaBoolean(element, 'aria-readonly'),
    hidden: element.hidden || element.getAttribute('aria-hidden') === 'true',
    contentEditable: element.isContentEditable,
    tabIndex: element.tabIndex,
    hasPopup: element.getAttribute('aria-haspopup') || null,
    current: element.getAttribute('aria-current') || null,
    controls: element.getAttribute('aria-controls') || null
  }
}

function ariaBoolean(element, attributeName) {
  const value = element.getAttribute(attributeName)
  if (value === 'true') return true
  if (value === 'false') return false
  return null
}

function isFocusableElement(element) {
  if (!element || !(element instanceof Element)) return false
  if (element.tabIndex >= 0) return true
  const tag = element.tagName.toLowerCase()
  return ['a', 'button', 'input', 'select', 'textarea'].includes(tag)
}

function readComputedStyleValue(style, propertyName, cssPropertyName) {
  if (!style) return ''
  if (style[propertyName] !== undefined &&
      style[propertyName] !== null &&
      String(style[propertyName]).trim().length > 0) {
    return style[propertyName]
  }
  if (typeof style.getPropertyValue === 'function') {
    return style.getPropertyValue(cssPropertyName) || ''
  }
  return style[cssPropertyName] || ''
}

function isEffectivelyVisibleElement(element) {
  if (!element || !(element instanceof Element)) return false
  const rect = element.getBoundingClientRect()
  if (!rect || !Number.isFinite(rect.width) || !Number.isFinite(rect.height) || rect.width <= 0 || rect.height <= 0) {
    return false
  }

  // R24: pointer-events is an inherited property, so only the element's OWN computed value says
  // whether it receives pointer input. A pointer-events:none ancestor whose descendant sets
  // pointer-events:auto again (X's compose modal: `div.pointer-events-none fixed inset-0`
  // wrappers) leaves the target interactive; a target that inherits none still computes none
  // here and is refused. display/visibility/opacity stay ancestor checks.
  let current = element
  while (current && current instanceof Element) {
    let style
    try {
      style = window.getComputedStyle(current)
    } catch (_error) {
      return false
    }
    const display = String(readComputedStyleValue(style, 'display', 'display')).trim().toLowerCase()
    const visibility = String(readComputedStyleValue(style, 'visibility', 'visibility')).trim().toLowerCase()
    const opacityValue = readComputedStyleValue(style, 'opacity', 'opacity')
    const opacity = Number(opacityValue)
    const pointerEvents = current === element
      ? String(readComputedStyleValue(style, 'pointerEvents', 'pointer-events')).trim().toLowerCase()
      : ''
    if (display === 'none' ||
        visibility === 'hidden' ||
        visibility === 'collapse' ||
        (String(opacityValue).trim().length > 0 && Number.isFinite(opacity) && opacity <= 0) ||
        pointerEvents === 'none') {
      return false
    }
    current = composedParent(current)   // R30: through shadow hosts
  }
  return true
}

function isVisibleElement(element) {
  return isEffectivelyVisibleElement(element)
}

function guardedClickAttribute(element, name) {
  if (!element || typeof element.getAttribute !== 'function') return null
  try {
    return element.getAttribute(name)
  } catch (_error) {
    return null
  }
}

function guardedClickMetadataValues(element, keys) {
  const values = []
  for (const key of keys) {
    let directValue
    try {
      directValue = element?.[key]
    } catch (_error) {
      return values
    }
    if (directValue !== undefined && directValue !== null) values.push(directValue)
    const attributeValue = guardedClickAttribute(element, key)
    if (attributeValue !== undefined && attributeValue !== null) values.push(attributeValue)
  }
  return values
}

function isSafeGuardedClickLink(value) {
  if (!isString(value) || value.trim().length === 0) return true
  const rawValue = value.trim()
  if (typeof URL !== 'function') {
    const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(rawValue)?.[1].toLowerCase()
    return !scheme || GUARDED_CLICK_SAFE_LINK_PROTOCOLS.includes(`${scheme}:`)
  }
  const baseUrl = (isString(document?.baseURI) && document.baseURI) ||
    (isString(window?.location?.href) && window.location.href) ||
    GUARDED_CLICK_LINK_BASE_URL
  try {
    const parsed = new URL(rawValue, baseUrl)
    return GUARDED_CLICK_SAFE_LINK_PROTOCOLS.includes(parsed.protocol) &&
      parsed.username === '' &&
      parsed.password === ''
  } catch (_error) {
    return false
  }
}

function normalizeGuardedClickSemanticValue(value) {
  return isString(value)
    ? value
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/[^A-Za-z0-9]+/g, ' ')
      .trim()
      .replace(/\s+/g, ' ')
    : ''
}

function isRiskyGuardedClickSemanticValue(value) {
  if (!isString(value)) return false
  return GUARDED_CLICK_RISKY_SEMANTIC_PATTERN.test(value) ||
    GUARDED_CLICK_RISKY_SEMANTIC_PATTERN.test(normalizeGuardedClickSemanticValue(value))
}

function findGuardedClickRisk(element) {
  if (!isElementInstance(element)) return { category: 'target' }

  const typeValues = guardedClickMetadataValues(element, [
    'type',
    'inputType',
    'elementType'
  ])
  if (typeValues.some(value => isString(value) && GUARDED_CLICK_RISKY_TYPES.includes(value.trim().toLowerCase()))) {
    return { category: 'type' }
  }

  const autocompleteValues = guardedClickMetadataValues(element, ['autocomplete', 'autoComplete'])
  if (autocompleteValues.some(value => isString(value) && value.trim().toLowerCase().split(/\s+/).some(token => (
    token === 'password' ||
    token === 'current-password' ||
    token === 'new-password' ||
    token === 'one-time-code' ||
    token === 'otp' ||
    token.startsWith('cc-')
  )))) {
    return { category: 'autocomplete' }
  }

  const hrefValues = guardedClickMetadataValues(element, [
    'href',
    'url',
    'xlink:href'
  ])
  if (hrefValues.some(value => !isSafeGuardedClickLink(value))) {
    return { category: 'link' }
  }

  const semanticValues = guardedClickMetadataValues(element, [
    'role',
    'ariaRole',
    'aria-label',
    'aria-labelledby',
    'accessibleName',
    'name',
    'text',
    'textContent',
    'innerText',
    'placeholder',
    'title',
    'id',
    'class',
    'className',
    'value'
  ])
  try {
    semanticValues.push(computeAccessibleName(element))
  } catch (_error) {
    // Fall back to the directly readable semantic fields.
  }
  if (semanticValues.some(isRiskyGuardedClickSemanticValue)) {
    return { category: 'semantic' }
  }
  return null
}

function isGuardedClick(parameters = {}) {
  return parameters?.guardedRisk === true
}

function createGuardedClickRiskError() {
  return Object.assign(new Error('Target is not safe for guarded click'), {
    code: 'BLOCKED_RISKY_TARGET'
  })
}

function assertGuardedClickTarget(element) {
  if (findGuardedClickRisk(element)) {
    throw createGuardedClickRiskError()
  }
}

function cssPath(element) {
  if (!element || !(element instanceof Element)) return ''
  const parts = []
  let current = element
  while (current && current.nodeType === Node.ELEMENT_NODE && parts.length < 6) {
    let part = current.tagName.toLowerCase()
    if (current.id) {
      part += `#${CSS.escape(current.id)}`
      parts.unshift(part)
      break
    }
    const parent = current.parentElement
    if (parent) {
      const siblings = Array.from(parent.children).filter(child => child.tagName === current.tagName)
      if (siblings.length > 1) {
        part += `:nth-of-type(${siblings.indexOf(current) + 1})`
      }
    }
    parts.unshift(part)
    current = parent
  }
  return parts.join(' > ')
}

function buildAccessibilitySnapshot(parameters = {}) {
  const maxNodes = clamp(parameters.maxNodes || 300, 25, 2000)
  const includeHidden = !!parameters.includeHidden
  const root = parameters.rootSelector ? findElement(parameters.rootSelector) : document.body || document.documentElement
  const candidates = Array.from(root.querySelectorAll('a,button,input,textarea,select,img,iframe,[role],[aria-label],[aria-labelledby],[onclick],[tabindex]'))
  const nodes = []
  for (const element of candidates) {
    if (nodes.length >= maxNodes) break
    if (!includeHidden && !isVisibleElement(element)) continue
    nodes.push({
      path: cssPath(element),
      ...normalizeElement(element),
      selector: cssPath(element),
      href: element.href || null,
      src: element.src || null,
      type: element.type || null,
      checked: typeof element.checked === 'boolean' ? element.checked : null,
      selected: typeof element.selected === 'boolean' ? element.selected : null,
      textPreview: readSafePageText(element).replace(/\s+/g, ' ').trim().slice(0, 240)
    })
  }
  return {
    snapshotMode: 'accessibility',
    url: window.location.href,
    title: document.title,
    frame: frameMetadata(),
    documentMeta: documentMetadata(),
    nodeCount: candidates.length,
    nodes,
    truncated: {
      nodeCountLimited: candidates.length > nodes.length
    }
  }
}

function textMatches(actual, expected, exact = true) {
  if (!isNonEmptyString(expected)) return true
  const left = String(actual || '').replace(/\s+/g, ' ').trim().toLowerCase()
  const right = String(expected || '').replace(/\s+/g, ' ').trim().toLowerCase()
  return exact ? left === right : left.includes(right)
}

function isUsableLookupCandidate(element) {
  return isVisibleElement(element) && !hasHiddenOrInertState(element)
}

// R29: the same 0-based index for selectors and for role/name/text lookups.
function lookupIndex(parameters) {
  return Math.max(0, Number(parameters.index) || 0)
}

// R29: the text a person sees inside an element, for chrome.findElement's text fallback: text nodes across
// child elements (whitespace collapsed by the caller), <img alt> (X renders emoji as images), and a space
// around block-level children and <br>. Subtrees that are not rendered or not exposed (hidden attribute,
// aria-hidden, inert, display:none, opacity 0) add nothing; visibility:hidden drops an element's own text
// nodes only (a descendant can be visible again). Sensitive regions (passwords, payment, one-time codes,
// data-private/data-sensitive) and field contents are never searched, so the lookup is no oracle for them.
const VISIBLE_TEXT_SKIPPED_TAGS = new Set(['script', 'style', 'noscript', 'template', 'textarea', 'select', 'option', 'input', 'head', 'title'])
function normalizedLookupText(value) {
  return String(value || '').replace(/\s+/g, ' ').trim().toLowerCase()
}
function findSmallestVisibleTextElements(query, exact) {
  const wanted = normalizedLookupText(query)
  const found = []
  const test = text => exact ? text === wanted : text.includes(wanted)
  const visit = element => {
    const tag = String(element.tagName || '').toLowerCase()
    if (VISIBLE_TEXT_SKIPPED_TAGS.has(tag) || element.hidden || hasFormMutationAttribute(element, 'hidden') ||
        hasFormMutationAriaTrue(element, 'aria-hidden') || element.inert || hasFormMutationAttribute(element, 'inert') ||
        isInputValueSensitive(element)) return null
    let style
    try { style = window.getComputedStyle(element) } catch (_error) { return null }
    const display = String(readComputedStyleValue(style, 'display', 'display')).trim().toLowerCase()
    const opacity = String(readComputedStyleValue(style, 'opacity', 'opacity')).trim()
    if (display === 'none' || (opacity !== '' && Number(opacity) <= 0)) return null
    const visibility = String(readComputedStyleValue(style, 'visibility', 'visibility')).trim().toLowerCase()
    const ownTextShown = visibility !== 'hidden' && visibility !== 'collapse'
    const block = display !== '' && display !== 'contents' && !display.startsWith('inline')
    if (tag === 'img') return { text: ownTextShown ? (readElementAttributeSafely(element, 'alt') || '') : '', block, matched: false }
    if (tag === 'br') return { text: ' ', block: false, matched: false }
    const parts = []
    let childMatched = false
    for (const child of Array.from(element.childNodes || [])) {
      if (child.nodeType === 3) {
        if (ownTextShown) parts.push(child.data ?? child.textContent ?? '')
      } else if (child.nodeType === 1) {
        const result = visit(child)
        if (!result) continue
        if (result.matched) childMatched = true
        parts.push(result.block ? ` ${result.text} ` : result.text)
      }
    }
    const text = parts.join('')
    // The smallest element: one whose own text matches while no child element matched. An unusable
    // smallest match (zero size, display:contents) hands the match to its nearest usable ancestor.
    let matched = childMatched
    if (!childMatched && test(normalizedLookupText(text))) {
      if (isUsableLookupCandidate(element)) { found.push(element); matched = true }
    }
    return { text, block, matched }
  }
  const root = document.body || document.documentElement
  if (root) visit(root)
  return found
}

function resolveTarget(parameters = {}, { editableOnly = false, textFallback = false } = {}) {
  const nodeTarget = getNodeById(parameters.nodeId)
  if (nodeTarget) {
    return nodeTarget
  }
  const queried = [parameters.selector, parameters.role, parameters.name, parameters.text, parameters.placeholder, parameters.label].some(isNonEmptyString)
  if (isNonEmptyString(parameters.nodeId) && !queried) {
    // R28: a nodeId from an earlier chrome.findElement whose element left the page (re-render, navigation).
    throw targetNotFoundError('That nodeId no longer matches an element on this page; find the element again')
  }
  if (isNonEmptyString(parameters.selector)) {
    // R24: a selector that also matches an aria-hidden/inert/invisible duplicate (an X page
    // behind its compose modal) resolves to the first usable match; with none usable it keeps
    // the first match, so every later usability check still refuses exactly as before.
    const first = findElementBySelector(parameters.selector)
    // R29: `index` picks the Nth usable match (0-based, document order), as it does for role/name/text
    // lookups; it was ignored for selectors, so every index returned the first usable match. Beyond the
    // usable matches -> target_not_found. Index 0 behaves exactly like no index.
    const index = lookupIndex(parameters)
    if (index > 0) {
      const usable = deepQueryAll(document, parameters.selector).filter(isUsableLookupCandidate)
      if (!usable[index]) throw targetNotFoundError(`No usable element matched the selector at index ${index}`)
      return usable[index]
    }
    if (isUsableLookupCandidate(first)) return first
    return deepQueryAll(document, parameters.selector).find(isUsableLookupCandidate) || first
  }

  const exact = parameters.exact !== false
  const index = lookupIndex(parameters)
  const role = parameters.role
  const name = parameters.name
  const text = parameters.text
  const placeholder = parameters.placeholder
  const label = parameters.label
  if (![role, name, text, placeholder, label].some(isNonEmptyString)) {
    throw new Error('findElement requires nodeId, selector, role, name, text, placeholder, or label')
  }

  const candidates = deepQueryAll(document, 'a,button,input,textarea,select,option,label,[role],[aria-label],[aria-labelledby],[placeholder],[onclick],[tabindex],summary,[contenteditable]')
    .filter((element) => {
      // R24: follow the accessibility tree: an aria-hidden/inert/hidden subtree (the page behind
      // a modal dialog) is not a lookup candidate unless includeHidden asks for it.
      if (!parameters.includeHidden && !isUsableLookupCandidate(element)) return false
      // R19 (F20-04): a typing lookup by label/name/placeholder/role ranks only editable
      // fields, so a <label> before or around its input never wins over the input.
      if (editableOnly && !isEditableElement(element) && !isRichTextWrapper(element)) return false
      if (isNonEmptyString(role) && !textMatches(element.getAttribute('role') || inferRole(element) || '', role, true)) return false
      if (isNonEmptyString(name) && !textMatches(computeAccessibleName(element), name, exact)) return false
      if (isNonEmptyString(text) && !textMatches(element.textContent || '', text, exact)) return false
      if (isNonEmptyString(placeholder) && !textMatches(element.getAttribute('placeholder') || '', placeholder, exact)) return false
      if (isNonEmptyString(label) && !textMatches(computeLabelText(element), label, exact)) return false
      return true
    })

  // R29 (chrome.findElement only): a text query that matches no clickable/semantic element falls back to
  // the smallest visible elements whose visible text contains it (X post text sits in
  // div[role=link] > div > span, split across spans). Substring unless exact:true is given explicitly.
  // Clicks keep the exact clickable-text semantics above: a phrase of a post is not a click target.
  if (textFallback && !candidates.length && isNonEmptyString(text) && !editableOnly && !parameters.includeHidden &&
      ![role, name, placeholder, label].some(isNonEmptyString)) {
    const containers = findSmallestVisibleTextElements(text, parameters.exact === true)
    if (!containers[index]) throw targetNotFoundError(`No element matched query at index ${index}`)
    return containers[index]
  }

  if (!candidates[index]) {
    throw targetNotFoundError(`No element matched query at index ${index}`)
  }
  return candidates[index]
}

function runFindElement(parameters) {
  const element = resolveTarget(parameters, { textFallback: true })
  const visual = parameters.visual === false ? null : applyVisualFeedbackForElement(element, parameters)
  return {
    action: 'findElement',
    query: safeSerialize(parameters),
    element: normalizeElement(element),
    selector: cssPath(element),
    visual,
    frame: frameMetadata()
  }
}

function dispatchKeyboardEvent(element, eventType, options = {}) {
  const event = new KeyboardEvent(eventType, {
    bubbles: true,
    cancelable: true,
    composed: true,
    key: options.key,
    code: options.code,
    keyCode: options.keyCode,
    charCode: options.charCode
  })
  element.dispatchEvent(event)
}

function pressKey(element, key, parameters = {}) {
  const trimmed = isString(key) ? key : ''
  const code = trimmed.length === 1 ? `Key${trimmed.toUpperCase()}` : trimmed
  assertDeadline(parameters)
  dispatchKeyboardEvent(element, 'keydown', { key: trimmed, code })
  assertDeadline(parameters)
  dispatchKeyboardEvent(element, 'keypress', {
    key: trimmed,
    code,
    charCode: trimmed.length === 1 ? trimmed.codePointAt(0) : 0,
    keyCode: trimmed.length === 1 ? trimmed.codePointAt(0) : 0
  })

  if (trimmed.length === 1 && isEditableElement(element)) {
    assertDeadline(parameters)
    element.focus()
    const start = isFinite(element.selectionStart) ? element.selectionStart : element.value.length
    const end = isFinite(element.selectionEnd) ? element.selectionEnd : start
    const value = isString(element.value) ? element.value : ''
    assertDeadline(parameters)
    element.value = `${value.slice(0, start)}${trimmed}${value.slice(end)}`
    assertDeadline(parameters)
    element.selectionStart = element.selectionEnd = start + 1
    dispatchInputEvents(element, parameters)
  }

  assertDeadline(parameters)
  dispatchKeyboardEvent(element, 'keyup', { key: trimmed, code })
}

function dispatchInputEvents(element, parameters = {}) {
  assertDeadline(parameters)
  if (boundTypingCommands.has(parameters.__hermesBoundParameters || parameters)) recheckTypingElement(element, parameters)
  const inputEvent = new Event('input', { bubbles: true, cancelable: false })
  element.dispatchEvent(inputEvent)
  assertDeadline(parameters)
  if (boundTypingCommands.has(parameters.__hermesBoundParameters || parameters)) recheckTypingElement(element, parameters)
  element.dispatchEvent(new Event('change', { bubbles: true }))
}

function isEditableElement(element) {
  if (!element || !(element instanceof Element)) {
    return false
  }
  if (element.isContentEditable) {
    return true
  }
  const tag = element.tagName.toLowerCase()
  return tag === 'input' || tag === 'textarea'
}

function createFormMutationTargetUnusableError() {
  return Object.assign(new Error('Target is not safe for form mutation'), {
    code: 'FORM_MUTATION_TARGET_UNUSABLE'
  })
}

function hasFormMutationAttribute(element, name) {
  if (typeof element.hasAttribute === 'function') {
    return element.hasAttribute(name)
  }
  return element.getAttribute(name) !== null
}

function hasFormMutationAriaTrue(element, name) {
  return String(element.getAttribute(name) || '').trim().toLowerCase() === 'true'
}

function isAffirmativeFormMutationContentEditableValue(value) {
  return value === true || (
    typeof value === 'string' &&
    ['', 'true', 'plaintext-only'].includes(value.trim().toLowerCase())
  )
}

function hasFormMutationContentEditableEvidence(element) {
  if (isAffirmativeFormMutationContentEditableValue(element.contentEditable) ||
      isAffirmativeFormMutationContentEditableValue(element.isContentEditable)) {
    return true
  }
  const attribute = element.getAttribute('contenteditable')
  return attribute !== null && isAffirmativeFormMutationContentEditableValue(attribute)
}

function isEffectivelyDisabledFormMutationTarget(element) {
  if (!isElementInstance(element)) return true

  if (element.disabled || hasFormMutationAttribute(element, 'disabled')) {
    return true
  }

  if (typeof element.matches === 'function') {
    try {
      if (element.matches(':disabled')) return true
    } catch (_error) {
      // Non-form or test elements may not implement the disabled selector.
    }
  }

  let current = element
  while (isElementInstance(current)) {
    if (hasFormMutationAriaTrue(current, 'aria-disabled')) {
      return true
    }
    current = composedParent(current)
  }
  return false
}

function assertUsableFormMutationTarget(element, options = {}) {
  assertDeadline(options)
  const reject = () => {
    throw createFormMutationTargetUnusableError()
  }

  if (!isElementInstance(element) || typeof element.getAttribute !== 'function') {
    reject()
  }

  const tagName = String(element.tagName || '').trim().toLowerCase()
  const inputType = String(element.type || '').trim().toLowerCase()
  const contentEditable = options.__hermesAllowContentEditable === true && element.isContentEditable === true
  if (!contentEditable && ((tagName !== 'input' && tagName !== 'textarea') ||
      (tagName === 'input' && !FORM_MUTATION_SAFE_INPUT_TYPES.includes(inputType)) ||
      hasFormMutationContentEditableEvidence(element))) {
    reject()
  }

  if (!isInThisDocument(element)) {
    reject()
  }

  if (!isEffectivelyVisibleElement(element)) {
    reject()
  }

  if (hasHiddenOrInertState(element) ||
      isEffectivelyDisabledFormMutationTarget(element) ||
      element.readOnly ||
      element.readonly ||
      hasFormMutationAttribute(element, 'readonly') ||
      hasFormMutationAriaTrue(element, 'aria-readonly') ||
      isInputValueSensitive(element)) {
    reject()
  }
}

function isActionableClickElement(element) {
  if (!isElementInstance(element)) return false
  const tagName = element.tagName?.toLowerCase()
  if (tagName === 'label') return false
  if (tagName === 'input') {
    const type = String(element.type || '').trim().toLowerCase()
    return ACTIONABLE_CLICK_INPUT_TYPES.includes(type)
  }
  if (['button', 'select', 'option', 'summary'].includes(tagName)) return true
  if (tagName === 'a' && (
    isNonEmptyString(element.getAttribute('href')) ||
    isNonEmptyString(element.href)
  )) return true
  const role = String(element.getAttribute('role') || '').trim().toLowerCase()
  return ACTIONABLE_CLICK_ROLES.includes(role)
}

function hasHiddenOrInertState(element) {
  let current = element
  while (isElementInstance(current)) {
    if (current.hidden ||
        hasFormMutationAttribute(current, 'hidden') ||
        hasFormMutationAriaTrue(current, 'aria-hidden') ||
        current.inert ||
        hasFormMutationAttribute(current, 'inert')) {
      return true
    }
    current = composedParent(current)
  }
  return false
}

// R28: these refusals carry their own code (target_not_usable at the broker). They used to fall through
// to VALIDATION_ERROR, which the broker reports as invalid_args ("check the tool schema"), so agents kept
// retrying arguments that were fine. The checks themselves are unchanged.
function targetNotUsableError(message) {
  return Object.assign(new Error(message), { code: 'LOCAL_ACTION_TARGET_NOT_USABLE' })
}

function assertUsableElement(element) {
  if (hasHiddenOrInertState(element)) {
    throw targetNotUsableError('Target element is not usable')
  }
  if (!isVisibleElement(element)) {
    throw targetNotUsableError('Target element is not visible')
  }
  if (element.disabled || element.getAttribute('aria-disabled') === 'true') {
    throw targetNotUsableError('Target element is disabled')
  }
  if (!isActionableClickElement(element)) {
    throw targetNotUsableError('Target element is not actionable')
  }
}

function assertClickTargetSafe(element, parameters = {}) {
  if (isGuardedClick(parameters)) {
    assertGuardedClickTarget(element)
  }
  assertUsableElement(element)
  if (isGuardedClick(parameters)) {
    assertGuardedClickTarget(element)
  }
}

// R29: a click that reached the page is reported as done. Before 0.2.4 the listener re-ran the approved
// document URL and grant-risk checks AFTER the click, so a link whose page handler navigates in place
// (X's router: history.pushState) clicked and then answered target_changed ("action not performed"); an
// agent retrying it could click twice. The checks before dispatch are unchanged: target_changed still
// means the document changed before anything was dispatched. Once the first click event (or pointerdown)
// is dispatched, the command is marked here and later checks only stop further events.
const dispatchedClicks = new WeakSet()
function observedNavigation(dispatch) {
  const before = currentDocumentUrl()
  let destination = null
  const nav = typeof navigation !== 'undefined' ? navigation : null
  const listener = event => { try { destination = event?.destination?.url ?? destination } catch (_error) {} }
  try { nav?.addEventListener?.('navigate', listener) } catch (_error) {}
  let outcome
  try { outcome = dispatch() } finally { try { nav?.removeEventListener?.('navigate', listener) } catch (_error) {} }
  const after = currentDocumentUrl()
  let navigation_ = null
  // Same-document (pushState/hash) navigation: the new URL is this document's own URL (same origin).
  if (after !== before) navigation_ = { navigated: true, url: after }
  else if (isNonEmptyString(destination) && destination !== before) {
    // A cross-document navigation the click started (Navigation API navigate event). The page is not read:
    // the full URL only for this document's origin, otherwise its origin.
    try {
      const target = new URL(destination)
      navigation_ = target.origin === new URL(before).origin ? { navigated: true, url: target.href, navigation: 'started' } : { navigated: true, origin: target.origin, navigation: 'started' }
    } catch (_error) {}
  }
  return { outcome, navigation: navigation_ }
}

function runClick(parameters) {
  const element = resolveTarget(parameters)
  assertDeadline(parameters)
  assertLaneNavigation(element, parameters)
  assertClickTargetSafe(element, parameters)
  const visual = parameters.visual === false ? null : applyVisualFeedbackForElement(element, parameters)
  assertDeadline(parameters)
  assertClickTargetSafe(element, parameters)
  element.focus()
  assertDeadline(parameters)
  assertClickTargetSafe(element, parameters)
  assertDeadline(parameters)
  // The element as it was when clicked, before the page could change it.
  const clicked = normalizeElement(element)
  assertLaneNavigation(element, parameters)
  const { navigation: navigated } = observedNavigation(() => {
    dispatchedClicks.add(parameters)
    element.click()
  })
  return {
    action: 'click',
    selector: parameters.selector,
    element: clicked,
    visual,
    ...(navigated || {})
  }
}

function runClickByText(parameters) {
  const element = resolveTarget({
    ...parameters,
    text: parameters.text || parameters.name || parameters.label
  })
  assertDeadline(parameters)
  assertClickTargetSafe(element, parameters)
  const visual = parameters.visual === false ? null : applyVisualFeedbackForElement(element, parameters)
  assertDeadline(parameters)
  assertClickTargetSafe(element, parameters)
  const rect = element.getBoundingClientRect()
  const x = rect.left + rect.width / 2
  const y = rect.top + rect.height / 2
  assertDeadline(parameters)
  assertClickTargetSafe(element, parameters)
  if (element.focus) element.focus()
  assertDeadline(parameters)
  assertClickTargetSafe(element, parameters)
  const clicked = normalizeElement(element)
  const frame = frameMetadata()
  const { outcome, navigation: navigated } = observedNavigation(() => dispatchPointerClick(element, { x, y }, parameters))
  return {
    action: 'clickByText',
    element: clicked,
    coordinates: { x: Math.round(x), y: Math.round(y), coordinateSpace: 'viewport' },
    visual,
    frame,
    ...(outcome?.interrupted ? { clicks: outcome.clicks, interrupted: true } : {}),
    ...(navigated || {})
  }
}

// Returns { clicks, interrupted }. Checks run before every event. A failure before the first pointerdown
// throws (nothing reached the page); after it, the sequence stops there and the delivered part is reported.
function dispatchPointerClick(element, coordinates, parameters = {}) {
  assertDeadline(parameters)
  assertClickTargetSafe(element, parameters)
  const button = Number.isFinite(Number(parameters.button)) ? Number(parameters.button) : 0
  const clickCount = Math.max(1, Math.min(3, Number(parameters.clickCount) || 1))
  const eventOptions = {
    bubbles: true,
    cancelable: true,
    composed: true,
    view: window,
    button,
    buttons: button === 0 ? 1 : 2,
    clientX: coordinates.x,
    clientY: coordinates.y,
    screenX: coordinates.x,
    screenY: coordinates.y
  }
  const dispatchPointerEvent = (event) => {
    assertClickTargetSafe(element, parameters)
    assertDeadline(parameters)
    if (event.type === 'pointerdown') dispatchedClicks.add(parameters)
    element.dispatchEvent(event)
  }
  dispatchPointerEvent(new PointerEvent('pointerover', eventOptions))
  dispatchPointerEvent(new PointerEvent('pointermove', eventOptions))
  let clicks = 0
  for (let index = 0; index < clickCount; index += 1) {
    try {
      dispatchPointerEvent(new PointerEvent('pointerdown', eventOptions))
      dispatchPointerEvent(new MouseEvent('mousedown', eventOptions))
      dispatchPointerEvent(new PointerEvent('pointerup', eventOptions))
      dispatchPointerEvent(new MouseEvent('mouseup', eventOptions))
      dispatchPointerEvent(new MouseEvent('click', { ...eventOptions, detail: index + 1 }))
      clicks += 1
    } catch (error) {
      if (!dispatchedClicks.has(parameters)) throw error
      return { clicks, interrupted: true }
    }
  }
  return { clicks, interrupted: false }
}

function runClickAt(parameters) {
  const x = Number(parameters.x ?? parameters.coords?.x)
  const y = Number(parameters.y ?? parameters.coords?.y)
  if (!Number.isFinite(x) || !Number.isFinite(y)) {
    throw new Error('clickAt requires numeric x and y viewport coordinates')
  }
  assertDeadline(parameters)
  const element = document.elementFromPoint(x, y)
  if (!element) {
    throw new Error(`No element found at viewport coordinate ${x},${y}`)
  }
  const target = closestClickable(element) || element
  assertDeadline(parameters)
  assertClickTargetSafe(target, parameters)
  const visual = parameters.visual === false ? null : (() => {
    createHighlightRect(target.getBoundingClientRect(), parameters)
    moveVisualCursorTo(x, y, parameters)
    return {
      highlighted: true,
      coordinates: { x: Math.round(x), y: Math.round(y), coordinateSpace: 'viewport' }
    }
  })()
  assertDeadline(parameters)
  assertClickTargetSafe(target, parameters)
  if (target.focus) target.focus()
  assertDeadline(parameters)
  assertClickTargetSafe(target, parameters)
  const clicked = normalizeElement(target)
  const original = target === element ? null : normalizeElement(element)
  const frame = frameMetadata()
  const { outcome, navigation: navigated } = observedNavigation(() => dispatchPointerClick(target, { x, y }, parameters))
  return {
    action: 'clickAt',
    coordinates: { x, y, coordinateSpace: 'viewport' },
    element: clicked,
    originalElement: original,
    visual,
    frame,
    ...(outcome?.interrupted ? { clicks: outcome.clicks, interrupted: true } : {}),
    ...(navigated || {})
  }
}


function closestClickable(element) {
  if (!element || !(element instanceof Element)) return null
  return element.closest('a,button,input,select,textarea,[role=button],[onclick],[tabindex]') || null
}

// Typing text is a payload, never an element-text search predicate. Keep risk
// inspection and execution on exactly the same target resolution path.
function resolveTypingTarget(parameters) {
  const { text, ...query } = parameters
  return ['nodeId', 'selector', 'role', 'name', 'placeholder', 'label'].some(key => isNonEmptyString(query[key]))
    ? resolveTarget(query, { editableOnly: true }) : deepActiveElement()
}

// R19 (FINAL16 F18-05/F18-06): an approval is bound to the exact element. The worker's gated
// lookup message (hermes-local-bind) resolves the target once and keeps the element HERE, in the
// isolated world, under a random worker-chosen id; the page never sees the id or the handle and
// the worker never sees the element. Execution must present the id: the handle is single-use and
// must still be connected, in the same document, still the element the same query resolves to,
// and no more sensitive than when it was bound. Anything else types nothing.
const TYPING_TOOLS = ['chrome.type', 'chrome.typeIntoField']
const MAX_TYPING_BINDINGS = 32
const typingBindings = new Map()
const boundTypingCommands = new WeakMap()
function typingTargetChanged() {
  return Object.assign(new Error('The typing target changed while awaiting approval; nothing was typed. Request fresh local approval'), { code: 'LOCAL_ACTION_TARGET_CHANGED' })
}
function typingTargetNotFound() {
  return Object.assign(new Error('No matching typing target on this page; nothing was typed'), { code: 'LOCAL_ACTION_TARGET_NOT_FOUND' })
}
function currentDocumentUrl() {
  try { return typeof location !== 'undefined' ? location.href : (typeof window !== 'undefined' ? window.location?.href : null) } catch (_error) { return null }
}
// Chrome always defines Node.isConnected; the containment fallback only serves DOM fixtures.
function isConnectedTypingElement(element) {
  if (element.isConnected === true) return true
  if (element.isConnected !== undefined) return false
  try { return typeof document !== 'undefined' && typeof document.contains === 'function' && document.contains(element) } catch (_error) { return false }
}
function lookupTypingTarget(parameters) {
  try { return resolveTypingTarget(parameters) } catch (_error) { return null }
}
function bindTypingTarget(bindingId, commandId, parameters = {}) {
  if (!TYPING_TOOLS.includes(commandId) || !isNonEmptyString(bindingId) || bindingId.length > 128) throw typingTargetNotFound()
  const element = lookupTypingTarget(parameters)
  if (!isElementInstance(element) || !isConnectedTypingElement(element)) throw typingTargetNotFound()
  typingBindings.delete(bindingId)
  typingBindings.set(bindingId, { element, commandId, url: currentDocumentUrl(), sensitive: typingTargetSensitive(element), host: richTextHostOrNull(element) })
  while (typingBindings.size > MAX_TYPING_BINDINGS) typingBindings.delete(typingBindings.keys().next().value)
}
// The listener claims the binding before running a typing command (single use).
function claimTypingBinding(commandId, parameters = {}) {
  const id = parameters.__hermesTargetBinding
  const binding = isNonEmptyString(id) ? typingBindings.get(id) : undefined
  if (binding) typingBindings.delete(id)
  if (!binding || binding.commandId !== commandId) throw typingTargetChanged()
  boundTypingCommands.set(parameters, binding)
}
// Immediately before (and after focusing, right before) any mutation.
function assertTypingBinding(binding, parameters) {
  const element = binding.element
  if (!isConnectedTypingElement(element) || currentDocumentUrl() !== binding.url) throw typingTargetChanged()
  if (lookupTypingTarget(parameters) !== element) throw typingTargetChanged()
  if (!binding.sensitive && typingTargetSensitive(element)) throw typingTargetChanged()
  // R23: a bound editor (or role=textbox wrapper) must still edit the same editing host.
  if (isRichTextTypingTarget(element) && richTextHostOrNull(element) !== binding.host) throw typingTargetChanged()
  return element
}
// A bound command (every worker-delivered one) uses only its handle; direct calls resolve.
function typingElement(parameters) {
  const binding = boundTypingCommands.get(parameters)
  return binding ? assertTypingBinding(binding, parameters) : resolveTypingTarget(parameters)
}
function recheckTypingElement(element, parameters) {
  const original = parameters.__hermesBoundParameters || parameters
  const binding = boundTypingCommands.get(original)
  if (binding && (binding.element !== element || assertTypingBinding(binding, original) !== element)) throw typingTargetChanged()
  // R23: contenteditable editors and role=textbox wrappers have their own usability check and
  // return the editing host that typing may touch; inputs/textareas keep the form-field check.
  if (isRichTextTypingTarget(element)) return assertUsableRichTextTarget(element, { ...parameters, __hermesBoundParameters: original })
  assertUsableFormMutationTarget(element, { ...parameters, __hermesBoundParameters: original })
  return element
}
// Risk inspection of a bound target inspects the bound element, never a second lookup: the
// pre-card preflight by binding id, the pre-mutation policy/grant recheck by the claimed binding.
function typingRiskElement(parameters) {
  const claimed = boundTypingCommands.get(parameters.__hermesBoundParameters || parameters)
  if (claimed) return isConnectedTypingElement(claimed.element) ? claimed.element : null
  if (parameters.__hermesTargetBinding !== undefined) {
    const binding = isNonEmptyString(parameters.__hermesTargetBinding) ? typingBindings.get(parameters.__hermesTargetBinding) : undefined
    return binding && isConnectedTypingElement(binding.element) ? binding.element : null
  }
  return resolveTypingTarget(parameters)
}

function runType(parameters) {
  const element = typingElement(parameters)
  assertDeadline(parameters)
  if (isRichTextTypingTarget(element)) return typeIntoRichText(element, parameters, { replace: !!parameters.clear, action: 'type' })
  const visual = parameters.visual === false ? null : applyVisualFeedbackForElement(element, parameters)
  const text = isString(parameters.text) ? parameters.text : ''
  const clear = !!parameters.clear
  if (!isEditableElement(element)) {
    throw new Error('Target is not editable for type command')
  }
  assertDeadline(parameters)
  recheckTypingElement(element, parameters)
  element.focus()
  recheckTypingElement(element, parameters)
  const sensitiveBeforeTyping = hasSensitiveTextAncestor(element)
  const valueKey = element.isContentEditable ? 'textContent' : 'value'
  if (clear) {
    assertDeadline(parameters)
    recheckTypingElement(element, parameters)
    element[valueKey] = ''
  }
  const previous = element[valueKey] || ''
  assertDeadline(parameters)
  recheckTypingElement(element, parameters)
  element[valueKey] = previous + text
  dispatchInputEvents(element, parameters)
  return {
    action: 'type',
    selector: parameters.selector,
    inserted: text,
    value: element[valueKey],
    // Input handlers can remove password/private hints; retain original provenance.
    element: { ...normalizeElement(element), ...(sensitiveBeforeTyping ? { sensitive: true } : {}) },
    visual
  }
}

function assertFormMutationSelection(valueLength, start, end) {
  if (!Number.isSafeInteger(start) ||
      !Number.isSafeInteger(end) ||
      start < 0 ||
      start > end ||
      end > valueLength) {
    throw createFormMutationTargetUnusableError()
  }
}

function readFormMutationSelection(element, options, valueLength) {
  const startFallback = options.clear
    ? 0
    : (element.selectionStart === null || element.selectionStart === undefined
      ? valueLength
      : element.selectionStart)
  const start = options.selectionStart === undefined
    ? startFallback
    : options.selectionStart
  const endFallback = options.clear
    ? 0
    : (element.selectionEnd === null || element.selectionEnd === undefined
      ? start
      : element.selectionEnd)
  const end = options.selectionEnd === undefined
    ? endFallback
    : options.selectionEnd
  assertFormMutationSelection(valueLength, start, end)
  return { start, end }
}

function insertTextIntoEditable(element, text, options = {}) {
  assertUsableFormMutationTarget(element, options)
  recheckTypingElement(element, options.__hermesBoundParameters || options)
  element.focus()
  assertUsableFormMutationTarget(element, options)
  recheckTypingElement(element, options.__hermesBoundParameters || options)
  const existingValue = isString(element.value) ? element.value : ''
  const value = options.clear ? '' : existingValue
  let start
  let end
  if (options.replace === true) {
    start = Number.isFinite(Number(options.selectionStart))
      ? Number(options.selectionStart)
      : (options.clear ? 0 : (Number.isFinite(element.selectionStart) ? element.selectionStart : value.length))
    end = Number.isFinite(Number(options.selectionEnd))
      ? Number(options.selectionEnd)
      : (options.clear ? 0 : (Number.isFinite(element.selectionEnd) ? element.selectionEnd : start))
  } else {
    ({ start, end } = readFormMutationSelection(element, options, existingValue.length))
  }
  const nextValue = `${value.slice(0, start)}${text}${value.slice(end)}`
  assertUsableFormMutationTarget(element, options)
  recheckTypingElement(element, options.__hermesBoundParameters || options)
  assertDeadline(options)
  element.value = nextValue
  const cursor = start + text.length
  recheckTypingElement(element, options.__hermesBoundParameters || options)
  assertDeadline(options)
  element.selectionStart = element.selectionEnd = cursor
  dispatchInputEvents(element, options)
  return element.value
}

// R23: rich-text editors (X/Twitter's Draft.js composer, Lexical, ProseMirror, Slate, plain
// contenteditable). Setting value/textContent does not reach an editor's model, so typing goes
// through the editor's own input paths, all confined to the bound element's editing host:
//   1. a synthetic paste carrying only the text (Draft.js, Lexical, ProseMirror and Slate insert
//      plain-text paste through their model, including line breaks as paragraphs);
//   2. if no editor claimed it: document.execCommand insertText/insertParagraph at a selection
//      inside the host (browser editing; fires the beforeinput/input that editors handle);
//   3. if still nothing changed: synthetic beforeinput insertText/insertParagraph.
// Focus and a selection inside the host are re-asserted (with the binding, usability and deadline)
// before every step, so text is never inserted anywhere else. The result is read back from the
// host; text that did not land fails EDITOR_REJECTED_TEXT, never silently. No debugger, no CDP.
let sidecarSyntheticEdit = 0
const RICH_TEXT_PASTE_WAIT_MS = 1500
const RICH_TEXT_INPUT_WAIT_MS = 600
function editorRejected(message = 'The editor did not accept the typed text; check the field before retrying') {
  return Object.assign(new Error(message), { code: 'EDITOR_REJECTED_TEXT' })
}
function isEditingHost(element) {
  return isElementInstance(element) && element.isContentEditable === true &&
    !(isElementInstance(element.parentElement) && element.parentElement.isContentEditable === true)
}
function isRichTextWrapper(element) {
  if (!isElementInstance(element) || element.isContentEditable === true) return false
  const tag = String(element.tagName || '').toLowerCase()
  if (tag === 'input' || tag === 'textarea') return false
  return String(readElementAttributeSafely(element, 'role') || '').trim().toLowerCase() === 'textbox'
}
// Inputs and textareas always take the form-field path (which refuses contenteditable evidence).
function isRichTextTypingTarget(element) {
  if (!isElementInstance(element)) return false
  const tag = String(element.tagName || '').toLowerCase()
  if (tag === 'input' || tag === 'textarea') return false
  return element.isContentEditable === true || isRichTextWrapper(element)
}
// Every editable field inside a wrapper (editing hosts, inputs and textareas).
function richTextWrapperFields(element) {
  return Array.from(element.querySelectorAll('input,textarea,[contenteditable]') || []).filter(node => {
    const tag = String(node.tagName || '').toLowerCase()
    if (tag === 'input') return String(node.type || '').toLowerCase() !== 'hidden'
    return tag === 'textarea' || isEditingHost(node)
  })
}
// The editing host typing goes into: the element itself when it is an editing host, or the single
// editable field inside a role=textbox wrapper. A node inside an editor is not a target.
function richTextEditingHost(element) {
  if (element.isContentEditable === true) {
    if (!isEditingHost(element)) throw createFormMutationTargetUnusableError()
    return element
  }
  if (!isRichTextWrapper(element)) throw createFormMutationTargetUnusableError()
  const fields = richTextWrapperFields(element)
  if (fields.length > 1) {
    throw Object.assign(new Error('The target contains more than one editable field; target one of them by nodeId or selector. Nothing was typed'), { code: 'TYPING_TARGET_AMBIGUOUS' })
  }
  if (fields.length !== 1 || !isEditingHost(fields[0])) throw createFormMutationTargetUnusableError()
  return fields[0]
}
function richTextHostOrNull(element) {
  if (!isRichTextTypingTarget(element)) return null
  try { return richTextEditingHost(element) } catch (_error) { return null }
}
function richTextSensitive(element, host) {
  for (const node of [element, host]) {
    if (node && (localSensitiveControl(node) || hasSensitiveTextAncestor(node))) return true
  }
  return !!host && typeof host.querySelectorAll === 'function' && Array.from(host.querySelectorAll('*') || []).some(node =>
    isExplicitlySensitive(node) || String(node.type || '').toLowerCase() === 'password')
}
// Sensitivity of a typing target as a whole; for an undecidable wrapper every candidate counts.
function typingTargetSensitive(element) {
  if (!isRichTextTypingTarget(element)) return localSensitiveControl(element)
  const host = richTextHostOrNull(element)
  const candidates = host ? [host] : (isRichTextWrapper(element) ? richTextWrapperFields(element) : [])
  return richTextSensitive(element, null) || candidates.some(candidate => richTextSensitive(element, candidate))
}
function assertUsableRichTextTarget(element, options = {}) {
  assertDeadline(options)
  if (!isElementInstance(element) || typeof element.getAttribute !== 'function') throw createFormMutationTargetUnusableError()
  const host = richTextEditingHost(element)
  for (const node of new Set([element, host])) {
    if (!isInThisDocument(node) ||
        hasHiddenOrInertState(node) || isEffectivelyDisabledFormMutationTarget(node) ||
        hasFormMutationAriaTrue(node, 'aria-readonly')) {
      throw createFormMutationTargetUnusableError()
    }
  }
  if (host.isContentEditable !== true || !isEffectivelyVisibleElement(host) || richTextSensitive(element, host)) {
    throw createFormMutationTargetUnusableError()
  }
  return host
}
function readRichText(host) {
  const text = host.innerText
  return isString(text) ? text : String(host.textContent || '')
}
// Compare text the way an editor renders it: line endings, nbsp/zero-width fillers, runs of spaces
// and empty paragraphs (editors render paragraph gaps differently) do not count.
function canonicalRichText(value) {
  return String(value ?? '').replace(/\r\n?/g, '\n').replace(/[\u200b\ufeff]/g, '').replace(/\u00a0/g, ' ')
    .split('\n').map(line => line.replace(/[ \t]+/g, ' ').trim()).filter(Boolean).join('\n')
}
function focusInside(host) {
  const active = deepActiveElement()
  return !!active && (active === host || host.contains(active))
}
function currentSelection() {
  try { return typeof window !== 'undefined' && typeof window.getSelection === 'function' ? window.getSelection() : null } catch (_error) { return null }
}
function selectionInside(host) {
  const selection = currentSelection()
  if (!selection || selection.rangeCount !== 1) return false
  const range = selection.getRangeAt(0)
  return host.contains(range.startContainer) && host.contains(range.endContainer)
}
function placeRichTextSelection(host, replace) {
  const selection = currentSelection()
  if (!selection || typeof document.createRange !== 'function') return
  try {
    const range = document.createRange()
    range.selectNodeContents(host)
    if (!replace) range.collapse(false)
    selection.removeAllRanges()
    selection.addRange(range)
  } catch (_error) {
    // Checked by selectionInside(): no selection inside the host types nothing.
  }
}
// A macrotask that background tabs do not throttle (editors render on microtasks/MessageChannel).
function nextTask() {
  return new Promise(resolve => {
    if (typeof MessageChannel === 'function') {
      const channel = new MessageChannel()
      channel.port1.onmessage = () => { channel.port1.close(); resolve() }
      channel.port2.postMessage(0)
    } else setTimeout(resolve, 0)
  })
}
async function settleEditor() {
  await Promise.resolve()
  await nextTask()
  await nextTask()
}
async function waitForRichText(predicate, parameters, limitMs) {
  const started = Date.now()
  for (;;) {
    await settleEditor()
    if (predicate()) return true
    const deadlineAt = parameters?.deadlineAt
    const left = Number.isFinite(deadlineAt) ? deadlineAt - Date.now() - MIN_COMMAND_TIMEOUT_MS : Infinity
    if (Date.now() - started >= limitMs || left <= 30) return false
    await new Promise(resolve => setTimeout(resolve, Math.min(25, Math.max(1, left - 20))))
  }
}
function syntheticEdit(run) {
  sidecarSyntheticEdit++
  try { return run() } catch (_error) { return false } finally { sidecarSyntheticEdit-- }
}
function dispatchRichTextPaste(host, text) {
  if (typeof DataTransfer !== 'function' || typeof ClipboardEvent !== 'function') return false
  return syntheticEdit(() => {
    const data = new DataTransfer()
    data.setData('text/plain', text)
    const event = new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true, composed: true })
    if (!event.clipboardData) return false
    host.dispatchEvent(event)
    return event.defaultPrevented === true
  })
}
function richTextLines(text) {
  return text.split('\n')
}
function runRichTextEditSteps(text, ready, step) {
  if (!text) { ready(); return step('delete') }
  const lines = richTextLines(text)
  for (let index = 0; index < lines.length; index += 1) {
    if (index > 0) { ready(); if (!step('insertParagraph')) return false }
    if (lines[index]) { ready(); if (!step('insertText', lines[index])) return false }
  }
  return true
}
// Unattended (quarantine-read) commands stop between steps once the person uses the tab, with the
// same codes the message listener returns; nothing further is typed.
function assertTypingNotQuarantined(parameters) {
  if (parameters.__hermesQuarantineRead !== true || parameters.__hermesReadApproved === true) return
  const used = globalThis.sidecarUserUsed || navigator.userActivation?.hasBeenActive === true
  if (!used && navigator.userActivation?.hasBeenActive === false) return
  if (used) recordTrustedTabInput()
  throw Object.assign(new Error(used ? 'The user has used this agent tab; unattended content is quarantined.' : 'Tab activation cannot be verified.'),
    { code: used ? 'LOCAL_ACTION_USER_USED_TAB' : 'LOCAL_ACTION_TAB_UNVERIFIABLE' })
}
async function typeIntoRichText(element, parameters, { replace, action }) {
  const original = parameters.__hermesBoundParameters || parameters
  const text = (isString(parameters.text) ? parameters.text : '').replace(/\r\n?/g, '\n')
  const host = recheckTypingElement(element, original)
  // Until the first edit the bound query must still resolve to the bound element (R19). Once an
  // edit has been dispatched the editor's own content can change a content-derived accessible
  // name (X's composer is named by its placeholder text), so later checks pin the bound element,
  // its editing host, document, usability and sensitivity instead of re-running the query.
  let edited = false
  const guard = () => {
    assertDeadline(parameters)
    assertTypingNotQuarantined(original)
    if (!edited) {
      if (recheckTypingElement(element, original) !== host) throw typingTargetChanged()
      return
    }
    const binding = boundTypingCommands.get(original)
    if (binding && (binding.element !== element || !isConnectedTypingElement(element) || currentDocumentUrl() !== binding.url ||
        (!binding.sensitive && typingTargetSensitive(element)) || richTextHostOrNull(element) !== binding.host)) {
      throw typingTargetChanged()
    }
    if (assertUsableRichTextTarget(element, { ...parameters, __hermesBoundParameters: original }) !== host) throw typingTargetChanged()
  }
  const sensitiveBeforeTyping = hasSensitiveTextAncestor(host)
  const visual = parameters.visual === false ? null : applyVisualFeedbackForElement(element, parameters)
  guard()
  const before = readRichText(host)
  const expected = canonicalRichText(replace ? text : before + text)
  const landed = () => canonicalRichText(readRichText(host)) === expected
  let method = null
  if (text || replace) {
    host.focus({ preventScroll: true })
    guard()
    if (!focusInside(host)) throw editorRejected('The editor did not take focus; nothing was typed')
    placeRichTextSelection(host, replace)
    if (!selectionInside(host)) throw editorRejected('Could not place the cursor in the editor; nothing was typed')
    // Editors sync their own selection from selectionchange, which arrives on a later task.
    await settleEditor()
    const ready = () => {
      guard()
      if (!focusInside(host) || !selectionInside(host)) {
        throw editorRejected('The page moved focus or the cursor out of the editor; check the field before retrying')
      }
    }
    ready()
    const unchanged = () => readRichText(host) === before
    edited = true
    if (text && dispatchRichTextPaste(host, text)) {
      // The editor claimed the paste: it inserts through its model. Never type a second time.
      method = 'paste'
      if (!(await waitForRichText(landed, parameters, RICH_TEXT_PASTE_WAIT_MS))) throw editorRejected()
    } else {
      if (!unchanged()) throw editorRejected('The editor changed without accepting the text; check the field before retrying')
      ready()
      method = 'execCommand'
      const executed = runRichTextEditSteps(text, ready, (command, value) => syntheticEdit(() => document.execCommand(command, false, value) === true))
      if (!(executed && await waitForRichText(landed, parameters, RICH_TEXT_INPUT_WAIT_MS))) {
        if (!unchanged()) throw editorRejected('The editor changed the text differently than requested; check the field before retrying')
        ready()
        method = 'beforeinput'
        const types = { insertText: 'insertText', insertParagraph: 'insertParagraph', delete: 'deleteContentBackward' }
        runRichTextEditSteps(text, ready, (command, value) => syntheticEdit(() => {
          if (typeof InputEvent !== 'function') return false
          const event = new InputEvent('beforeinput', { inputType: types[command], data: value ?? null, bubbles: true, cancelable: true, composed: true })
          host.dispatchEvent(event)
          return true
        }))
        if (!(await waitForRichText(landed, parameters, RICH_TEXT_INPUT_WAIT_MS))) {
          throw unchanged() ? editorRejected() : editorRejected('The editor changed the text differently than requested; check the field before retrying')
        }
      }
    }
    guard()
  }
  return {
    action,
    ...(action === 'type' ? { selector: parameters.selector } : {}),
    inserted: text,
    value: readRichText(host),
    verified: true,
    method,
    ...(action === 'typeIntoField' ? { selection: readSelectionForElement(host) } : {}),
    element: { ...normalizeElement(element), ...(sensitiveBeforeTyping ? { sensitive: true } : {}) },
    ...(host !== element ? { editor: normalizeElementShallow(host) } : {}),
    visual
  }
}

function runTypeIntoField(parameters) {
  const element = typingElement(parameters)
  if (isRichTextTypingTarget(element)) return typeIntoRichText(element, parameters, { replace: !!parameters.clear || !!parameters.replace, action: 'typeIntoField' })
  assertUsableFormMutationTarget(element, parameters)
  const visual = parameters.visual === false ? null : applyVisualFeedbackForElement(element, parameters)
  const text = isString(parameters.text) ? parameters.text : ''
  const value = insertTextIntoEditable(element, text, {
    ...parameters,
    __hermesBoundParameters: parameters,
    clear: !!parameters.clear || !!parameters.replace,
    replace: !!parameters.replace,
    selectionStart: parameters.selectionStart,
    selectionEnd: parameters.selectionEnd,
    deadlineAt: parameters.deadlineAt
  })
  return {
    action: 'typeIntoField',
    inserted: text,
    value,
    selection: readSelectionForElement(element),
    element: normalizeElement(element),
    visual
  }
}

function runKeypress(parameters) {
  const element = findElement(parameters.selector)
  const rawKeys = parameters.keys || ''
  const keys = Array.isArray(rawKeys) ? rawKeys : [rawKeys]

  assertDeadline(parameters)
  element.focus()
  keys.forEach((key) => {
    if (!isString(key)) {
      throw new Error('keys must be string or string[]')
    }
    pressKey(element, key, parameters)
  })
  return {
    action: 'keypress',
    selector: parameters.selector,
    count: keys.length
  }
}

// F-21: this script runs in the extension's ISOLATED world, not the page. Evaluating agent code here
// would give it content-script privileges and let it rebind this script's own global functions and
// shared intrinsics (risk classifier, recheck, redaction), disarming later grant-covered actions in the
// frame. Agent JavaScript must run in the page's MAIN world from the worker
// (chrome.scripting.executeScript({ world: 'MAIN' })); here it is refused before any evaluation.
function runEvaluate(parameters) {
  if (!isString(parameters.expression)) {
    throw new Error('evaluate requires expression string')
  }
  throw Object.assign(new Error('chrome.evaluate never runs in the extension content-script world; it must run in the page main world'), { code: 'EVALUATE_WORLD_UNSUPPORTED' })
}

function readSelectionForElement(element) {
  const sensitive = isSensitiveSelection(element)
  if (element && (element.tagName?.toLowerCase() === 'input' || element.tagName?.toLowerCase() === 'textarea')) {
    const result = {
      type: 'field',
      start: element.selectionStart,
      end: element.selectionEnd,
      text: isString(element.value) ? element.value.slice(element.selectionStart, element.selectionEnd) : ''
    }
    if (sensitive) applySecretRedaction(result, 'text', result.text)
    return result
  }
  const selection = window.getSelection()
  const result = {
    type: 'document',
    text: selection ? selection.toString() : '',
    rangeCount: selection ? selection.rangeCount : 0
  }
  if (sensitive) applySecretRedaction(result, 'text', result.text)
  return result
}

function runSelectionGet(parameters) {
  const element = parameters.nodeId || parameters.selector ? resolveTarget(parameters) : deepActiveElement()
  return {
    action: 'selection.get',
    element: element ? normalizeElementShallow(element) : null,
    selection: readSelectionForElement(element)
  }
}

function runSelectionSet(parameters) {
  const element = resolveTarget(parameters)
  const start = Math.max(0, Number(parameters.start) || 0)
  const end = Math.max(start, Number(parameters.end ?? parameters.start) || start)
  assertDeadline(parameters)
  element.focus()
  if (typeof element.setSelectionRange === 'function') {
    assertDeadline(parameters)
    element.setSelectionRange(start, end)
    return {
      action: 'selection.set',
      changed: true,
      element: normalizeElementShallow(element),
      selection: readSelectionForElement(element)
    }
  }
  if (element.isContentEditable) {
    const range = document.createRange()
    const textNode = firstTextNode(element)
    if (!textNode) throw new Error('No text node available for contenteditable selection')
    assertDeadline(parameters)
    range.setStart(textNode, Math.min(start, textNode.textContent.length))
    assertDeadline(parameters)
    range.setEnd(textNode, Math.min(end, textNode.textContent.length))
    const selection = window.getSelection()
    assertDeadline(parameters)
    selection.removeAllRanges()
    assertDeadline(parameters)
    selection.addRange(range)
    return {
      action: 'selection.set',
      changed: true,
      element: normalizeElementShallow(element),
      selection: readSelectionForElement(element)
    }
  }
  throw new Error('Target does not support selection ranges')
}

function firstTextNode(element) {
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT)
  return walker.nextNode()
}

async function runClipboardReadText() {
  const text = await navigator.clipboard.readText()
  const result = {
    action: 'clipboard.readText',
    text,
    textLength: text.length
  }
  // Clipboard provenance is OS-global and unverifiable here (other tabs/frames,
  // prior copies, removed controls). Fail closed instead of guessing from focus.
  applySecretRedaction(result, 'text', text)
  return result
}

async function runClipboardWriteText(parameters) {
  const text = isString(parameters.text) ? parameters.text : ''
  assertDeadline(parameters)
  await navigator.clipboard.writeText(text)
  return {
    action: 'clipboard.writeText',
    textLength: text.length
  }
}

// B1: paste without an explicit string `text` reads the OS clipboard (same rule as the worker's policy).
function readsClipboardForPaste(parameters = {}) {
  return !isString(parameters.text)
}
// Last-moment check: a clipboard-reading paste needs a local approval bound to this document by the
// worker. A site grant or an automatic policy approval never covers it. Runs before the clipboard read
// and before any DOM change.
function assertClipboardReadApproved(parameters = {}) {
  if (!readsClipboardForPaste(parameters)) return
  if (parameters.__hermesSiteGrant === true || parameters.__hermesPolicyAuto === true ||
      typeof parameters.__hermesApprovedDocumentUrl !== 'string') {
    throw Object.assign(new Error('Pasting from the clipboard reads your clipboard; it needs your approval in the Sidecar panel and is never covered by a site grant'), { code: 'LOCAL_ACTION_NEEDS_APPROVAL' })
  }
}
const CLIPBOARD_PASTE_MARKERS = ['__hermesApprovedDocumentUrl', '__hermesPolicyAuto', '__hermesPolicyTool', '__hermesSiteGrant', '__hermesGrantDestination']
async function runClipboardPasteText(parameters, secretSink = null) {
  const fromClipboard = readsClipboardForPaste(parameters)
  assertClipboardReadApproved(parameters)
  const element = resolveTarget(parameters)
  assertDeadline(parameters)
  assertClipboardReadApproved(parameters)
  const text = fromClipboard ? await navigator.clipboard.readText() : parameters.text
  // Clipboard provenance: the pasted bytes are a secret for this response, wherever they surface.
  if (fromClipboard && isString(text) && text && secretSink) secretSink.add(text)
  assertDeadline(parameters)
  // The worker's approval markers travel with the target and text so every in-insertion recheck
  // classifies this same command.
  const options = { selector: parameters.selector, nodeId: parameters.nodeId, label: parameters.label, placeholder: parameters.placeholder,
    text: parameters.text, clear: !!parameters.clear, deadlineAt: parameters.deadlineAt }
  for (const key of CLIPBOARD_PASTE_MARKERS) if (Object.hasOwn(parameters, key)) options[key] = parameters[key]
  const value = insertTextIntoEditable(element, String(text ?? ''), options)
  return {
    action: 'clipboard.pasteText',
    // 'clipboard' results are redacted like sensitive fields (redaction-policy.js).
    source: fromClipboard ? 'clipboard' : 'argument',
    textLength: String(text ?? '').length,
    value,
    element: normalizeElement(element)
  }
}

function decodeFileData(fileSpec) {
  if (isString(fileSpec.base64)) {
    const binary = atob(fileSpec.base64)
    const bytes = new Uint8Array(binary.length)
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index)
    }
    return bytes
  }
  return new TextEncoder().encode(isString(fileSpec.text) ? fileSpec.text : '')
}

function runUploadFile(parameters) {
  const element = resolveTarget(parameters)
  if (element.tagName?.toLowerCase() !== 'input' || (element.type || '').toLowerCase() !== 'file') {
    throw new Error('uploadFile target must be an input[type=file]')
  }
  const fileSpecs = Array.isArray(parameters.files) ? parameters.files : [{
    name: parameters.fileName,
    type: parameters.mimeType,
    base64: parameters.fileBase64,
    text: parameters.text
  }]
  if (fileSpecs.length === 0) {
    throw new Error('uploadFile requires files')
  }
  const dataTransfer = new DataTransfer()
  for (const spec of fileSpecs) {
    if (!isNonEmptyString(spec.name)) {
      throw new Error('Each upload file requires name')
    }
    const file = new File([decodeFileData(spec)], spec.name, {
      type: spec.type || 'application/octet-stream'
    })
    dataTransfer.items.add(file)
  }
  assertDeadline(parameters)
  element.files = dataTransfer.files
  dispatchInputEvents(element, parameters)
  return {
    action: 'uploadFile',
    fileCount: element.files.length,
    files: Array.from(element.files).map((file) => ({
      name: file.name,
      type: file.type,
      size: file.size
    })),
    element: normalizeElement(element)
  }
}

function runSnapshot() {
  return snapshotRange(150000)
}

// Risk metadata is computed in this isolated world using the real target resolver.
// It never reads field values, page instructions or caller approval/risk claims.
function localSensitiveControl(element) {
  if (!element) return false
  const attr = name => readElementAttributeSafely(element, name)
  const type = String(element.type || '').toLowerCase()
  // Hidden-by-itself means redact, not password/payment. Generic CSRF fields
  // must not turn every routine button on an ordinary form into an approval.
  if (type === 'password' || (type !== 'hidden' && !element.hidden && attr('aria-hidden') !== 'true' && isInputValueSensitive(element))) return true
  return hasSensitiveAutocomplete(attr('autocomplete')) ||
    [element.name, element.id, attr('aria-label'), attr('placeholder'), attr('title'), ...readComputedSensitiveMetadata(element)].some(isSensitiveFieldName)
}
// Local risk classification. `sensitive` = password/payment/OTP target or sensitive-page submit, or an
// unclassifiable target, or a clipboard-reading paste (never covered by a site grant). `destination` =
// cross-origin HTTP(S) link/form origin (a grant must cover it). Non-HTTP(S) destinations count as
// sensitive. Sensitivity is decided independently of the destination (B2 / SC2-03): a sensitive-page
// submit stays sensitive even when it also names a (granted) cross-origin destination.
const LOCAL_RISK_TOOLS = ['chrome.type', 'chrome.typeIntoField', 'chrome.keypress', 'chrome.click', 'chrome.clickByText', 'chrome.clickAt']
const SENSITIVE_PAGE_CONTROLS = 'input,textarea,select,[contenteditable],[role=textbox]'
// Open shadow roots included; a password field inside a web component still makes a sensitive page.
function deepQueryAll(root, selector, depth = 0) {
  if (!root || typeof root.querySelectorAll !== 'function' || depth > 32) return []
  const found = Array.from(root.querySelectorAll(selector) || [])
  for (const host of Array.from(root.querySelectorAll('*') || [])) {
    if (host && host.shadowRoot) found.push(...deepQueryAll(host.shadowRoot, selector, depth + 1))
  }
  return found
}
// Which form elements may signal a password/payment/OTP page (R26, narrowed in R27 after the 0.2.1
// review F1). Only NON-SUBMIT buttons are exempt: X's link card adds <button type=button
// aria-label="Remove card preview">, a control, not a field. Submit buttons ("Pay with card",
// "Save card"), fieldsets/legends ("Card details"), objects, outputs and form-associated custom
// elements keep counting: on hosted-field checkouts the card inputs live in a cross-origin iframe and
// these are the top document's only signal.
const PAGE_SENSITIVITY_EXEMPT_INPUT_TYPES = Object.freeze(['button', 'reset', 'file'])
const PAGE_SENSITIVITY_EXEMPT_BUTTON_TYPES = Object.freeze(['button', 'reset'])
function isPageSensitivityField(element) {
  if (!element) return false
  const tag = String(element.tagName || '').toLowerCase()
  const type = String(element.type || readElementAttributeSafely(element, 'type') || '').toLowerCase()
  if (tag === 'input') return !PAGE_SENSITIVITY_EXEMPT_INPUT_TYPES.includes(type)
  if (tag === 'button') return !PAGE_SENSITIVITY_EXEMPT_BUTTON_TYPES.includes(type)
  return true
}
function pageSensitivitySignal(control) {
  if (!isPageSensitivityField(control)) return false
  if (localSensitiveControl(control) || isSensitiveFieldName(readRawHtmlName(control))) return true
  if (String(control.tagName || '').toLowerCase() !== 'fieldset') return false
  try {
    const legend = Array.from(control.children || []).find(child => String(child.tagName || '').toLowerCase() === 'legend')
    return !!legend && isSensitiveFieldName(String(legend.textContent || '').slice(0, 200))
  } catch { return true }
}
// R27 (review F1): hosted payment fields. A payment-provider iframe inside the form, or a visible one
// anywhere on the page, makes the page sensitive. Hidden helper frames outside forms (Stripe.js loads
// an aria-hidden controller frame on every page that includes it) do not.
const PAYMENT_FRAME_HOSTS = Object.freeze(['stripe.com', 'stripe.network', 'adyen.com', 'adyenpayments.com',
  'braintreegateway.com', 'braintree-api.com', 'braintreepayments.com', 'paypal.com', 'paypalobjects.com',
  'checkout.com', 'squareup.com', 'squarecdn.com', 'recurly.com', 'chargebee.com', 'authorize.net',
  'worldpay.com', 'cybersource.com', 'mollie.com', 'klarna.com', 'affirm.com', 'spreedly.com', 'paddle.com',
  'verygoodvault.com', 'vgs.io', 'pay.google.com', 'payments.amazon.com', 'razorpay.com', 'globalpayments.com',
  'paysafe.com', 'nuvei.com', 'bluesnap.com', 'payfast.co.za', 'mercadopago.com', 'shopifycs.com', 'shopify.com'])
const PAYMENT_FRAME_WORDS = /card|payment|cvc|cvv|checkout|iban|billing/i
function isPaymentFrame(frame) {
  const attr = name => readElementAttributeSafely(frame, name)
  const labels = [attr('title'), attr('name'), attr('aria-label'), attr('id')].filter(value => typeof value === 'string')
  if (labels.some(value => PAYMENT_FRAME_WORDS.test(value.slice(0, 200)))) return true
  const src = attr('src')
  if (typeof src !== 'string' || !src) return false
  let host
  try { host = new URL(src, location.href).hostname.toLowerCase() } catch { return false }
  return PAYMENT_FRAME_HOSTS.some(known => host === known || host.endsWith('.' + known))
}
function isHiddenFrame(frame) {
  if (frame.hidden === true || readElementAttributeSafely(frame, 'aria-hidden') === 'true' || readElementAttributeSafely(frame, 'hidden') !== null) return true
  try {
    const style = typeof getComputedStyle === 'function' ? getComputedStyle(frame) : window.getComputedStyle?.(frame)
    return !!style && (style.display === 'none' || style.visibility === 'hidden')
  } catch { return false }
}
function hasPaymentFrame(form) {
  const frames = deepQueryAll(typeof document === 'undefined' ? null : document, 'iframe')
  const inForm = frame => !!form && typeof form.contains === 'function' && form.contains(frame)
  return frames.some(frame => isPaymentFrame(frame) && (inForm(frame) || !isHiddenFrame(frame)))
}
function hasSensitivePageControls(form) {
  const controls = deepQueryAll(typeof document === 'undefined' ? null : document, SENSITIVE_PAGE_CONTROLS)
  if (form && form.elements) controls.push(...Array.from(form.elements))
  return controls.some(pageSensitivitySignal) || hasPaymentFrame(form)
}
function isSubmitControl(node) {
  if (!node) return false
  const tag = String(node.tagName || '').toLowerCase()
  const type = String(node.type || readElementAttributeSafely(node, 'type') || '').toLowerCase()
  return (tag === 'button' && !['button', 'reset'].includes(type)) || (tag === 'input' && ['submit', 'image'].includes(type))
}
function isSubmitKey(key) {
  const text = String(key ?? '')
  return /enter|return|space/i.test(text) || [' ', '\n', '\r'].includes(text)
}
function localContentRiskDetail(commandId, parameters = {}) {
  const detail = (risky, sensitive = false, destination = null, extra = {}) => ({ risky, sensitive, destination, ...extra })
  if (commandId === 'chrome.clipboard.pasteText') {
    // Clipboard read: decided from the arguments alone, before any DOM access.
    if (readsClipboardForPaste(parameters)) return detail(true, true, null, { clipboardRead: true })
    const element = resolveTarget(parameters) || deepActiveElement()
    return element && !localSensitiveControl(element) ? detail(true) : detail(true, true)
  }
  if (!LOCAL_RISK_TOOLS.includes(commandId)) return detail(false)
  let element
  if (commandId === 'chrome.clickAt') {
    element = document.elementFromPoint(Number(parameters.x ?? parameters.coords?.x), Number(parameters.y ?? parameters.coords?.y))
    element = closestClickable(element) || element
  } else if (commandId === 'chrome.keypress') {
    element = findElement(parameters.selector)
  } else element = commandId === 'chrome.type' || commandId === 'chrome.typeIntoField'
    ? typingRiskElement(parameters)
    : resolveTarget(commandId === 'chrome.clickByText' ? { ...parameters, text: parameters.text || parameters.name || parameters.label } : parameters)
  if (!element) return detail(true, true)
  if (commandId.startsWith('chrome.type') || commandId === 'chrome.keypress') {
    if (commandId.startsWith('chrome.type') ? typingTargetSensitive(element) : localSensitiveControl(element)) return detail(true, true)
    if (commandId.startsWith('chrome.type')) return detail(false)
  }
  let sensitive = false
  const destinations = new Set()
  const pageOrigin = new URL(location.href).origin
  const consider = raw => {
    try {
      const url = new URL(raw, location.href)
      if (!['http:', 'https:'].includes(url.protocol)) sensitive = true
      else if (url.origin !== pageOrigin) destinations.add(url.origin)
    } catch { sensitive = true }
  }
  const anchor = element.closest?.('a[href]')
  if (anchor) consider(anchor.href || anchor.getAttribute('href'))
  const submitter = element.closest?.('button,input[type=submit],input[type=image]') || element
  const form = submitter.form || element.closest?.('form') || null
  const keys = Array.isArray(parameters.keys) ? parameters.keys : [parameters.keys || parameters.key]
  const submitKey = keys.some(isSubmitKey)
  const isSubmit = !!form && (commandId === 'chrome.keypress' ? submitKey : isSubmitControl(submitter))
  if (isSubmit) {
    const formAction = readElementAttributeSafely(form, 'action') || location.href
    const ownAction = isSubmitControl(submitter) ? readElementAttributeSafely(submitter, 'formaction') : null
    consider(ownAction || formAction)
    if (commandId === 'chrome.keypress' && !isSubmitControl(submitter)) {
      // Implicit submission (Enter in a field) uses the form's default button: consider every submitter.
      consider(formAction)
      for (const control of Array.from(form.elements || [])) {
        const action = isSubmitControl(control) ? readElementAttributeSafely(control, 'formaction') : null
        if (action) consider(action)
      }
    }
  }
  // Independent of any destination: on a password/payment/OTP page, submits and button-like targets ask.
  if (hasSensitivePageControls(form)) {
    if (commandId === 'chrome.keypress') {
      if (submitKey) sensitive = true
    } else {
      // Ordinary links/field focus clicks remain prompt-free.
      const button = element.closest?.('button,input[type=submit],input[type=image],[role=button],[onclick]') || element
      const tag = String(button.tagName || '').toLowerCase()
      if (isSubmit || tag === 'button' || ['submit', 'image'].includes(String(button.type || '').toLowerCase()) ||
          button.getAttribute?.('role') === 'button' || button.getAttribute?.('onclick') != null) sensitive = true
    }
  }
  // Two different cross-origin destinations cannot be bound to one approval.
  if (destinations.size > 1) sensitive = true
  const destination = destinations.size === 1 ? [...destinations][0] : null
  // All candidates are kept for the data-flow guard when they are ambiguous.
  const extra = destinations.size > 1 ? { destinations: [...destinations].sort() } : {}
  if (sensitive) return detail(true, true, destination, extra)
  if (destination) return detail(true, false, destination, extra)
  return detail(false)
}
function localContentRisk(commandId, parameters = {}) {
  return LOCAL_RISK_TOOLS.includes(commandId) && localContentRiskDetail(commandId, parameters).risky
}
// Site-grant approvals recheck before effects: still no sensitive target, same approved destination.
function assertSiteGrantRisk(commandId, parameters = {}) {
  const current = localContentRiskDetail(commandId, parameters)
  if (!current.risky) return
  const approved = typeof parameters.__hermesGrantDestination === 'string' ? parameters.__hermesGrantDestination : null
  if (current.sensitive || current.destination !== approved) {
    throw Object.assign(new Error('Target became risky; request fresh local approval'), { code: 'LOCAL_ACTION_RISK_CHANGED' })
  }
}
function assertLocalPolicyRisk(commandId, parameters = {}) {
  if (parameters.__hermesPolicyAuto === true && localContentRisk(commandId, parameters)) {
    throw Object.assign(new Error('Target became risky; request fresh local approval'), { code: 'LOCAL_ACTION_RISK_CHANGED' })
  }
}
// ---- 0.4.0 Mail Lane: adapter operations (src/adapters/*.js, loaded before this script) ----------------------
// The worker sends a mail command only after its access checks (grant, lane, account binding, model endpoints) and
// adds the grant's expected account as __hermesExpectAccount. The account is checked again here, in the isolated
// world, right before the operation; it never leaves this script (only match/mismatch/unknown does).
const MAIL_OPS = Object.freeze({
  'chrome.mail.list': 'list', 'chrome.mail.search': 'search', 'chrome.mail.open': 'open', 'chrome.mail.draftNew': 'draftNew',
  'chrome.mail.draftReply': 'draftReply', 'chrome.mail.draftUpdate': 'draftUpdate', 'chrome.mail.draftSave': 'draftSave',
  'chrome.mail.draftReadback': 'draftReadback', 'chrome.mail.draftAttach': 'draftAttach'
})
const MAIL_TOOLS = ['chrome.mail.ready', ...Object.keys(MAIL_OPS)]
const mailDrafts = new Map()
const mailError = (code, message) => Object.assign(new Error(message), { code })
function mailRegistry() { return globalThis.SidecarMailAdapters || null }
function mailAdapter() {
  try { return mailRegistry()?.forUrl(currentDocumentUrl()) || null } catch (_error) { return null }
}
function mailAccountState(adapter, expected) {
  if (!isNonEmptyString(expected)) return 'not_configured'
  if (!adapter) return 'unknown'
  try { return adapter.accountProbe(document, expected) } catch (_error) { return 'unknown' }
}
function assertMailAccount(adapter, parameters) {
  const state = mailAccountState(adapter, parameters.__hermesExpectAccount)
  if (state === 'mismatch') throw mailError('ACCOUNT_MISMATCH', 'The signed-in account is not the one this grant expects; nothing was read')
  if (state === 'unknown') throw mailError('ACCOUNT_UNKNOWN', 'Sidecar could not confirm the signed-in account; nothing was read')
}
function mailClick(element) {
  if (!element || typeof element.dispatchEvent !== 'function') throw mailError('MAIL_OP_FAILED', 'A mail control was missing')
  const rect = element.getBoundingClientRect?.() || { left: 0, top: 0, width: 0, height: 0 }
  const options = { bubbles: true, cancelable: true, composed: true, view: window, button: 0, buttons: 1, clientX: rect.left + rect.width / 2, clientY: rect.top + rect.height / 2 }
  for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup']) element.dispatchEvent(new (type.startsWith('pointer') ? PointerEvent : MouseEvent)(type, options))
  element.dispatchEvent(new MouseEvent('click', { ...options, detail: 1 }))
}
function mailSetInput(element, text) {
  syntheticEdit(() => {
    if (typeof element.focus === 'function') element.focus()
    let setter = null
    try { for (let proto = Object.getPrototypeOf(element); proto && !setter; proto = Object.getPrototypeOf(proto)) setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set || null } catch (_error) { setter = null }
    if (setter) setter.call(element, text); else element.value = text
    element.dispatchEvent(new Event('input', { bubbles: true, composed: true }))
    element.dispatchEvent(new Event('change', { bubbles: true }))
    return true
  })
}
function mailQuoteBlock(host, quoteSelector) {
  let quote = null
  try { quote = quoteSelector ? host.querySelector(quoteSelector) : null } catch (_error) { quote = null }
  if (!quote) return null
  let top = quote
  while (top.parentNode && top.parentNode !== host) top = top.parentNode
  return top.parentNode === host ? top : null
}
const canonicalMailText = value => String(value || '').replace(/\r\n?/g, '\n').replace(/[ \t\u00a0]+\n/g, '\n').replace(/\n+$/, '').replace(/^\n+/, '')
function mailEditableText(host, { quoteSelector } = {}) {
  const quote = mailQuoteBlock(host, quoteSelector)
  const parts = []
  for (const child of [...host.childNodes]) {
    if (child === quote) break
    parts.push(child.nodeType === 3 ? child.data : (child.tagName === 'BR' ? '\n' : `${child.innerText ?? child.textContent ?? ''}\n`))
  }
  return canonicalMailText(parts.join(''))
}
// Replaces the agent-written part of a compose body (everything before quoted history) with plain-text lines, then
// reads it back. DOM-based editors (OWA's) keep the DOM as their model. PROVISIONAL until a Phase 0 capture.
async function mailSetEditable(host, text, { quoteSelector, prepend } = {}) {
  const quote = prepend ? mailQuoteBlock(host, quoteSelector) : null
  const wanted = canonicalMailText(text)
  syntheticEdit(() => {
    if (typeof host.focus === 'function') host.focus()
    for (const child of [...host.childNodes]) { if (child === quote) break; host.removeChild(child) }
    if (!prepend) for (const child of [...host.childNodes]) host.removeChild(child)
    const lines = wanted.split('\n')
    for (const line of lines) {
      const block = document.createElement ? document.createElement('div') : null
      if (!block) return false
      if (line) block.appendChild(document.createTextNode(line)); else block.appendChild(document.createElement('br'))
      host.insertBefore(block, quote && quote.parentNode === host ? quote : null)
    }
    host.dispatchEvent(new (typeof InputEvent === 'function' ? InputEvent : Event)('input', { bubbles: true, inputType: 'insertText' }))
    return true
  })
  await settleEditor()
  return mailEditableText(host, { quoteSelector }) === wanted   // text before the kept block (quote or signature) only
}
function mailSetRecipients(element, text) {
  if (isString(element.value) || ['INPUT', 'TEXTAREA'].includes(element.tagName)) { mailSetInput(element, text); return }
  syntheticEdit(() => {
    element.textContent = text
    element.dispatchEvent(new (typeof InputEvent === 'function' ? InputEvent : Event)('input', { bubbles: true, inputType: 'insertText' }))
    return true
  })
}
function mailSubmitSearch(element) {
  for (const type of ['keydown', 'keypress', 'keyup']) element.dispatchEvent(new KeyboardEvent(type, { key: 'Enter', code: 'Enter', bubbles: true, cancelable: true, composed: true }))
}
async function mailWait(predicate, limitMs, parameters) {
  const started = Date.now()
  for (;;) {
    let done = false
    try { done = predicate() === true } catch (_error) { done = false }
    if (done) return true
    assertApprovedUrl(parameters)   // a route the operation did not cause ends it at once
    const left = Number.isFinite(parameters?.deadlineAt) ? parameters.deadlineAt - Date.now() - MIN_COMMAND_TIMEOUT_MS : Infinity
    if (Date.now() - started >= limitMs || left <= 30) return false
    await new Promise(resolve => setTimeout(resolve, Math.min(50, Math.max(1, left - 20))))
  }
}
async function mailSha256(text) {
  const bytes = new TextEncoder().encode(String(text))
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('')
}
function newMailDraftId() {
  const bytes = new Uint8Array(12)
  crypto.getRandomValues(bytes)
  return 'd-' + [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('')
}
// From the operation's first own click or search submit on, routes of the same mail app are part of the operation.
function armMailRoute(parameters) {
  const state = mailRouteStates.get(parameters)
  if (state) state.armed = true
}
function mailContext(op, parameters, diagnostic) {
  return Object.freeze({
    doc: document, view: window, drafts: mailDrafts, newDraftId: newMailDraftId, sha256: mailSha256, editableText: mailEditableText,
    stage: (stage, extra = {}) => { if (diagnostic) Object.assign(diagnostic, { stage }, extra) },
    click: element => { assertDeadline(parameters); assertApprovedUrl(parameters); if (op === 'draftAttach') assertMailAccount(mailAdapter(), parameters); armMailRoute(parameters); mailClick(element) },
    setFile: element => {
      if (op !== 'draftAttach' || element?.tagName !== 'INPUT' || String(element.type || element.getAttribute('type')).toLowerCase() !== 'file') throw mailError('MAIL_OP_FAILED', 'Missing draft file input')
      assertDeadline(parameters); assertApprovedUrl(parameters); assertMailAccount(mailAdapter(), parameters)
      const transfer = new DataTransfer()
      transfer.items.add(new File([decodeFileData({ base64: parameters.fileBase64 })], parameters.fileName, { type: parameters.mimeType }))
      element.files = transfer.files
      syntheticEdit(() => { element.dispatchEvent(new Event('input', { bubbles: true })); element.dispatchEvent(new Event('change', { bubbles: true })); return true })
    },
    setInput: (element, text) => { assertDeadline(parameters); mailSetInput(element, text) },
    setRecipients: (element, text) => { assertDeadline(parameters); mailSetRecipients(element, text) },
    setEditable: (host, text, options) => { assertDeadline(parameters); return mailSetEditable(host, text, options) },
    // Key events only ever go to the search box, and only for search (draft operations send no keys at all).
    submitSearch: element => { if (op !== 'search') throw mailError('MAIL_OP_FAILED', 'Keys are sent only to the search box'); assertDeadline(parameters); armMailRoute(parameters); mailSubmitSearch(element) },
    wait: (predicate, limitMs) => mailWait(predicate, limitMs, parameters)
  })
}
async function runMail(commandId, parameters) {
  const adapter = mailAdapter()
  const probe = () => (adapter ? (() => { try { return adapter.versionProbe(document) } catch (_error) { return null } })() : null)
  let version = probe()
  if (adapter && typeof adapter.sameApp === 'function' && typeof parameters.__hermesApprovedDocumentUrl === 'string') {
    mailRouteStates.set(parameters, { adapter, approved: parameters.__hermesApprovedDocumentUrl, armed: false })
  }
  // 0.4.2: a freshly opened mail tab may not have rendered the app yet; chrome_mail_ready waits for it (bounded).
  if (commandId === 'chrome.mail.ready' && adapter && !version && typeof adapter.pageLoading === 'function' && (() => { try { return adapter.pageLoading(document) } catch (_error) { return false } })()) {
    await mailWait(() => !!probe(), Number.isFinite(adapter.appWaitMs) ? adapter.appWaitMs : 10000, parameters)
    version = probe()
  }
  if (commandId === 'chrome.mail.ready') {
    let account = mailAccountState(adapter, parameters.__hermesExpectAccount)
    // 0.4.1: an account control that loads only when opened (OWA) is opened, read and closed once, here only; every
    // other tool reads it without clicking. Still only match/mismatch/unknown leaves the adapter.
    if (account === 'unknown' && version && typeof adapter.accountProbeOpen === 'function') {
      try { account = await adapter.accountProbeOpen(mailContext('ready', parameters), parameters.__hermesExpectAccount) } catch (_error) { account = 'unknown' }
      if (!['match', 'mismatch'].includes(account)) account = 'unknown'
    }
    const reason = !adapter ? 'adapter_not_available' : !version ? 'adapter_version_unknown' : account === 'mismatch' ? 'account_mismatch' : account === 'unknown' ? 'account_unknown' : null
    return { ready: reason === null, ...(reason ? { reason } : {}), adapter: adapter?.id ?? null, adapterVersion: version, provisional: adapter?.provisional === true,
      ...(Array.isArray(adapter?.provisionalFields) ? { provisionalFields: [...adapter.provisionalFields] } : {}), signedIn: account }
  }
  if (!adapter) throw mailError('MAIL_ADAPTER_NOT_AVAILABLE', 'No mail adapter serves this page')
  if (!version) throw mailError('MAIL_ADAPTER_VERSION_UNKNOWN', 'This mail page does not match a known build of the adapter')
  assertMailAccount(adapter, parameters)
  const op = MAIL_OPS[commandId]
  const diagnostic = { stage: 'unknown' }
  try {
    const result = await adapter.ops[op](mailContext(op, parameters, diagnostic), parameters)
    assertMailAccount(adapter, parameters)
    assertDeadline(parameters)
    return { adapter: adapter.id, ...result }
  } catch (error) {
    // Stage names are extension constants, never selectors, text, URLs or exception messages.
    if (!error.code || error.code === 'DEADLINE_EXCEEDED') error.code = 'MAIL_OP_FAILED'
    Object.assign(error, diagnostic, { pageVisible: document.visibilityState === 'visible' })
    throw error
  }
}
// The lane's navigation exception (worker R31 lanes): a plain chrome.click is allowed on a draft/read lane origin
// only when its bound target is an adapter navigation target. Rechecked here right before dispatch.
function laneNavigationTarget(element) {
  const adapter = mailAdapter()
  try { return !!adapter && !!adapter.versionProbe(document) && adapter.isNavTarget(document, element) === true } catch (_error) { return false }
}
function assertLaneNavigation(element, parameters) {
  if (parameters.__hermesLaneNavOnly === true && !laneNavigationTarget(element)) {
    throw mailError('LOCAL_ACTION_LANE_REFUSED', 'Generic clicks are off on this site for this profile except plain folder and message-list navigation')
  }
}

function handleCommand(message, secretSink = null) {
  const commandId = message.commandId
  const parameters = message.parameters || {}
  if (commandId === 'chrome.clipboard.pasteText') assertClipboardReadApproved(parameters)
  assertDeadline(parameters)
  assertLocalPolicyRisk(commandId, parameters)
  if (MAIL_TOOLS.includes(commandId)) {
    return runMail(commandId, parameters)
  }
  if (commandId === 'chrome.dom.snapshot') {
    return runSnapshot(parameters)
  }
  if (commandId === 'chrome.accessibility.snapshot') {
    return buildAccessibilitySnapshot(parameters)
  }
  if (commandId === 'chrome.findElement') {
    return runFindElement(parameters)
  }
  if (commandId === 'chrome.waitForSelector') {
    return waitForSelector(parameters.selector, parameters.timeoutMs)
  }
  if (commandId === 'chrome.click') {
    return runClick(parameters)
  }
  if (commandId === 'chrome.clickByText') {
    return runClickByText(parameters)
  }
  if (commandId === 'chrome.clickAt') {
    return runClickAt(parameters)
  }
  if (commandId === 'chrome.type') {
    return runType(parameters)
  }
  if (commandId === 'chrome.typeIntoField') {
    return runTypeIntoField(parameters)
  }
  if (commandId === 'chrome.keypress') {
    return runKeypress(parameters)
  }
  if (commandId === 'chrome.selection.get') {
    return runSelectionGet(parameters)
  }
  if (commandId === 'chrome.selection.set') {
    return runSelectionSet(parameters)
  }
  if (commandId === 'chrome.clipboard.readText') {
    return runClipboardReadText(parameters)
  }
  if (commandId === 'chrome.clipboard.writeText') {
    return runClipboardWriteText(parameters)
  }
  if (commandId === 'chrome.clipboard.pasteText') {
    return runClipboardPasteText(parameters, secretSink)
  }
  if (commandId === 'chrome.uploadFile') {
    return runUploadFile(parameters)
  }
  if (commandId === 'chrome.visual.cursor.move') {
    return runVisualCursorMove(parameters)
  }
  if (commandId === 'chrome.visual.highlightElement') {
    return runVisualHighlightElement(parameters)
  }
  if (commandId === 'chrome.visual.highlightRect') {
    return runVisualHighlightRect(parameters)
  }
  if (commandId === 'chrome.visual.clear') {
    return clearVisuals(parameters)
  }
  if (commandId === 'chrome.evaluate') {
    return runEvaluate(parameters)
  }
  throw new Error(`Unsupported content script command ${commandId}`)
}

// B3 data-flow metadata for the worker. The origin of the document this content script runs in
// (frame-accurate; about:blank/srcdoc frames report their inherited origin, opaque origins 'null').
function documentOrigin() {
  try { if (typeof self !== 'undefined' && isString(self.origin)) return self.origin } catch (_error) {}
  try {
    const href = typeof location !== 'undefined' ? location.href : (typeof window !== 'undefined' ? window.location?.href : null)
    if (isString(href)) return new URL(href).origin
  } catch (_error) {}
  return 'null'
}
// Mirror of the worker's single classification table (extension/src/tool-classes.mjs, SECURITY-DECISIONS-R2
// G1; a test keeps them equal). The worker decides; this is metadata only.
// Tools whose result discloses page content (B3 read side): every content tool that returns element text.
const CONTENT_READ_TOOLS = ['chrome.dom.snapshot', 'chrome.accessibility.snapshot', 'chrome.findElement', 'chrome.waitForSelector', 'chrome.selection.get',
  'chrome.selection.set', ...LOCAL_RISK_TOOLS, 'chrome.uploadFile', 'chrome.clipboard.pasteText', 'chrome.visual.highlightElement', ...MAIL_TOOLS]
// Tools the page can observe (B3 write side): any action on this document, overlays included. R3 E1: with
// their default arguments; findElement draws, scrolls and highlights unless `visual:false`.
const CONTENT_WRITE_TOOLS = [...LOCAL_RISK_TOOLS, 'chrome.clipboard.pasteText', 'chrome.selection.set', 'chrome.uploadFile',
  'chrome.visual.highlightElement', 'chrome.visual.highlightRect', 'chrome.visual.cursor.move', 'chrome.visual.clear', 'chrome.findElement', ...MAIL_TOOLS.filter(tool => !['chrome.mail.ready', 'chrome.mail.draftReadback'].includes(tool))]
function flowMetadata(commandId, parameters = {}) {
  return { origin: documentOrigin(), contentRead: CONTENT_READ_TOOLS.includes(commandId),
    contentWrite: CONTENT_WRITE_TOOLS.includes(commandId) && !(commandId === 'chrome.findElement' && parameters.visual === false) }
}
function flowTargets(origin, detail) {
  const targets = new Set([origin])
  if (isString(detail.destination)) targets.add(detail.destination)
  for (const value of Array.isArray(detail.destinations) ? detail.destinations : []) if (isString(value)) targets.add(value)
  return [...targets].sort()
}

// Isolated-world, per-document source of truth; page JS cannot clear this flag.
// Probes share this world, so worker death before the first storage commit is safe
// for this same document even when Chrome's sticky activation remains false.
globalThis.sidecarUserUsed ||= false
let tabUsePersistence = Promise.resolve()
let tabUsePending = false, tabUseAcknowledged = false, activeSidecarCommands = 0
let tabUseRetry = null, tabUseBackoff = 100
function retryTabUse() {
  if (tabUseAcknowledged || tabUseRetry) return
  tabUseRetry = setTimeout(() => { tabUseRetry = null; recordTrustedTabInput() }, tabUseBackoff)
  tabUseRetry?.unref?.() // Node fixtures must not be kept alive by a document retry.
  tabUseBackoff = Math.min(5000, tabUseBackoff * 2)
}
function recordTrustedTabInput() {
  globalThis.sidecarUserUsed = true // Synchronous, before messaging or any await.
  if (tabUsePending || tabUseAcknowledged) return tabUsePersistence
  tabUsePending = true
  tabUsePersistence = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Cannot persist tab quarantine')), 1000)
    timer?.unref?.()
    try { chrome.runtime.sendMessage({ type: 'sidecar:tab-user-used' }, reply => {
      clearTimeout(timer)
      if (chrome.runtime.lastError || reply?.ok !== true) reject(new Error('Cannot persist tab quarantine'))
      else resolve()
    }) } catch (error) { clearTimeout(timer); reject(error) }
  })
  tabUsePersistence.then(() => {
    tabUseAcknowledged = true; tabUsePending = false
    clearTimeout(tabUseRetry); tabUseRetry = null
  }, () => { tabUsePending = false; retryTabUse() })
  return tabUsePersistence
}
if (typeof document !== 'undefined' && document.addEventListener) {
  for (const type of ['keydown', 'beforeinput', 'input', 'change', 'pointerdown', 'mousedown', 'touchstart', 'paste', 'drop', 'compositionstart', 'compositionupdate', 'compositionend']) {
    document.addEventListener(type, event => {
      // Browser-generated checkbox/radio input is trusted even for element.click().
      // Physical key/pointer/beforeinput events remain guarded during our command.
      // R23: events fired synchronously inside our own execCommand/paste dispatch (sidecarSyntheticEdit)
      // are caused by that call, not by the user: no user event can run inside a synchronous call.
      if (event.isTrusted && sidecarSyntheticEdit === 0 && !(activeSidecarCommands && (type === 'input' || type === 'change'))) recordTrustedTabInput()
    }, { capture: true, passive: true })
  }
}
if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage && typeof chrome.runtime.onMessage.addListener === 'function') {
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === 'sidecar:worker-reconnected') {
      if (globalThis.sidecarUserUsed && !tabUseAcknowledged) {
        tabUsePending = false
        recordTrustedTabInput()
      }
      sendResponse({ ok: true }); return
    }
    if (message?.type === 'hermes-local-bind') {
      // R19: the worker sends this only after the lookup was authorized as a content read (and
      // recorded). No focus, events, values or visual effects; the answer is a fixed bit.
      if (message.quarantineRead === true && message.readApproved !== true && (globalThis.sidecarUserUsed || navigator.userActivation?.hasBeenActive !== false)) {
        const used = globalThis.sidecarUserUsed || navigator.userActivation?.hasBeenActive === true
        if (used) recordTrustedTabInput()
        sendResponse({ success: false, error: { code: used ? 'LOCAL_ACTION_USER_USED_TAB' : 'LOCAL_ACTION_TAB_UNVERIFIABLE', message: used ? 'The user has used this agent tab; unattended content is quarantined.' : 'Tab activation cannot be verified.' } })
        return
      }
      try {
        bindTypingTarget(message.bindingId, message.commandId, message.parameters || {})
        sendResponse({ success: true, result: { bound: true } })
      } catch (error) {
        sendResponse({ success: false, error: { code: error?.code === 'LOCAL_ACTION_TARGET_NOT_FOUND' ? error.code : 'LOCAL_ACTION_TARGET_NOT_FOUND', message: 'No matching typing target on this page; nothing was typed' } })
      }
      return
    }
    // 0.4.0 Mail Lane: fixed-shape metadata only (never page text). The worker asks these after its own access checks.
    if (message?.type === 'hermes-local-lane') {
      let inNavRegion = false, targetNotFound = false
      try { inNavRegion = laneNavigationTarget(resolveTarget(message.parameters || {})) } catch (error) { targetNotFound = error?.code === 'LOCAL_ACTION_TARGET_NOT_FOUND' }
      sendResponse({ success: true, result: { inNavRegion, ...(targetNotFound ? { targetNotFound: true } : {}) } })
      return
    }
    if (message?.type === 'hermes-local-account') {
      const adapter = mailAdapter()
      let adapterVersion = null
      try { adapterVersion = adapter ? adapter.versionProbe(document) || null : null } catch (_error) { adapterVersion = null }
      sendResponse({ success: true, result: { adapter: adapter?.id ?? null, adapterVersion, account: mailAccountState(adapter, message.expectAccount) } })
      return
    }
    if (message?.type === 'hermes-local-risk') {
      // Chrome extension messaging, not DOM/page events. Metadata only; never field values.
      const origin = documentOrigin()
      const clipboardRead = message.commandId === 'chrome.clipboard.pasteText' && readsClipboardForPaste(message.parameters || {})
      try {
        const detail = localContentRiskDetail(message.commandId, message.parameters || {})
        const risky = LOCAL_RISK_TOOLS.includes(message.commandId) ? detail.risky : true
        sendResponse({ success: true, result: { risky, sensitive: detail.sensitive, destination: detail.destination, clipboardRead, documentOrigin: origin, flowTargets: flowTargets(origin, detail) } })
      } catch (error) {
        // R28: a click whose target resolves to nothing stays unclassifiable (never grant-coverable), but says
        // so, so the worker can answer target_not_found instead of an approval that could never click anything.
        const targetNotFound = ['chrome.click', 'chrome.clickByText'].includes(message.commandId) && error?.code === 'LOCAL_ACTION_TARGET_NOT_FOUND'
        sendResponse({ success: true, result: { risky: true, sensitive: true, destination: null, clipboardRead, documentOrigin: origin, flowTargets: [origin], ...(targetNotFound ? { targetNotFound: true } : {}) } })
      }
      return
    }
    if (!message || message.type !== 'hermes-command') {
      return
    }

    const readQuarantined = () => message.parameters?.__hermesQuarantineRead === true && message.parameters?.__hermesReadApproved !== true && (globalThis.sidecarUserUsed || navigator.userActivation?.hasBeenActive !== false)
    const quarantineMarker = () => {
      const used = globalThis.sidecarUserUsed || navigator.userActivation?.hasBeenActive === true
      if (used) recordTrustedTabInput()
      sendResponse({ success: false, error: { code: used ? 'LOCAL_ACTION_USER_USED_TAB' : 'LOCAL_ACTION_TAB_UNVERIFIABLE', message: used ? 'The user has used this agent tab; unattended content is quarantined.' : 'Tab activation cannot be verified.' } })
    }
    if (readQuarantined()) { quarantineMarker(); return }
    let redactionContext = { secrets: new Set() }
    const flow = flowMetadata(message.commandId, message.parameters || {})
    Promise.resolve()
      .then(async () => {
        if (navigator.userActivation?.hasBeenActive === true) recordTrustedTabInput()
        await tabUsePersistence
        redactionContext = createRedactionContext()
        if (TYPING_TOOLS.includes(message.commandId)) claimTypingBinding(message.commandId, message.parameters || {})
        activeSidecarCommands++
        try { return await handleCommand(message, redactionContext.secrets) }
        finally { activeSidecarCommands-- }
      })
      .then((result) => {
        // Synchronous same-task check immediately before any output serialization.
        if (readQuarantined()) { quarantineMarker(); return }
        // R29: a dispatched click is done; its result holds only what was read before the click (plus the
        // navigation it caused), so the approved-document/grant-risk/deadline checks must not turn it into
        // target_changed after the fact. Every other command keeps this check.
        if (!dispatchedClicks.has(message.parameters || {})) assertDeadline(message.parameters || {})
        for (const secret of createRedactionContext().secrets) redactionContext.secrets.add(secret)
        const sanitizedResult = sanitizeToolResult(message.commandId, result, redactionContext)
        sendResponse({
          success: true,
          result: sanitizedResult,
          flow
        })
      })
      .catch((error) => {
        if (readQuarantined()) { quarantineMarker(); return }
        sendResponse({
          success: false,
          error: sanitizeToolResult(message.commandId, {
            ...(error?.code === 'MAIL_OP_FAILED' ? { stage: error.stage || 'unknown', pageVisible: error.pageVisible === true } : {}),
            code: error?.code || 'VALIDATION_ERROR',
            message: error?.message || String(error),
            // 0.4.1: a mail draft left in Drafts by a failed draft operation (fixed shapes only).
            ...(error?.draftLeftBehind === true ? { draftLeftBehind: true } : {}),
            ...(isString(error?.draftId) && /^d-[0-9a-f]{24}$/.test(error.draftId) ? { draftId: error.draftId } : {})
          }, redactionContext),
          flow
        })
      })
    return true
  })
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    REDACTED_VALUE,
    MIN_COMMAND_TIMEOUT_MS,
    createDeadlineExceededError,
    assertDeadline,
    runClick,
    runType,
    runTypeIntoField,
    insertTextIntoEditable,
    dispatchPointerClick,
    handleCommand,
    isSensitiveFieldName,
    isInputValueSensitive,
    hasSensitiveAutocomplete,
    isSensitiveNodeSnapshot,
    normalizeSecretLength,
    sanitizeToolResult,
    CONTENT_READ_TOOLS,
    CONTENT_WRITE_TOOLS,
    MAIL_TOOLS,
    addSecretMetadata,
    redactSensitiveFieldsInClone
  }
}
