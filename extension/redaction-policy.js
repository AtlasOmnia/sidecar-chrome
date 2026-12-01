// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Shared F05 page-result and F08 local-preview redaction policy.
// Classic isolated-world content scripts and module workers use identical code.
;(function () {
  if (globalThis.HermesRedactionPolicy) {
    if (typeof module !== 'undefined' && module.exports) module.exports = globalThis.HermesRedactionPolicy
    return
  }
function isString(value) { return typeof value === 'string' }
const REDACTED_VALUE = '[REDACTED]'
const SENSITIVE_FIELD_SINGLE_WORDS = Object.freeze([
  'otp',
  'credential',
  'credentials',
  'authorization',
  'auth',
  'authentication',
  'password',
  'passwd',
  'pwd',
  'passcode',
  'passphrase',
  'cvv',
  'cvc',
  'ssn',
  'iban',
  'pin',
  'secret',
  'token',
  'payment',
  'account',
  'card',
  'routing',
  'social',
  'api',
  'private',
  'session'
])
const SENSITIVE_FIELD_PHRASES = Object.freeze([
  'api key',
  'pass code',
  'credit card',
  'card number',
  'cc number',
  'social security',
  'social security number',
  'routing number',
  'account number',
  'one time code',
  'one time password',
  'private key',
  'session key',
  'authorization code',
  'auth code',
  'authentication code',
  'verification code',
  'security code',
  'payment method',
  'payment details',
  'payment information',
  'payment card',
  'payment card number'
])
const SENSITIVE_FIELD_COMPACT_TOKENS = Object.freeze([
  'apikey',
  'creditcard',
  'cardnumber',
  'ccnumber',
  'socialsecurity',
  'socialsecuritynumber',
  'routingnumber',
  'accountnumber',
  'onetimecode',
  'onetimepassword',
  'otpcode',
  'privatekey',
  'sessionkey',
  'authorizationcode',
  'authcode',
  'authenticationcode',
  'verificationcode',
  'securitycode',
  'paymentmethod',
  'paymentdetails',
  'paymentinformation',
  'paymentcard',
  'paymentcardnumber',
  'apitoken',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'authtoken',
  'sessiontoken',
  'secretkey',
  'encryptionkey',
  'securitykey',
  'passwordconfirmation',
  'passwordverification',
  'passcodeconfirmation',
  'cvv2',
  'cvc2'
])
const SENSITIVE_COLLAPSED_SINGLE_SUFFIXES = Object.freeze([
  'iban',
  'credential',
  'credentials',
  'authorization',
  'authentication',
  'password',
  'passwd',
  'passcode',
  'passphrase',
  'secret',
  'token',
  'payment',
  'account',
  'routing',
  'social',
  'private',
  'session'
])
const SENSITIVE_COLLAPSED_SHORT_SINGLE_WORDS = Object.freeze(['otp', 'pin', 'card'])
const SENSITIVE_COLLAPSED_SHORT_PREFIXES = Object.freeze([
  'my',
  'user',
  'primary',
  'billing',
  'account',
  'session'
])
const SENSITIVE_FIELD_COMPACT_SUFFIXES = Object.freeze([
  'apikey',
  'creditcard',
  'cardnumber',
  'ccnumber',
  'socialsecurity',
  'socialsecuritynumber',
  'routingnumber',
  'accountnumber',
  'onetimecode',
  'onetimepassword',
  'otpcode',
  'privatekey',
  'sessionkey',
  'authorization',
  'authorizationcode',
  'authcode',
  'authenticationcode',
  'verificationcode',
  'securitycode',
  'paymentmethod',
  'paymentdetails',
  'paymentinformation',
  'paymentcard',
  'paymentcardnumber',
  'apitoken',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'authtoken',
  'sessiontoken',
  'secretkey',
  'encryptionkey',
  'securitykey',
  'passwordconfirmation',
  'passwordverification',
  'passcodeconfirmation',
  'cvv2',
  'cvc2',
  'credential',
  'credentials'
])
const SENSITIVE_FIELD_CONTAINER_AFFIXES = Object.freeze([
  'field',
  'input',
  'element',
  'control',
  'value',
  'name',
  'id',
  'text'
])
const SENSITIVE_AUTOCOMPLETE_RE = /(?:^|[\s,])(?:current-password|new-password|one-time-code|password)(?:$|[\s,])/i
const MAX_SENSITIVE_METADATA_LENGTH = 240

function normalizeSensitiveField(value) {
  if (!isString(value)) return ''
  return value
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim()
    .replace(/\s+/g, ' ')
    .toLowerCase()
}

function sensitiveFieldTokens(value) {
  const normalized = normalizeSensitiveField(value)
  return normalized.length > 0 ? normalized.split(' ') : []
}

function hasContiguousSensitivePhrase(tokens, phrase) {
  const phraseTokens = phrase.split(' ')
  for (let start = 0; start <= tokens.length - phraseTokens.length; start += 1) {
    if (phraseTokens.every((token, offset) => tokens[start + offset] === token)) {
      return true
    }
  }
  return false
}

function hasBoundedSensitiveCollapsedSingleWord(compact) {
  for (const suffix of SENSITIVE_COLLAPSED_SINGLE_SUFFIXES) {
    if (compact.length > suffix.length && compact.endsWith(suffix)) {
      return true
    }
  }
  for (const suffix of SENSITIVE_COLLAPSED_SHORT_SINGLE_WORDS) {
    for (const prefix of SENSITIVE_COLLAPSED_SHORT_PREFIXES) {
      if (compact === prefix + suffix) {
        return true
      }
    }
  }
  return false
}

function hasBoundedSensitiveCompound(compact) {
  for (const suffix of SENSITIVE_FIELD_COMPACT_SUFFIXES) {
    if (compact.endsWith(suffix)) {
      return true
    }
    for (const affix of SENSITIVE_FIELD_CONTAINER_AFFIXES) {
      if (compact.endsWith(suffix + affix)) {
        return true
      }
    }
  }

  for (const token of SENSITIVE_FIELD_SINGLE_WORDS) {
    for (const affix of SENSITIVE_FIELD_CONTAINER_AFFIXES) {
      if (compact === token + affix || compact === affix + token) {
        return true
      }
    }
  }
  return false
}

function isSensitiveFieldName(value) {
  const tokens = sensitiveFieldTokens(value)
  if (tokens.length === 0) {
    return false
  }
  if (tokens.some(token => SENSITIVE_FIELD_SINGLE_WORDS.includes(token))) {
    return true
  }
  if (SENSITIVE_FIELD_PHRASES.some(phrase => hasContiguousSensitivePhrase(tokens, phrase))) {
    return true
  }

  const compact = tokens.join('')
  if (SENSITIVE_FIELD_COMPACT_TOKENS.includes(compact)) {
    return true
  }
  return hasBoundedSensitiveCollapsedSingleWord(compact) ||
    hasBoundedSensitiveCompound(compact)
}
function isSensitiveClassName(value) {
  const tokens = sensitiveFieldTokens(value)
  if (tokens.length === 0) return false
  if (tokens.length === 1) return isSensitiveFieldName(value)
  if (SENSITIVE_FIELD_PHRASES.some(phrase => hasContiguousSensitivePhrase(tokens, phrase))) {
    return true
  }

  const compact = tokens.join('')
  if (SENSITIVE_FIELD_COMPACT_TOKENS.includes(compact)) {
    return true
  }
  return hasBoundedSensitiveCollapsedSingleWord(compact) ||
    hasBoundedSensitiveCompound(compact)
}

function normalizeSecretLength(value) {
  if (value === null || value === undefined) {
    return 0
  }
  return String(value).length
}

function addSecretMetadata(container, key, value) {
  container[key + 'Meta'] = {
    redacted: true,
    length: normalizeSecretLength(value),
    present: value !== undefined && value !== null
  }
}

function hasSensitiveAutocomplete(value) {
  const normalized = String(value || '').toLowerCase().trim()
  if (!normalized) {
    return false
  }
  if (SENSITIVE_AUTOCOMPLETE_RE.test(' ' + normalized + ' ')) {
    return true
  }
  return normalized.split(/[\s,]+/).some(token => token === 'otp' || token.startsWith('cc-'))
}
function normalizeSensitiveMetadata(value) {
  if (!isString(value)) return ''
  return value.replace(/\s+/g, ' ').trim().slice(0, MAX_SENSITIVE_METADATA_LENGTH)
}

function applySecretRedaction(container, key, value, { metadata = true } = {}) {
  container[key] = REDACTED_VALUE
  if (metadata) addSecretMetadata(container, key, value)
}

function redactPageString(value, context) {
  if (!isString(value) || value === REDACTED_VALUE) return value
  let result = value
  // Longest first avoids leaving the suffix of a full credential behind.
  for (const secret of Array.from(context.secrets).sort((a, b) => b.length - a.length)) {
    result = result.split(secret).join(REDACTED_VALUE)
  }
  return result
}

// Serialized field provenance is shared by content scripts, MCP clients and workflows.
const fieldKey = key => String(key).toLowerCase().replace(/[^a-z0-9]/g, '')
function isSensitiveNodeSnapshot(node) {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return false
  if (node.sensitive === true || node.valueMeta?.redacted === true) return true
  const containers = [node, node.state, node.attributes, node.properties].filter(v => v && typeof v === 'object')
  for (const object of containers) {
    for (const [key, value] of Object.entries(object)) {
      const k = fieldKey(key)
      if (['type', 'inputtype', 'elementtype'].includes(k) && ['password', 'hidden'].includes(String(value).toLowerCase())) return true
      if (['hidden', 'ariahidden'].includes(k) && (value === true || value === 'true')) return true
      if (['datasensitive', 'dataprivate'].includes(k) && value != null && !['false', '0'].includes(String(value).toLowerCase().trim())) return true
      if (k === 'autocomplete' && hasSensitiveAutocomplete(value)) return true
      if (['name', 'rawname', 'htmlname', 'id', 'label', 'arialabel', 'arialabelledby', 'accessiblename', 'description', 'ariadescription', 'ariadescribedby', 'placeholder', 'title', 'role'].includes(k) && isSensitiveFieldName(value)) return true
      if (['class', 'classname'].includes(k) && isSensitiveClassName(value)) return true
    }
  }
  return false
}
const FIELD_TEXT_KEYS = new Set(['value', 'inserted', 'text', 'textcontent', 'innertext', 'textpreview', 'defaultvalue', 'selectiontext', 'html', 'innerhtml', 'outerhtml', 'content'])
// Collect field-proven secrets before walking aliases, so property order and a
// page handler mirroring a password into a name/message cannot bypass redaction.
function collectFieldSecrets(payload, context, inheritedSensitive = false) {
  if (!payload || typeof payload !== 'object') return
  if (Array.isArray(payload)) { payload.forEach(value => collectFieldSecrets(value, context, inheritedSensitive)); return }
  const sensitive = inheritedSensitive || isSensitiveNodeSnapshot(payload) || isSensitiveNodeSnapshot(payload.element)
  for (const [key, value] of Object.entries(payload)) {
    if (key.endsWith('Meta')) continue
    if (isString(value) && value && value !== REDACTED_VALUE &&
        ((sensitive && FIELD_TEXT_KEYS.has(fieldKey(key))) || isSensitiveFieldName(key))) context.secrets.add(value)
    if (value && typeof value === 'object') collectFieldSecrets(value, context, sensitive)
  }
}
// Clipboard provenance (B1): a paste result is plaintext only when the content script marks the
// inserted text as caller-supplied (`source: 'argument'`). Clipboard-sourced or unmarked paste results
// are treated like a sensitive field, so field values never carry the user's clipboard back.
function hasClipboardProvenance(toolName, payload) {
  return toolName === 'chrome.clipboard.pasteText' && !!payload && typeof payload === 'object' &&
    !Array.isArray(payload) && typeof payload.action === 'string' && payload.source !== 'argument'
}
function sanitizeFieldResult(toolName, payload, context = { secrets: new Set() }, inheritedSensitive = false) {
  if (hasClipboardProvenance(toolName, payload)) inheritedSensitive = true
  collectFieldSecrets(payload, context, inheritedSensitive)
  return sanitizeFieldResultValue(toolName, payload, context, inheritedSensitive)
}
function sanitizeFieldResultValue(toolName, payload, context, inheritedSensitive) {
  if (payload === null || typeof payload !== 'object') return redactPageString(payload, context)
  if (Array.isArray(payload)) return payload.map(value => sanitizeFieldResultValue(toolName, value, context, inheritedSensitive))
  const normalized = {}
  const sensitive = inheritedSensitive || isSensitiveNodeSnapshot(payload) || isSensitiveNodeSnapshot(payload.element)
  // Unknown legacy mutation provenance fails closed. Production mutations attach their target.
  const unknownMutation = ['chrome.type', 'chrome.typeIntoField', 'chrome.clipboard.pasteText'].includes(toolName) &&
    !payload.element && !payload.tagName && typeof payload.action === 'string'
  for (const [key, value] of Object.entries(payload)) {
    if (value === REDACTED_VALUE && payload[key + 'Meta']?.redacted) { normalized[key] = value; continue }
    const k = fieldKey(key)
    if ((FIELD_TEXT_KEYS.has(k) && (sensitive || unknownMutation)) ||
        (toolName === 'chrome.clipboard.readText' && k === 'text') || isSensitiveFieldName(key)) {
      applySecretRedaction(normalized, key, value)
    } else if (value && typeof value === 'object') {
      normalized[key] = sanitizeFieldResultValue(toolName, value, context,
        sensitive && !key.endsWith('Meta'))
    } else {
      normalized[key] = redactPageString(value, context)
      if (normalized[key] !== value) addSecretMetadata(normalized, key, value)
    }
  }
  return normalized
}

const policy = Object.freeze({ sanitizeFieldResult, isSensitiveNodeSnapshot, REDACTED_VALUE, isSensitiveFieldName, isSensitiveClassName, normalizeSecretLength, addSecretMetadata, hasSensitiveAutocomplete, normalizeSensitiveMetadata, applySecretRedaction, redactPageString })
Object.defineProperty(globalThis, 'HermesRedactionPolicy', { value: policy, writable: false, configurable: false })
if (typeof module !== 'undefined' && module.exports) module.exports = policy
})()
