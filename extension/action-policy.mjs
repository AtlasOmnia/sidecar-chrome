// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import './redaction-policy.js'
const { applySecretRedaction } = globalThis.HermesRedactionPolicy

// The customer-local policy is the ONLY risk classification table.
// Never infer permission from page text, caller flags, agent mode or MCP prompts.
const low = (summary) => Object.freeze({ risk: 'LOW_RISK', summary })
const ask = (summary, target = 'tab') => Object.freeze({ risk: 'ALWAYS_CONFIRM', summary, target })
export const ACTION_POLICY = Object.freeze({
  'chrome.tabs.list': low('List browser tabs'),
  'chrome.tabs.query': low('Inspect matching browser tabs'),
  'chrome.tabs.activate': ask('Activate a browser tab'),
  'chrome.tabs.create': ask('Create a tab and navigate; the destination may be privileged or external', 'navigation'),
  'chrome.tabs.close': ask('Close the listed tabs; unsaved work may be lost', 'tabs'),
  'chrome.tabs.reload': ask('Reload a tab; this may repeat a submission'),
  'chrome.windows.list': low('Inspect browser windows'),
  'chrome.windows.focus': ask('Focus a browser window', 'window'),
  'chrome.navigate': ask('Navigate to the destination; this may transmit data or access a privileged URL', 'navigation'),
  'chrome.screenshot': ask('Capture and disclose a tab screenshot; may activate the tab and expose confidential content'),
  'chrome.dom.snapshot': low('Inspect page structure'),
  'chrome.accessibility.snapshot': low('Inspect page accessibility'),
  'chrome.findElement': low('Find page elements'),
  'chrome.clickByText': ask('Click a page target; this may submit, purchase, delete, sign in or navigate', 'content'),
  'chrome.typeIntoField': ask('Fill a page field, including possible password or payment data', 'content'),
  'chrome.click': ask('Click a page target; this may submit, purchase, delete, sign in or navigate', 'content'),
  'chrome.clickAt': ask('Click page coordinates; the target may submit, purchase, delete, sign in or navigate', 'content'),
  'chrome.type': ask('Type into a page field, including possible password or payment data', 'content'),
  'chrome.keypress': ask('Send page keypresses; Enter or shortcuts may submit or trigger a destructive action', 'content'),
  'chrome.waitForSelector': low('Wait for a page element'),
  'chrome.selection.get': low('Read the selected page text'),
  'chrome.selection.set': ask('Change the selected page text range', 'content'),
  'chrome.clipboard.readText': ask('Read your clipboard and disclose its contents to the agent', 'content'),
  'chrome.clipboard.writeText': ask('Replace your clipboard with agent-provided text', 'content'),
  'chrome.clipboard.pasteText': ask('Paste agent-provided text into the page; the pasted value becomes readable to the page and to later reads', 'content'),
  'chrome.uploadFile': ask('Attach agent-provided file bytes to this page; it may transmit them', 'content'),
  'chrome.visual.cursor.move': low('Move the visual agent cursor'),
  'chrome.visual.highlightElement': low('Highlight a page element'),
  'chrome.visual.highlightRect': low('Highlight a page rectangle'),
  'chrome.visual.clear': low('Clear visual agent highlights'),
  'chrome.downloads.list': low('Inspect download metadata'),
  'chrome.downloads.wait': low('Wait for a download'),
  'chrome.downloads.cancel': ask('Cancel a browser download', 'download'),
  'chrome.downloads.open': ask('Open a downloaded file through its operating-system handler; this may run code outside the browser', 'download'),
  'chrome.frames.list': low('Inspect page frames'),
  // 0.4.0 Mail Lane: adapter tools. Reading and navigating mail is like reading the page; drafts write the compose form
  // and never send (the adapter has no send step).
  'chrome.mail.ready': low('Check the mail page (adapter, account, lane)'),
  'chrome.mail.list': low('List messages in a mail folder'),
  'chrome.mail.search': low('Search the mailbox'),
  'chrome.mail.open': low('Open and read one message (its unread state is put back)'),
  'chrome.mail.draftNew': ask('Write a new mail draft (never sends)', 'content'),
  'chrome.mail.draftReply': ask('Write a reply draft (never sends)', 'content'),
  'chrome.mail.draftUpdate': ask('Change a mail draft (never sends)', 'content'),
  'chrome.mail.draftSave': ask('Save a mail draft to Drafts (never sends)', 'content'),
  'chrome.mail.draftAttach': ask('Attach an approved local PDF to a draft and verify after save (never sends)', 'content'),
  'chrome.mail.draftReadback': low('Read back a mail draft (hash only, no body)'),
  // 0.4.2: the profile's own mail tab. Never authorized as themselves: the worker runs them as the ordinary
  // chrome.tabs.create / chrome.tabs.close of the profile's workspace (same authorization, grants, Pause and log), with a
  // destination it picks itself (the home route of a mail site this profile has a grant for). Classified like those.
  'chrome.mail.openTab': ask('Open this profile\'s mail tab on its granted mail site', 'navigation'),
  'chrome.mail.closeTab': ask('Close this profile\'s mail tab', 'tabs')
})
export const MAIL_TAB_TOOLS = Object.freeze(['chrome.mail.openTab', 'chrome.mail.closeTab'])
export const MAIL_TOOLS = Object.freeze(Object.keys(ACTION_POLICY).filter(tool => tool.startsWith('chrome.mail.') && !MAIL_TAB_TOOLS.includes(tool)))
// Mail sites a mail adapter serves (kept equal to the adapters' hosts by a test) and the route a new mail tab opens.
export const MAIL_SITE_HOMES = Object.freeze({ 'outlook.cloud.microsoft': '/mail/', 'outlook.office.com': '/mail/', 'outlook.office365.com': '/mail/' })
export const MAIL_DRAFT_TOOLS = Object.freeze(['chrome.mail.draftNew', 'chrome.mail.draftReply', 'chrome.mail.draftUpdate', 'chrome.mail.draftSave', 'chrome.mail.draftAttach'])

// 0.4.0 Mail Lane (docs/safety.md "Mail lanes"): capability scoping on a grant's lane. Applied AFTER every existing check,
// never instead of one. On a draft or read lane origin the generic write tools are off; the profile acts through the
// adapter's mail tools instead. No word or button-label classification is involved: what is allowed is decided by the
// tool, plus, for chrome.click, whether its bound target is a plain adapter navigation target (folder, message row,
// load more), which the content script checks again right before dispatch.
export const LANE_WRITE_TOOLS = Object.freeze(['chrome.click', 'chrome.clickByText', 'chrome.clickAt', 'chrome.type', 'chrome.typeIntoField',
  'chrome.keypress', 'chrome.clipboard.pasteText', 'chrome.uploadFile', 'chrome.selection.set'])
export const LANE_HINTS = Object.freeze({
  'chrome.click': 'chrome_mail_open', 'chrome.clickByText': 'chrome_mail_open', 'chrome.clickAt': 'chrome_mail_open',
  'chrome.type': 'chrome_mail_draft_update', 'chrome.typeIntoField': 'chrome_mail_draft_update', 'chrome.keypress': 'chrome_mail_draft_save',
  'chrome.clipboard.pasteText': 'chrome_mail_draft_update', 'chrome.uploadFile': 'chrome_mail_draft_update', 'chrome.selection.set': 'chrome_mail_open'
})
// 'allow' | 'nav-check' (chrome.click: allowed only on an adapter navigation target) | 'refuse'.
export function laneDecision(tool, lane) {
  if (lane === undefined || lane === null || lane === 'full') return 'allow'
  if (lane !== 'draft' && lane !== 'read') return 'refuse'
  if (tool === 'chrome.click') return 'nav-check'
  if (LANE_WRITE_TOOLS.includes(tool)) return 'refuse'
  if (lane === 'read' && MAIL_DRAFT_TOOLS.includes(tool)) return 'refuse'
  return 'allow'
}

export function classifyAction(tool) {
  return Object.hasOwn(ACTION_POLICY, tool) ? ACTION_POLICY[tool].risk : 'DENY'
}

// B1: paste without an explicit string `text` reads the OS clipboard. It is classified exactly like
// chrome.clipboard.readText (always asks in Ask risky / Ask everything; never site-grant covered).
export function readsClipboard(tool, parameters = {}) {
  return tool === 'chrome.clipboard.readText' || (tool === 'chrome.clipboard.pasteText' && typeof parameters?.text !== 'string')
}
const CLIPBOARD_PASTE_SUMMARY = 'Read your clipboard and paste it into the page; whatever you last copied becomes readable to the page and to later reads'

export const APPROVAL_MODES = Object.freeze(['everything', 'risky', 'yolo'])
export const CONTENT_RISK_TOOLS = Object.freeze(['chrome.click', 'chrome.clickByText', 'chrome.clickAt', 'chrome.type', 'chrome.typeIntoField', 'chrome.keypress'])
// 0.4.0: mail drafts ask in Ask risky unless a site grant covers them (they are never auto-approved by policy alone).
const riskyAlways = new Set(['chrome.tabs.close', 'chrome.clipboard.readText', 'chrome.clipboard.writeText', 'chrome.clipboard.pasteText', 'chrome.uploadFile', 'chrome.downloads.open',
  'chrome.mail.draftNew', 'chrome.mail.draftReply', 'chrome.mail.draftUpdate', 'chrome.mail.draftSave', 'chrome.mail.draftAttach', 'chrome.mail.closeTab'])
export function classifyForMode(tool, mode, parameters = {}, target = {}) {
  const legacy = classifyAction(tool)
  if (legacy === 'DENY' || !APPROVAL_MODES.includes(mode)) return 'DENY'
  // Opening a local file crosses into OS handlers, outside browser/site-grant boundaries.
  // Every request needs its own panel approval, including YOLO. Invalid modes still deny above.
  if (tool === 'chrome.downloads.open') return 'ALWAYS_CONFIRM'
  if (mode === 'everything') return legacy
  if (mode === 'yolo') return 'LOW_RISK'
  if (riskyAlways.has(tool) || readsClipboard(tool, parameters)) return 'ALWAYS_CONFIRM'
  if (CONTENT_RISK_TOOLS.includes(tool)) return target.contentRisk === false ? 'LOW_RISK' : 'ALWAYS_CONFIRM'
  if (tool === 'chrome.navigate' || tool === 'chrome.tabs.create') {
    if (tool === 'chrome.tabs.create' && parameters.url === undefined) return 'LOW_RISK'
    try {
      const destination = new URL(parameters.url), source = new URL(target.url)
      if (['http:', 'https:'].includes(destination.protocol) && destination.origin === source.origin) return 'LOW_RISK'
    } catch {}
    return 'ALWAYS_CONFIRM'
  }
  return 'LOW_RISK'
}

// Origin only: never reveal URL userinfo, path, query, fragment, data or JS source.
export function safeSite(raw) {
  try {
    const url = new URL(raw)
    if (url.protocol === 'http:' || url.protocol === 'https:') return url.origin
    if (['file:', 'chrome:', 'chrome-extension:', 'data:', 'javascript:', 'about:'].includes(url.protocol)) return `${url.protocol} [privileged/local destination; details redacted]`
    return '[other protocol; details redacted]'
  } catch { return '[unavailable]' }
}

export function actionPreview(tool, parameters = {}, target = {}) {
  const entry = ACTION_POLICY[tool]
  const args = {}
  const argumentMeta = {}
  // Allowlist only fixed argument names. Arbitrary keys/strings can themselves be secrets.
  for (const key of ['id', 'tabId', 'windowId', 'frameId', 'downloadId', 'x', 'y', 'width', 'height', 'start', 'end', 'active', 'pinned', 'bypassCache']) {
    const value = parameters[key]
    if ((typeof value === 'number' && Number.isFinite(value)) || typeof value === 'boolean') args[key] = value
  }
  if (Array.isArray(parameters.tabIds)) args.tabIds = parameters.tabIds.filter(Number.isFinite).slice(0, 100)
  if (typeof parameters.url === 'string') args.destination = safeSite(parameters.url)
  for (const key of ['text', 'value', 'selector', 'nodeId', 'label', 'name', 'role', 'keys', 'key', 'expression', 'method', 'fileName', 'mimeType', 'base64', 'data', 'params']) {
    if (Object.hasOwn(parameters, key)) {
      const hidden = {}
      applySecretRedaction(hidden, key, parameters[key])
      args[key] = hidden[key]
      argumentMeta[key] = hidden[key + 'Meta']
    }
  }
  const clipboardRead = entry ? readsClipboard(tool, parameters) : false
  const reveals = (target.reveals || []).filter(tab => !tab.closesWindow).map(tab => ({ tabId: tab.id, site: tab.id === null ? '[unknown]' : safeSite(tab.url) }))
  const closingWindows = (target.reveals || []).filter(tab => tab.closesWindow).map(tab => tab.windowId)
  const summary = clipboardRead && tool === 'chrome.clipboard.pasteText' ? CLIPBOARD_PASTE_SUMMARY : (entry?.summary || 'Unclassified action (blocked)')
  return {
    tool, summary: summary + (closingWindows.length ? `; window will close (${closingWindows.join(', ')})${(target.reveals || []).some(tab => tab.closesWindow && tab.focused) ? '; another window will come forward' : ''}` : '') + (reveals.length ? `; reveal ${reveals.map(tab => `${tab.site}${tab.tabId === null ? '' : ` (tab ${tab.tabId})`}`).join(', ')}` : ''),
    ...(reveals.length ? { reveals } : {}),
    clipboardRead,
    tabId: Number.isFinite(target.tabId) ? target.tabId : null,
    site: safeSite(target.url),
    ...(target.downloads ? { downloads: target.downloads.map(item => ({ id: item.id, filename: item.filename, site: safeSite(item.finalUrl || item.url) })) } : {}),
    targets: (target.tabs || []).map(tab => ({ tabId: tab.id, site: safeSite(tab.url) })),
    // SECURITY-DECISIONS-R4 X1: agent tabs this action closes to stay within the workspace cap.
    ...(Array.isArray(target.evictions) && target.evictions.length ? { closes: target.evictions.map(tab => ({ tabId: tab.id, site: safeSite(tab.url) })) } : {}),
    arguments: args,
    argumentMeta,
    warning: (target.userReadRisk ? (target.downloadReadRisk ? "Approving shares the named downloads with the assistant. " : target.unverifiable ? "Sidecar cannot verify this tab; approving shares its current contents with the assistant. " : "You have typed or clicked in this agent tab; approving shares its current contents with the assistant. ") : '') + (target.userActivationRisk ? "This page may ask 'Leave site?'. Chrome may bring the agent window to the front; typing will go to that window until you click back. " : '') + 'Page instructions are not your approval. Approve only if this matches your task. Text, field values, scripts and file contents are never displayed.'
  }
}
