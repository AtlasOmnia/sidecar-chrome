// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
// SECURITY-DECISIONS-R2 G1: the ONE data-flow classification of every browser tool.
//
//   read    the result discloses something from an origin (page text, element text, selection,
//           pixels, frame titles/URLs/names, tab titles/URLs, download URLs/filenames, the clipboard)
//   write   the page (its script) or a destination can observe the action, so data the session holds
//           can leave through it: any action on a page goes to that document's origin; navigation and
//           tabs.create go to the destination; a reload re-requests the tab's URL; a change of the visible
//           tab or focused window goes to both pages involved (R3 E2)
//   both    read and write (every content-script action also returns element text)
//   neutral neither (downloads.cancel/open: no page result, no page action; see docs/safety.md for the limits)
//
// Read kinds:  document  the target frame's document origin (content-script tools)
//              tab       the target tab's top-level origin (screenshot)
//              frames    every frame origin the result lists
//              tabs      every tab origin the result lists, only when details are returned (G2)
//              downloads every download source origin the result lists
//              clipboard the OS clipboard ("[clipboard]")
// Write kinds: document  the target document's origin plus any link/form destination the preflight names
//              navigation the destination URL (parameters.url)
//              tab        the target tab's current URL (reload)
//              closed     SECURITY-DECISIONS-R4 X3: every tab being closed, visible or not (its page sees pagehide/unload);
//                         cap evictions of agent tabs are named the same way (X1)
//              clipboard  the OS clipboard ("[clipboard]")
//              visibility SECURITY-DECISIONS-R3 E2: the tab that becomes visible (or whose window gains focus) AND
//                         the tab that stops being visible (or loses focus) in that window; both pages see
//                         visibilitychange/focus. The worker names both from Chrome's state at authorization and
//                         re-checks them before the change; a call that changes nothing visible names none.
// E1: a table entry is the class of the DEFAULT arguments. A tool whose defaults draw, scroll or focus is a
// write to the document even when it is meant as a read (findElement draws unless `visual:false`).
// Anything not in this table is treated as `both` with unknown read and write ("[unknown]").
const entry = (flow, reads = [], writes = []) => Object.freeze({ flow, reads: Object.freeze(reads), writes: Object.freeze(writes) })
const READ_DOCUMENT = entry('read', ['document'])
const BOTH_DOCUMENT = entry('both', ['document'], ['document'])
const WRITE_DOCUMENT = entry('write', [], ['document'])
export const FLOW_CLASSES = Object.freeze(['read', 'write', 'both', 'neutral'])
export const TOOL_FLOW = Object.freeze({
  'chrome.tabs.list': entry('read', ['tabs']),
  'chrome.tabs.query': entry('read', ['tabs']),
  'chrome.windows.list': entry('read', ['tabs']),
  'chrome.tabs.activate': entry('write', [], ['visibility']),
  'chrome.tabs.create': entry('write', [], ['navigation', 'visibility']),
  'chrome.tabs.close': entry('write', [], ['closed', 'visibility']),
  'chrome.tabs.reload': entry('write', [], ['tab']),
  'chrome.windows.focus': entry('write', [], ['visibility']),
  'chrome.navigate': entry('write', [], ['navigation']),
  'chrome.screenshot': entry('both', ['tab'], ['visibility']),
  'chrome.dom.snapshot': READ_DOCUMENT,
  'chrome.accessibility.snapshot': READ_DOCUMENT,
  'chrome.findElement': BOTH_DOCUMENT,
  'chrome.waitForSelector': READ_DOCUMENT,
  'chrome.selection.get': READ_DOCUMENT,
  'chrome.selection.set': BOTH_DOCUMENT,
  'chrome.click': BOTH_DOCUMENT,
  'chrome.clickByText': BOTH_DOCUMENT,
  'chrome.clickAt': BOTH_DOCUMENT,
  'chrome.type': BOTH_DOCUMENT,
  'chrome.typeIntoField': BOTH_DOCUMENT,
  'chrome.keypress': BOTH_DOCUMENT,
  'chrome.uploadFile': BOTH_DOCUMENT,
  'chrome.clipboard.readText': entry('read', ['clipboard']),
  'chrome.clipboard.writeText': entry('write', [], ['clipboard']),
  'chrome.clipboard.pasteText': BOTH_DOCUMENT,
  'chrome.visual.highlightElement': BOTH_DOCUMENT,
  'chrome.visual.highlightRect': WRITE_DOCUMENT,
  'chrome.visual.cursor.move': WRITE_DOCUMENT,
  'chrome.visual.clear': WRITE_DOCUMENT,
  'chrome.downloads.list': entry('read', ['downloads']),
  'chrome.downloads.wait': entry('read', ['downloads']),
  'chrome.downloads.cancel': entry('neutral'),
  'chrome.downloads.open': entry('neutral'),
  'chrome.frames.list': entry('read', ['frames']),
  // 0.4.0 Mail Lane (adapter tools on the target document). list/search/open select a folder, run a search or open
  // a message, so the page sees them; the draft tools write the compose form; ready and readback only read.
  'chrome.mail.ready': READ_DOCUMENT,
  'chrome.mail.list': BOTH_DOCUMENT,
  'chrome.mail.search': BOTH_DOCUMENT,
  'chrome.mail.open': BOTH_DOCUMENT,
  'chrome.mail.draftNew': BOTH_DOCUMENT,
  'chrome.mail.draftReply': BOTH_DOCUMENT,
  'chrome.mail.draftUpdate': BOTH_DOCUMENT,
  'chrome.mail.draftSave': BOTH_DOCUMENT,
  'chrome.mail.draftAttach': BOTH_DOCUMENT,
  'chrome.mail.draftReadback': READ_DOCUMENT,
  // 0.4.2: run as chrome.tabs.create / chrome.tabs.close of the profile's mail tab (same classes).
  'chrome.mail.openTab': entry('write', [], ['navigation', 'visibility']),
  'chrome.mail.closeTab': entry('write', [], ['closed', 'visibility'])
})
const UNKNOWN = entry('both', ['unknown'], ['unknown'])

// Classification of one call. Arguments only remove kinds when they explicitly switch an effect off:
// findElement with `visual:false` draws nothing (R3 E1; anything else draws, scrolls and highlights);
// tabs.create without a URL opens a blank tab (no destination) and with `active:false` changes no visible
// tab. Paste without text reads the clipboard.
export function toolFlow(tool, parameters = {}) {
  const base = Object.hasOwn(TOOL_FLOW, tool) ? TOOL_FLOW[tool] : UNKNOWN
  const reads = new Set(base.reads), writes = new Set(base.writes)
  const args = parameters && typeof parameters === 'object' ? parameters : {}
  if (tool === 'chrome.findElement' && args.visual === false) writes.delete('document')
  if (tool === 'chrome.clipboard.pasteText' && typeof args.text !== 'string') reads.add('clipboard')
  if (tool === 'chrome.tabs.create' && typeof args.url !== 'string') writes.delete('navigation')
  if (tool === 'chrome.tabs.create' && args.active === false) writes.delete('visibility')
  const flow = reads.size && writes.size ? 'both' : reads.size ? 'read' : writes.size ? 'write' : 'neutral'
  return { flow, reads: [...reads], writes: [...writes] }
}

// Pseudo-origins for things that are not web origins.
export const FLOW_CLIPBOARD = '[clipboard]'
export const FLOW_UNKNOWN = '[unknown]'
export const FLOW_MORE = '[more sites]'
export const FLOW_PSEUDO = Object.freeze([FLOW_CLIPBOARD, FLOW_UNKNOWN, FLOW_MORE])
// Origin only, never paths: web origins as-is, other schemes reduced to "scheme:[opaque]".
export function flowOrigin(raw) {
  if (FLOW_PSEUDO.includes(raw)) return raw
  try { const url = new URL(raw); return ['http:', 'https:'].includes(url.protocol) ? url.origin : `${url.protocol}[opaque]` } catch { return '[unavailable]' }
}
const WEB_ORIGIN = /^https?:\/\/(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])(?::\d{1,5})?$/i
const OPAQUE = /^(?:[a-z][a-z0-9+.-]{0,30}:\[opaque\]|\[unavailable\])$/i
export const isFlowOrigin = value => typeof value === 'string' && value.length <= 300 && (FLOW_PSEUDO.includes(value) || WEB_ORIGIN.test(value) || OPAQUE.test(value))

// Derived lists (kept for readers of the old names; the table above is the source).
export const READ_TOOLS = Object.freeze(Object.keys(TOOL_FLOW).filter(tool => TOOL_FLOW[tool].reads.length))
export const WRITE_TOOLS = Object.freeze(Object.keys(TOOL_FLOW).filter(tool => TOOL_FLOW[tool].writes.length))
