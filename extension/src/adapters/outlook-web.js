// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Outlook on the web (OWA) adapter. 0.4.0 (Mail Lane) shipped it on PROVISIONAL anchors; 0.4.1 re-anchors it on a
// structure-only capture of a real signed-in page (scripts/capture_structure.mjs, 2026-11-29, outlook.cloud.microsoft:
// tags, roles, allowlisted anchor values and text lengths only). Every entry of ANCHORS below says whether that capture
// CONFIRMED it (the value or structure was seen) or whether it is still PROVISIONAL (not visible in the capture: values
// of hashed attributes, accessible names, controls that were not on screen). Fields read from provisional anchors are
// listed in PROVISIONAL_FIELDS and reported by chrome_mail_ready. An unknown page build answers adapter_version_unknown,
// and the lane rules hold whatever this file finds (generic write tools stay off on draft/read lane origins).
//
// Scope (capability scoping, docs/safety.md "Mail lanes"): draft operations only ever touch the compose form's own
// recipient, subject and body fields and, where a build has one, its save-draft control. There is no send step anywhere
// in this file: no Send lookup, no key events in compose (so no Ctrl/Cmd+Enter), no submit, and nothing is discarded or
// deleted. Other writes: open()'s "mark as unread" on the item it just opened (read-state restore, Task 2.3), list() and
// search() selecting a folder or running a search, and chrome_mail_ready opening and closing the account menu once when
// the account control has not been loaded yet.
//
// 0.4.2 (R33, live findings on the real app): opening a message is a same-document route change (/mail/ ->
// /mail/inbox/id/:id) caused by the adapter's own row click; the content script accepts such routes of the same mail app
// once the operation's first own click (or search submit) has happened (sameApp below), and a different message opening
// is target_changed. After a reload in a background tab the virtualised list renders no rows while the listbox still
// names its active row (aria-activedescendant pointing at nothing): that is MAIL_LIST_NOT_READY, never an empty folder.
//
// Drafts: on the captured build, opening a blank compose CREATES A DRAFT at once (Drafts 0 -> 1; it stays when compose
// is left). So draftNew opens compose only after its arguments hold something to type, every draft is given its draftId
// before anything is typed, and any failure after compose opened reports draftLeftBehind (with the draftId when one was
// given); the draft is never discarded or deleted by Sidecar.
(() => {
  const registry = globalThis.SidecarMailAdapters || (typeof require === 'function' ? require('./index.js') : null)
  if (!registry || registry.list().some(adapter => adapter.id === 'outlook-web')) return
  const { cleanText, emails, oneLine } = registry

  // outlook.cloud.microsoft: CONFIRMED (the captured page, route /mail/inbox/id/:id). outlook.office.com and
  // outlook.office365.com: kept (same application on older entry points). attachments.office.net / *.sharepoint.com are
  // not mail pages and get no adapter; they are covered (or not) by ordinary grants.
  const HOSTS = ['outlook.cloud.microsoft', 'outlook.office.com', 'outlook.office365.com']
  const ANCHORS = Object.freeze({
    folderPane: '[role="tree"]',                                  // CONFIRMED
    folderItem: '[role="treeitem"]',                              // CONFIRMED (104 on the captured page)
    folderName: 'data-folder-name',                               // CONFIRMED attribute; values PROVISIONAL (hashed in the capture)
    messageList: '[role="listbox"]',                              // CONFIRMED (inside data-testid=virtuoso-scroller)
    // CONFIRMED (Phase 0b): the listbox names its active row; with rows not rendered (background tab) the id points at
    // nothing. An empty folder's shape (no active row) is PROVISIONAL.
    activeRow: 'aria-activedescendant',
    messageItem: '[role="option"]',                               // CONFIRMED
    messageId: 'data-convid',                                     // CONFIRMED attribute
    // Row fields are derived from the row's structure (CONFIRMED shapes: a titled sender span, an untitled subject
    // span, a titled time span, a titled category chip with aria-describedby, an untitled preview span; buttons for
    // select/hover actions). Which title holds the address and the time format are PROVISIONAL.
    rowChip: 'span[title][aria-describedby]',
    attachmentIcon: '[data-icon-name="Attach"]',                  // PROVISIONAL (no attachment row in the capture)
    loadMore: '[data-testid="list-load-more"]',                   // PROVISIONAL (the captured list is virtualised; none seen)
    searchBox: '#topSearchInput',                                 // CONFIRMED (input role=combobox)
    searchScope: '[role="search"]',                               // CONFIRMED
    readingPane: '[role="main"]',                                 // CONFIRMED role; holds the testids below
    readTime: '[data-testid="SentReceivedSavedTime"]',            // CONFIRMED
    readRecipients: '[data-testid="RecipientWell"]',              // CONFIRMED; To/Cc groups of personas (names shown)
    recipientGroup: '[role="presentation"]',                      // CONFIRMED shape (label + personas); "To:"/"Cc:" text PROVISIONAL
    persona: '[data-lpc-hover-target-id]',                        // CONFIRMED attribute (sender and recipients)
    readSubject: '[role="heading"][title]',                       // CONFIRMED shape (titled heading in the pane)
    readBody: '[role="document"]',                                // CONFIRMED role (aria-label "Message body" PROVISIONAL)
    attachment: '[data-attachment-id]',                           // PROVISIONAL (inconclusive in the capture)
    quoteStart: '#divRplyFwdMsg, #appendonsend, blockquote, [data-quoted]',   // PROVISIONAL (no quoted message captured)
    // CONFIRMED (Phase 0b, read-only probe of 9 rows): the row's own toggle is titled (and labelled) "Mark as read" on
    // unread rows and "Mark as unread" on read rows; unread rows' accessible names contain "Unread" (not necessarily
    // first). Font weight is not a signal. The toggle decides when present; the name only without one.
    markUnreadLabel: 'Mark as unread',
    markReadLabel: 'Mark as read',
    unreadName: /\bunread\b/i,
    reply: '[aria-label="Reply"]',                                // PROVISIONAL label; CONFIRMED shape: role=menuitem in the pane toolbar
    replyAll: '[aria-label="Reply all"]',                         // PROVISIONAL label (same toolbar)
    newMail: '[aria-label="New"]',                                // CONFIRMED: ribbon split button labelled "New" (its aria-haspopup half is never used)
    newMailFallback: '[aria-label="New mail"], [aria-label="New email"]',   // PROVISIONAL (other builds)
    composeBody: '[role="textbox"][contenteditable="true"]',      // CONFIRMED
    composeSend: '[data-testid="ComposeSendButton"]',             // CONFIRMED; used ONLY to find the compose root, never clicked
    composeTo: '[aria-label="To"][contenteditable="true"]',       // CONFIRMED shape (2-character label); value PROVISIONAL
    composeCc: '[aria-label="Cc"][contenteditable="true"]',       // as composeTo
    composeSubject: 'input[aria-label="Subject"], input[placeholder="Add a subject"]',   // CONFIRMED shape (input with a placeholder); values PROVISIONAL
    saveDraft: 'button[aria-label="Save draft"]',                 // PROVISIONAL: not in the captured compose (OWA saves drafts itself)
    draftStatus: '[role="status"]',                               // PROVISIONAL: no "Draft saved" status was seen
    accountTrigger: '#mectrl_main_trigger',                       // CONFIRMED once the account control is loaded
    accountPrimary: '#mectrl_currentAccount_primary',             // CONFIRMED (loaded control)
    accountAddress: '#mectrl_currentAccount_secondary',           // CONFIRMED (loaded control; the signed-in address)
    accountAvatar: 'button span[role="img"][data-tid]'            // CONFIRMED shape: the header button before the control loads (labelled with the display name)
  })
  const PROVISIONAL_FIELDS = Object.freeze(['list.received', 'list.hasAttachments', 'open.to', 'open.cc', 'open.attachments', 'open.quoted_history', 'draft.recipients', 'draft.saved', 'draft.attachments'])
  const VERSION = 'owa-cloud-2026-11'
  const MAX_LIST = 50
  const HOME = '/mail/'            // the app's own routes all live below /mail (CONFIRMED: /mail/, /mail/inbox/id/:id)
  const ROWS_WAIT_MS = 6000        // bounded wait for a virtualised list that has not rendered its rows yet
  const APP_WAIT_MS = 10000        // chrome_mail_ready on a freshly opened tab: wait for the app to render

  const all = (root, selector) => { try { return root ? [...root.querySelectorAll(selector)] : [] } catch { return [] } }
  const one = (root, selector) => all(root, selector)[0] || null
  const attr = (element, name) => (element && typeof element.getAttribute === 'function' ? element.getAttribute(name) : null)
  const text = element => oneLine(element?.textContent || '', 1000)
  const lower = value => String(value || '').trim().toLowerCase()
  const fold = value => lower(value).replace(/[^a-z0-9]+/g, '')
  const fail = (code, message, extra = {}) => { throw Object.assign(new Error(message), { code, ...extra }) }
  const inside = (element, ancestor) => !!ancestor && (ancestor === element || ancestor.contains(element))
  const closestWithin = (element, selector, stop) => {
    for (let node = element; node && node !== stop; node = node.parentElement) { try { if (node.matches(selector)) return node } catch { return null } }
    return null
  }
  const labelled = (root, selector, label) => all(root, selector).filter(element => lower(attr(element, 'aria-label')) === lower(label))

  // A known page build: the folder tree with data-folder-name items and the top search box (both CONFIRMED).
  function versionProbe(doc) {
    const tree = one(doc, ANCHORS.folderPane)
    return tree && all(tree, ANCHORS.folderItem).some(item => item.hasAttribute?.(ANCHORS.folderName)) && one(doc, ANCHORS.searchBox) ? VERSION : null
  }
  // The loaded account control's text only; it stays inside this script (content-script isolated world).
  function accountText(doc) {
    const address = one(doc, ANCHORS.accountAddress)
    if (!address) return null
    return `${text(address)} ${attr(one(doc, ANCHORS.accountPrimary), 'aria-label') || ''} ${attr(one(doc, ANCHORS.accountTrigger), 'aria-label') || ''}`
  }
  // Returns only the verdict. Before the control is loaded the page names only the display name: unknown.
  function accountProbe(doc, expected) {
    const want = lower(expected)
    const found = want ? emails(accountText(doc) || '') : []
    if (!want || !found.length) return 'unknown'
    return found.includes(want) ? 'match' : 'mismatch'
  }
  // The header account button before the control loads: one button holding the avatar image (CONFIRMED unique on the
  // captured pages), outside the folder pane, message list and reading pane.
  function accountOpener(doc) {
    const trigger = one(doc, ANCHORS.accountTrigger)
    if (trigger) return trigger
    const buttons = [...new Set(all(doc, ANCHORS.accountAvatar).map(image => image.closest?.('button')).filter(Boolean))]
      .filter(button => !button.closest?.(`${ANCHORS.folderPane}, ${ANCHORS.messageList}, ${ANCHORS.readingPane}, [role="complementary"]`))
    return buttons.length === 1 ? buttons[0] : null
  }
  // chrome_mail_ready only: open the account menu when its text is not in the page yet, read the verdict, close it again.
  async function accountProbeOpen(ctx, expected) {
    const first = accountProbe(ctx.doc, expected)
    if (first !== 'unknown' || !lower(expected)) return first
    const opener = accountOpener(ctx.doc)
    if (!opener) return 'unknown'
    const wasOpen = attr(opener, 'aria-expanded') === 'true'
    if (wasOpen) return 'unknown'
    ctx.click(opener)
    await ctx.wait(() => accountProbe(ctx.doc, expected) !== 'unknown', 5000)
    const verdict = accountProbe(ctx.doc, expected)
    const trigger = one(ctx.doc, ANCHORS.accountTrigger)
    if (trigger && attr(trigger, 'aria-expanded') === 'true') {
      ctx.click(trigger)
      await ctx.wait(() => attr(trigger, 'aria-expanded') !== 'true', 3000)
    }
    return verdict
  }
  function navRegions(doc) {
    return [one(doc, ANCHORS.folderPane), one(doc, ANCHORS.messageList), one(doc, ANCHORS.searchScope)].filter(Boolean)
  }
  const INTERACTIVE = 'button, a, input, select, textarea, [role="button"], [role="menuitem"], [role="checkbox"], [role="switch"], [role="link"], [contenteditable="true"]'
  // A plain navigation target: a folder, a message row or the load-more control, and never a control nested inside one
  // (OWA rows carry a selection checkbox and hover buttons such as read toggle, flag and delete; those are not navigation).
  function isNavTarget(doc, element) {
    if (!element || element.nodeType !== 1) return false
    const regions = navRegions(doc)
    if (!regions.some(region => inside(element, region))) return false
    const loadMore = one(doc, ANCHORS.loadMore)
    if (loadMore && inside(element, loadMore)) return true
    const row = element.closest?.(`${ANCHORS.folderItem}, ${ANCHORS.messageItem}`)
    if (!row || !regions.some(region => region.contains(row))) return false
    for (let node = element; node && node !== row; node = node.parentElement) {
      try { if (node.matches(INTERACTIVE)) return false } catch { return false }
    }
    return true
  }

  // A route of the same mail app on the same origin (the adapter's own clicks route between these; 0.4.2).
  function sameApp(fromUrl, toUrl) {
    try {
      const from = new URL(String(fromUrl)), to = new URL(String(toUrl))
      const inApp = url => url.pathname === HOME.slice(0, -1) || url.pathname.startsWith(HOME)
      return from.origin === to.origin && !to.username && !to.password && inApp(from) && inApp(to)
    } catch { return false }
  }
  // The app has not rendered yet (a freshly opened tab): no folder tree at all.
  const pageLoading = doc => !one(doc, ANCHORS.folderPane)

  // ---- reading ------------------------------------------------------------------------------------------
  const messageItems = doc => all(one(doc, ANCHORS.messageList), ANCHORS.messageItem).filter(item => attr(item, ANCHORS.messageId))
  const rowById = (doc, id) => messageItems(doc).find(item => attr(item, ANCHORS.messageId) === id) || null
  // The list holds rows that are not rendered: no row in the DOM while the listbox names an active row that is absent.
  function rowsPending(doc) {
    const list = one(doc, ANCHORS.messageList)
    const active = String(attr(list, ANCHORS.activeRow) || '').trim()
    if (!list || !active || messageItems(doc).length) return false
    try { return !doc.getElementById?.(active) } catch { return false }
  }
  // Bounded wait for rows that are named but not rendered; never answers an unrendered list as an empty one.
  async function ensureRows(ctx) {
    ctx.stage?.('rows')
    if (!rowsPending(ctx.doc)) return
    await ctx.wait(() => !rowsPending(ctx.doc), ROWS_WAIT_MS)
    if (rowsPending(ctx.doc)) {
      fail('MAIL_LIST_NOT_READY', 'The message list has not rendered its rows yet (Chrome may not render a background tab); nothing was read. Try again in a few seconds')
    }
  }
  // The row's own read toggle (hover button), found by its title or label. It names the action, so "Mark as read" means
  // the row is unread (CONFIRMED).
  const readToggle = (item, label) => all(item, 'button').find(button => lower(attr(button, 'title')) === lower(label) || lower(attr(button, 'aria-label')) === lower(label)) || null
  // The row's accessible name is parsed defensively and only for flags; it never leaves this script.
  const rowName = item => String(attr(item, 'aria-label') || '')
  function isUnread(item) {
    if (readToggle(item, ANCHORS.markReadLabel)) return true
    if (readToggle(item, ANCHORS.markUnreadLabel)) return false
    return ANCHORS.unreadName.test(rowName(item))
  }
  const hasDirectText = element => [...(element.childNodes || [])].some(node => node.nodeType === 3 && String(node.data ?? '').trim())
  const hiddenWithin = (element, stop) => {
    for (let node = element; node && node !== stop; node = node.parentElement) {
      if (node.hasAttribute?.('hidden') || attr(node, 'aria-hidden') === 'true') return true
    }
    return false
  }
  // Leaf text spans of a row in document order, without buttons, hidden spans and the category chip.
  function rowLeaves(item) {
    return all(item, 'span').filter(span => hasDirectText(span) && !closestWithin(span, 'button, [role="button"]', item) && !hiddenWithin(span, item) && !closestWithin(span, ANCHORS.rowChip, item))
  }
  function instant(value) {
    const raw = oneLine(value || '', 60)
    if (!raw) return null
    const at = Date.parse(raw)
    return Number.isFinite(at) ? new Date(at).toISOString() : raw
  }
  function personaText(element) {
    if (!element) return null
    const shown = oneLine(element.textContent || '', 300)
    const address = emails(`${attr(element, 'title') || ''} ${attr(element, 'aria-label') || ''} ${shown}`)[0] || null
    const name = oneLine(shown.replace(/<[^>]*>/g, ' ').replace(/[<>]/g, ' '), 120)
    return address && name && lower(name) !== address ? `${name} <${address}>` : address || name || null
  }
  function summary(item, view) {
    const leaves = rowLeaves(item)
    const titled = leaves.filter(span => span.hasAttribute('title'))
    const senderSpan = titled[0] || null
    const timeSpan = titled[1] || null
    const senderIndex = senderSpan ? leaves.indexOf(senderSpan) : -1
    const untitled = leaves.filter((span, index) => !span.hasAttribute('title') && index > senderIndex)
    const timeIndex = timeSpan ? leaves.indexOf(timeSpan) : -1
    const subjectSpan = untitled.find(span => timeIndex < 0 || leaves.indexOf(span) < timeIndex) || null
    const previewSpan = [...untitled].reverse().find(span => span !== subjectSpan && (timeIndex < 0 || leaves.indexOf(span) > timeIndex)) || null
    let from = null
    if (senderSpan) {
      const address = emails(attr(senderSpan, 'title'))[0] || emails(text(senderSpan))[0] || null
      const name = oneLine(senderSpan.textContent || '', 120)
      from = address && name && lower(name) !== address ? `${name} <${address}>` : address || name || null
    }
    return {
      id: attr(item, ANCHORS.messageId),
      from,
      subject: oneLine(subjectSpan?.textContent || '', 300),
      received: timeSpan ? instant(attr(timeSpan, 'title') || timeSpan.textContent) : null,
      unread: isUnread(item),
      hasAttachments: /\bhas attachments?\b/i.test(rowName(item)) || !!one(item, ANCHORS.attachmentIcon),
      snippet: previewSpan ? cleanText(previewSpan, { view, quoteSelector: null, maxChars: 160 }).text : ''
    }
  }
  // A folder's display name: data-folder-name, else the first text span, else the title before " - ".
  function folderLabel(item) {
    const named = attr(item, ANCHORS.folderName)
    if (named && !/^h:/.test(named)) return oneLine(named, 80)
    const span = all(item, 'span').find(element => hasDirectText(element) && !hiddenWithin(element, item))
    return oneLine(span?.textContent || String(attr(item, 'title') || '').split(' - ')[0], 80) || null
  }
  const folderItems = doc => all(one(doc, ANCHORS.folderPane), ANCHORS.folderItem)
  function currentFolder(doc) {
    const selected = folderItems(doc).find(item => attr(item, 'aria-selected') === 'true')
    return selected ? folderLabel(selected) : null
  }
  function findFolder(doc, name) {
    const want = fold(name)
    if (!want) return null
    const items = folderItems(doc)
    return items.find(item => fold(attr(item, ANCHORS.folderName)) === want) || items.find(item => fold(folderLabel(item)) === want) ||
      items.find(item => fold(String(attr(item, 'title') || '').split(' - ')[0]) === want) || null
  }
  // Search results replace the message list while the folder stays selected; a later list must show the folder again,
  // so the adapter remembers (per document) that its own search is showing. PROVISIONAL: clicking the selected folder
  // leaves search (the captured search view was inconclusive).
  const searchShowing = new WeakMap()
  const listSignature = doc => messageItems(doc).map(item => attr(item, ANCHORS.messageId)).join('|')
  async function selectFolder(ctx, folder) {
    const leaveSearch = searchShowing.get(ctx.doc) === true
    if (folder === undefined && !leaveSearch) return
    const item = folder === undefined ? (findFolder(ctx.doc, currentFolder(ctx.doc) || 'inbox')) : findFolder(ctx.doc, folder)
    if (!item) fail('MAIL_FOLDER_NOT_FOUND', 'No folder with that name in the folder pane')
    if (attr(item, 'aria-selected') !== 'true') {
      ctx.click(item)
      if (!(await ctx.wait(() => attr(item, 'aria-selected') === 'true' && !!one(ctx.doc, ANCHORS.messageList), 8000))) fail('MAIL_OP_FAILED', 'The folder did not open in time')
    } else if (leaveSearch) {
      const before = listSignature(ctx.doc)
      ctx.click(item)
      await ctx.wait(() => listSignature(ctx.doc) !== before, 3000)   // same items is possible; not a failure
    }
    searchShowing.delete(ctx.doc)
  }
  function listResult(ctx, { limit, unreadOnly, since } = {}) {
    const max = Math.max(1, Math.min(MAX_LIST, Number.isFinite(limit) ? Math.floor(limit) : 25))
    const sinceMs = typeof since === 'string' ? Date.parse(since) : NaN
    let items = messageItems(ctx.doc).map(item => summary(item, ctx.view))
    if (unreadOnly === true) items = items.filter(item => item.unread)
    if (Number.isFinite(sinceMs)) items = items.filter(item => { const at = Date.parse(item.received || ''); return Number.isFinite(at) && at >= sinceMs })
    return { folder: currentFolder(ctx.doc), count: Math.min(items.length, max), truncated: items.length > max, items: items.slice(0, max) }
  }
  async function list(ctx, parameters) {
    await selectFolder(ctx, parameters.folder)
    await ensureRows(ctx)
    return listResult(ctx, parameters)
  }
  async function search(ctx, parameters) {
    await selectFolder(ctx, parameters.folder)
    await ensureRows(ctx)
    const box = one(ctx.doc, ANCHORS.searchBox)
    if (!box) fail('MAIL_OP_FAILED', 'The search box was not found')
    const before = listSignature(ctx.doc)
    ctx.setInput(box, String(parameters.query))
    ctx.submitSearch(box)
    searchShowing.set(ctx.doc, true)
    await ctx.wait(() => listSignature(ctx.doc) !== before || attr(one(ctx.doc, ANCHORS.messageList), 'data-search') === 'done', 8000)
    await ensureRows(ctx)
    return { query: oneLine(parameters.query, 200), ...listResult(ctx, parameters) }
  }
  function findItem(ctx, id) {
    const item = rowById(ctx.doc, id)
    if (!item) fail('MAIL_ITEM_NOT_FOUND', 'No message with that id in the current list; list or search first')
    return item
  }
  // The reading pane showing the selected row: role=main holding SentReceivedSavedTime and a role=document body.
  function readingPane(doc) {
    return all(doc, ANCHORS.readingPane).find(pane => one(pane, ANCHORS.readTime) && one(pane, ANCHORS.readBody)) || null
  }
  function readingPaneFor(ctx, id) {
    const pane = readingPane(ctx.doc)
    return pane && attr(rowById(ctx.doc, id), 'aria-selected') === 'true' ? pane : null
  }
  // Opens the item, reads it, and puts its unread state back when opening marked it read (Task 2.3). The restore uses
  // the row's own read toggle, so no other message can be touched.
  // The click selects the row at once, routes the page (same document) and re-renders the pane later: the pane counts
  // only once it differs from the one shown before the click (never the previous message's pane). A message that is
  // already open (its row selected, the pane showing) is read without a click. A different message opening is
  // target_changed.
  const selectedIds = doc => messageItems(doc).filter(item => attr(item, 'aria-selected') === 'true').map(item => attr(item, ANCHORS.messageId))
  // Stays in this script: compares two panes, never leaves the adapter.
  const paneSignature = pane => {
    if (!pane) return null
    const body = one(pane, ANCHORS.readBody)?.textContent || ''
    return [attr(one(pane, ANCHORS.readSubject), 'title') || '', text(one(pane, ANCHORS.readTime)), body.length, oneLine(body, 120)].join('|')
  }
  async function openItem(ctx, id) {
    await ensureRows(ctx)
    ctx.stage?.('open')
    const item = findItem(ctx, id)
    const wasUnread = isUnread(item)
    if (!(attr(item, 'aria-selected') === 'true' && readingPaneFor(ctx, id))) {
      const before = new Set(selectedIds(ctx.doc).filter(other => other !== id))
      const shown = paneSignature(readingPane(ctx.doc))
      const fresh = () => { const pane = readingPaneFor(ctx, id); return !!pane && (shown === null || paneSignature(pane) !== shown) }
      const otherOpened = () => !selectedIds(ctx.doc).includes(id) && selectedIds(ctx.doc).some(other => !before.has(other))
      ctx.click(item)
      await ctx.wait(() => fresh() || otherOpened(), 8000)
      if (!fresh()) {
        if (otherOpened()) fail('LOCAL_ACTION_TARGET_CHANGED', 'A different message opened than the one asked for; nothing was read. List again and use an id from that answer')
        fail('MAIL_OP_FAILED', 'The message did not open in time')
      }
    }
    let readStateRestored = null
    if (wasUnread) {
      const row = rowById(ctx.doc, id)
      if (row && isUnread(row)) readStateRestored = true
      else {
        const button = row ? readToggle(row, ANCHORS.markUnreadLabel) : null
        if (button) {
          ctx.click(button, { restore: true })
          readStateRestored = await ctx.wait(() => { const again = rowById(ctx.doc, id); return !!again && isUnread(again) }, 3000)
        } else readStateRestored = false
      }
    }
    return { pane: readingPaneFor(ctx, id) || readingPane(ctx.doc), wasUnread, readStateRestored }
  }
  // To and Cc from the recipient well: each group's label ("To:", "Cc:"; PROVISIONAL text) and its personas. The page
  // shows names; an address is returned only when the page shows one.
  function recipients(pane) {
    const out = { to: [], cc: [] }
    const well = one(pane, ANCHORS.readRecipients)
    if (!well) return out
    const groups = all(well, ANCHORS.recipientGroup).filter(group => one(group, ANCHORS.persona))
    groups.forEach((group, index) => {
      const label = lower(one(group, 'label')?.textContent || attr(group, 'aria-label') || '')
      const key = /^cc\b/.test(label) ? 'cc' : /^to\b/.test(label) || index === 0 ? 'to' : /^bcc\b/.test(label) ? null : 'to'
      if (!key) return
      for (const element of all(group, ANCHORS.persona)) { const value = personaText(element); if (value && !out[key].includes(value)) out[key].push(value) }
    })
    return out
  }
  function sender(pane) {
    const well = one(pane, ANCHORS.readRecipients)
    return personaText(all(pane, ANCHORS.persona).find(element => !inside(element, well)) || null)
  }
  async function open(ctx, parameters) {
    const { pane, wasUnread, readStateRestored } = await openItem(ctx, parameters.id)
    ctx.stage?.('readback')
    const body = cleanText(one(pane, ANCHORS.readBody), { view: ctx.view, quoteSelector: ANCHORS.quoteStart })
    const heading = one(pane, ANCHORS.readSubject)
    const { to, cc } = recipients(pane)
    return {
      id: parameters.id,
      from: sender(pane),
      to,
      cc,
      subject: oneLine(attr(heading, 'title') || heading?.textContent || '', 300),
      received: instant(one(pane, ANCHORS.readTime)?.textContent),
      body_text: body.text,
      ...(body.truncated ? { body_truncated: true } : {}),
      ...(body.quoted ? { quoted_history: body.quoted } : {}),
      prompt_like: body.promptLike,
      attachments: all(pane, ANCHORS.attachment).slice(0, 50).map(element => ({
        name: oneLine(attr(element, 'title') || element.textContent || '', 200),
        type: oneLine(attr(element, 'data-type') || '', 100) || null,
        size: Number.isFinite(Number(attr(element, 'data-size'))) && attr(element, 'data-size') !== null ? Number(attr(element, 'data-size')) : null,
        attId: oneLine(attr(element, 'data-attachment-id'), 200)
      })),
      wasUnread,
      readStateRestored
    }
  }

  // ---- drafts (no send path; nothing discarded) -------------------------------------------------------------
  // A compose root: the nearest ancestor of a role=textbox body that also holds ComposeSendButton (that control is a
  // landmark only; it is never clicked).
  function composeRoots(doc) {
    const roots = []
    for (const body of all(doc, ANCHORS.composeBody)) {
      for (let node = body.parentElement; node; node = node.parentElement) {
        if (one(node, ANCHORS.composeSend)) { if (!roots.includes(node)) roots.push(node); break }
      }
    }
    return roots
  }
  function draftRoot(ctx, draftId) {
    const record = ctx.drafts.get(draftId)
    if (!record || !record.root.isConnected) fail('MAIL_DRAFT_NOT_FOUND', 'That draft is no longer open on this page. It may be in Drafts already; open a new draft instead')
    ctx.stage?.('draft_id', { draftLeftBehind: true, draftId })
    return record
  }
  const field = (root, selector, label) => one(root, selector) || fail('MAIL_OP_FAILED', `The compose ${label} field was not found`)
  const recipientsText = values => (Array.isArray(values) ? values : []).map(value => String(value).trim()).filter(Boolean).join('; ')
  // Something to type: a non-blank recipient, subject or body. A blank compose would only leave an empty draft.
  const hasContent = ({ to, cc, subject, body }) => !!(recipientsText(to) || recipientsText(cc) || String(subject ?? '').trim() || String(body ?? '').trim())
  async function fill(ctx, root, { to, cc, subject, body }, { prepend = false } = {}) {
    ctx.stage?.('fields')
    if (to !== undefined) ctx.setRecipients(field(root, ANCHORS.composeTo, 'To'), recipientsText(to))
    if (cc !== undefined) {
      const ccField = one(root, ANCHORS.composeCc)
      if (ccField) ctx.setRecipients(ccField, recipientsText(cc))
      else if (recipientsText(cc)) fail('MAIL_OP_FAILED', 'The compose Cc field was not found')
    }
    if (subject !== undefined) ctx.setInput(field(root, ANCHORS.composeSubject, 'subject'), String(subject))
    if (body !== undefined) {
      const host = field(root, ANCHORS.composeBody, 'body')
      // CONFIRMED live 2026-11-30: a new compose body holds the user's signature as a direct child div#Signature.
      // Keep it and write above it (like the quoted original of a reply); verify only the text written.
      const signature = !prepend && all(host, '#Signature').some(element => element.parentElement === host)
      // A signature OWA inserts after the text was written is also left out of the check (quoteSelector).
      const options = signature ? { quoteSelector: '#Signature', prepend: true } : { quoteSelector: prepend ? ANCHORS.quoteStart : '#Signature', prepend }
      const ok = await ctx.setEditable(host, String(body), options)
      if (!ok) fail('MAIL_OP_FAILED', 'The compose body did not accept the text')
    }
  }
  // Clicks the control that opens compose and returns the new compose root; from the click on, a draft may exist.
  async function newCompose(ctx, button) {
    const before = new Set(composeRoots(ctx.doc))
    // From dispatch onward OWA may have created a draft even if no root ever renders.
    ctx.stage?.('compose_wait', { draftLeftBehind: true })
    ctx.click(button)
    let root = null
    await ctx.wait(() => { root = composeRoots(ctx.doc).find(candidate => !before.has(candidate)) || null; return !!root }, 8000)
    if (!root) fail('MAIL_OP_FAILED', 'The compose form did not open in time. OWA may already have created a draft in Drafts; check Drafts before starting another', { draftLeftBehind: true })
    return root
  }
  // Every failure after compose opened names the draft that stays in Drafts (draftLeftBehind) and its draftId.
  async function withDraft(ctx, draftId, work) {
    try { return await work() } catch (error) {
      const message = `${error?.message || 'The draft could not be completed'}. The draft is left in Drafts (draftId ${draftId}); it was not sent or discarded: check it with chrome_mail_draft_readback, fix it with chrome_mail_draft_update, or ask the person to review it`
      throw Object.assign(new Error(message), { code: error?.code === 'DEADLINE_EXCEEDED' ? 'MAIL_OP_FAILED' : error?.code || 'MAIL_OP_FAILED', stage: error?.stage, draftId, draftLeftBehind: true })
    }
  }
  // CONFIRMED (2026-11-30, 1280px window): the ribbon keeps a second "New" button inside a visibility:hidden
  // measuring copy. Hidden copies are skipped; two VISIBLE candidates stay ambiguous (no compose is opened).
  function cssHidden(doc, element) {
    if (element.hasAttribute?.('hidden') || element.closest?.('[hidden]')) return true
    const view = doc.defaultView || globalThis.window || globalThis
    let style = null
    try { style = typeof view?.getComputedStyle === 'function' ? view.getComputedStyle(element) : null } catch { style = null }
    if (style && (style.visibility === 'hidden' || style.visibility === 'collapse' || style.display === 'none')) return true
    return element.parentElement ? cssHidden(doc, element.parentElement) : false
  }
  function newMailControl(doc) {
    const shown = list => list.filter(element => !cssHidden(doc, element))
    const primary = shown(labelled(doc, 'button', 'New').filter(button => attr(button, 'aria-haspopup') !== 'true' && attr(button, 'aria-haspopup') !== 'menu'))
    if (primary.length === 1) return primary[0]
    const fallback = shown(all(doc, ANCHORS.newMailFallback).filter(element => element.tagName === 'BUTTON' && attr(element, 'aria-haspopup') !== 'true'))
    return fallback.length === 1 ? fallback[0] : null
  }
  async function draftNew(ctx, parameters) {
    if (!hasContent(parameters)) fail('MAIL_DRAFT_EMPTY', 'Give at least one of to, cc, subject or body: opening an empty compose would leave an empty draft in Drafts')
    ctx.stage?.('new_button')
    const button = newMailControl(ctx.doc)
    if (!button) fail('MAIL_OP_FAILED', 'The New control was not found; no compose was opened')
    const root = await newCompose(ctx, button)
    ctx.stage?.('draft_id')
    const draftId = ctx.newDraftId()
    ctx.stage?.('fields', { draftId })
    ctx.drafts.set(draftId, { root, inReplyTo: null })
    await withDraft(ctx, draftId, () => fill(ctx, root, parameters))
    return { draftId, saved: false, ...(one(root, ANCHORS.saveDraft) ? {} : { autosave: true }) }
  }
  function replyControl(pane, doc, replyAll) {
    const label = replyAll ? 'Reply all' : 'Reply'
    const usable = element => ['BUTTON'].includes(element.tagName) || ['menuitem', 'button'].includes(attr(element, 'role'))
    return labelled(pane, '[aria-label]', label).find(usable) || labelled(doc, '[aria-label]', label).find(element => usable(element) && !element.closest?.(ANCHORS.messageList)) || null
  }
  async function draftReply(ctx, parameters) {
    if (!String(parameters.body ?? '').trim()) fail('MAIL_DRAFT_EMPTY', 'Give the reply body: opening an empty reply would leave an empty draft in Drafts')
    const { pane, readStateRestored, wasUnread } = await openItem(ctx, parameters.id)
    ctx.stage?.('reply_button')
    const button = replyControl(pane, ctx.doc, parameters.replyAll === true)
    if (!button) fail('MAIL_OP_FAILED', 'The Reply control was not found; no reply was opened')
    const root = await newCompose(ctx, button)
    ctx.stage?.('draft_id')
    const draftId = ctx.newDraftId()
    ctx.stage?.('fields', { draftId })
    ctx.drafts.set(draftId, { root, inReplyTo: parameters.id })
    await withDraft(ctx, draftId, () => fill(ctx, root, { body: parameters.body }, { prepend: true }))
    return { draftId, inReplyTo: parameters.id, saved: false, ...(one(root, ANCHORS.saveDraft) ? {} : { autosave: true }), wasUnread, readStateRestored }
  }
  async function draftUpdate(ctx, parameters) {
    const record = draftRoot(ctx, parameters.draftId)
    await fill(ctx, record.root, parameters, { prepend: record.inReplyTo !== null })
    return { draftId: parameters.draftId, saved: false, ...(one(record.root, ANCHORS.saveDraft) ? {} : { autosave: true }) }
  }
  // Any status line of the compose root (the captured recipient wells hold empty role=status regions too).
  // CONFIRMED live 2026-11-30: OWA shows plain text 'Draft saved at <time>' inside the compose (not a role=status).
  const savedLine = root => all(root, 'div,span').filter(element => !element.children?.length && /^Draft saved at\b/i.test((element.textContent || '').trim()) && !element.closest?.(ANCHORS.composeBody)).map(element => element.textContent.trim()).slice(0, 2)
  const statusText = root => [...all(root, ANCHORS.draftStatus).map(element => element.textContent || ''), ...savedLine(root)].join('\n')
  const savedNow = root => /\bsaved\b/i.test(statusText(root))
  // With a save control (PROVISIONAL; not on the captured build) it is clicked; without one OWA saves the draft itself
  // and Sidecar cannot confirm when: saved stays false and autosave is true.
  async function draftSave(ctx, parameters) {
    const record = draftRoot(ctx, parameters.draftId)
    ctx.stage?.('save')
    const button = one(record.root, ANCHORS.saveDraft)
    if (!button) return { draftId: parameters.draftId, saved: false, autosave: true }
    const before = statusText(record.root)
    ctx.click(button)
    const saved = await ctx.wait(() => savedNow(record.root) && (statusText(record.root) !== before || !/\bsaved\b/i.test(before)), 8000)
    record.saved = saved || savedNow(record.root)
    return { draftId: parameters.draftId, saved: record.saved }
  }
  // R36 CONFIRMED (2026-11-30, occluded window): Outlook's own document-level input accepts files directly.
  // There are four inputs (image-only first); choose ONLY the first without an accept attribute. No ribbon or picker.
  const ATTACH = Object.freeze({ input: 'input[type="file"][data-testid="local-computer-filein"]',
    container: '[role="listbox"][aria-label="file attachments"]', chip: '[role="option"]' })
  function draftAttachments(root) {
    // A link inserted in the body is not an attachment. Never borrow another compose's listbox.
    const lists = all(root, ATTACH.container).filter(list => !list.closest?.(ANCHORS.composeBody))
    return lists.flatMap(list => all(list, ATTACH.chip)).slice(0, 50).map(element => {
      const label = (attr(element, 'aria-label') || '').replace(/\s+/g, ' ').trim()   // live: the real label ends with a space
      const match = /^(.*) Open (\d+(?:\.\d+)? (?:bytes?|KB|MB))$/.exec(label)
      return { name: match ? match[1] : oneLine(label, 600), sizeLabel: match ? match[2] : null,
        uploading: attr(element, 'aria-busy') === 'true', failed: /upload failed/i.test(element.textContent || label) }
    })
  }
  // Outlook formats sizes as bytes, KB or MB. Accept conventional rounded decimal or ceil-unit labels;
  // this verifies the displayed size, NOT server-side byte equality.
  const uploadSizeLabel = size => size < 1024 ? `${size} bytes` : `${Math.ceil(size / 1024)} KB`
  function matchesUploadSize(label, size) {
    const match = /^(\d+(?:\.\d+)? )(bytes?|KB|MB)$/.exec(label || '')
    if (!match?.[1]) return false
    const value = Number(match[1]), unit = match[2]
    if (/^bytes?$/.test(unit)) return value === size
    const scale = unit === 'KB' ? 1024 : 1024 * 1024
    if (size < scale || value <= 0) return false
    return value === Math.ceil(size / scale) || [0, 1, 2].some(digits => value === Number((size / scale).toFixed(digits)))
  }
  const attachmentSavedNow = root => savedNow(root) && !/\b(?:not saved|saving|unsaved|failed)\b/i.test(statusText(root))
  function activeAttachmentCompose(ctx, root) {
    const roots = composeRoots(ctx.doc)
    return root.isConnected && roots.length === 1 && roots[0] === root
  }
  async function draftAttach(ctx, parameters) {
    const record = ctx.drafts.get(parameters.draftId)
    if (!record) fail('MAIL_DRAFT_NOT_FOUND', 'That draft is not known on this page')
    const root = record.root
    let stage = 'attach_target'
    const at = value => { stage = value; ctx.stage?.(value) }
    at(stage)
    const name = parameters.fileName, encoded = parameters.fileBase64
    const size = typeof encoded === 'string' ? encoded.length / 4 * 3 - (encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0) : -1
    if (parameters.mimeType !== 'application/pdf' || !/\.pdf$/i.test(name || '') || size < 1) fail('MAIL_OP_FAILED', 'An approved local PDF is required')
    const key = JSON.stringify([name, size])
    // Source identity is private retry evidence, not a claim to have read Outlook's stored bytes.
    const sourceIdentity = await ctx.sha256(encoded)
    const attachment = { name, sizeLabel: uploadSizeLabel(size) }
    const answer = (present, extra = {}) => ({ attached: present, status: present ? 'present_after_save' : 'unverified', attachment,
      ...(!present ? { stage, pageVisible: ctx.doc.visibilityState === 'visible' } : {}), ...extra })
    record.attachmentsAttempted ||= new Set()
    const matching = () => draftAttachments(root).filter(a => a.name === name && matchesUploadSize(a.sizeLabel, size))
    const present = () => activeAttachmentCompose(ctx, root) && all(root, ATTACH.container).length === 1 && matching().length === 1 && !matching()[0].uploading && !matching()[0].failed
    if (!activeAttachmentCompose(ctx, root)) return answer(false)
    at('readback')
    if (record.attachmentBusy) return answer(false)
    if (matching().length) {
      attachment.sizeLabel = matching()[0].sizeLabel
      if (present() && record.attachmentsVerified?.get(key) === sourceIdentity && attachmentSavedNow(root)) return answer(true, { alreadyPresent: true })
      return answer(false)
    }
    if (record.attachmentsAttempted.has(key) || draftAttachments(root).some(a => !a.sizeLabel)) return answer(false)
    record.attachmentBusy = true
    let dispatched = false, saveEvidence = null
    try {
      at('attach_target')
      if (!activeAttachmentCompose(ctx, root)) return answer(false)
      at('file_input')
      const input = all(ctx.doc, ATTACH.input).find(element => !element.hasAttribute('accept'))
      if (!input?.isConnected || !input.hasAttribute?.('multiple') || input.disabled || attr(input, 'aria-disabled') === 'true') return answer(false)
      const before = statusText(root)
      // Latch BEFORE FileList assignment/change. Uncertain outcomes can never upload twice.
      record.attachmentsAttempted.add(key)
      record.saved = false
      dispatched = true
      at('upload')
      ctx.setFile(input)
      at('chip')
      await ctx.wait(() => present() || draftAttachments(root).some(a => a.failed), 30000)
      if (!present() || draftAttachments(root).some(a => a.failed)) return answer(false)
      attachment.sizeLabel = matching()[0].sizeLabel
      at('save')
      const save = one(root, ANCHORS.saveDraft)
      if (save) ctx.click(save)
      // OWA uploads an attachment straight onto the saved server draft; its save line has minute precision, so a
      // re-save in the same minute does not change it. Prefer a changed save line; otherwise accept the existing
      // 'Draft saved' line once the chip is complete and stable, and say which evidence was used.
      const changed = await ctx.wait(() => present() && attachmentSavedNow(root) && statusText(root) !== before, 8000)
      if (!changed && !(present() && attachmentSavedNow(root) && savedLine(root).length)) return answer(false)
      saveEvidence = changed ? 'save_line_changed' : 'draft_saved_line'
      at('readback')
      if (!present() || !attachmentSavedNow(root)) return answer(false)
      record.saved = true
      record.attachmentsVerified ||= new Map()
      record.attachmentsVerified.set(key, sourceIdentity)
      return answer(true, { saveEvidence })
    } catch (error) {
      if (!dispatched) throw error
      return answer(false)
    } finally {
      record.attachmentBusy = false
    }
  }
  const fieldAddresses = element => emails(`${attr(element, 'title') || ''} ${attr(element, 'aria-label') || ''} ${element?.textContent || ''}`)
  async function draftReadback(ctx, parameters) {
    const record = draftRoot(ctx, parameters.draftId)
    ctx.stage?.('readback')
    const host = field(record.root, ANCHORS.composeBody, 'body')
    const body = ctx.editableText(host, { quoteSelector: ANCHORS.quoteStart })
    const saved = record.saved === true || savedNow(record.root)
    const autosave = !one(record.root, ANCHORS.saveDraft)
    return {
      draftId: parameters.draftId,
      to: fieldAddresses(one(record.root, ANCHORS.composeTo)),
      cc: fieldAddresses(one(record.root, ANCHORS.composeCc)),
      subject: oneLine(one(record.root, ANCHORS.composeSubject)?.value ?? '', 300),
      body_sha256: await ctx.sha256(body),
      body_chars: body.length,
      attachments: draftAttachments(record.root).map(({ name, sizeLabel, uploading }) => ({ name, sizeLabel, uploading })),
      inReplyTo: record.inReplyTo,
      saved,
      ...(autosave ? { autosave: true } : {}),
      folder: saved ? 'Drafts' : null
    }
  }

  registry.register({
    id: 'outlook-web', hosts: HOSTS, home: HOME, provisional: true, version: VERSION, anchors: ANCHORS, provisionalFields: PROVISIONAL_FIELDS,
    versionProbe, accountProbe, accountProbeOpen, navRegions, isNavTarget, sameApp, pageLoading, appWaitMs: APP_WAIT_MS,
    ops: Object.freeze({ list, search, open, draftNew, draftReply, draftUpdate, draftSave, draftAttach, draftReadback })
  })
})()
