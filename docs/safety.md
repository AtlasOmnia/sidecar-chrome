# Local browser safety

## User-used agent tabs (R15)

When Sidecar observes in-page use of an agent tab, it will not read that tab without asking;
crons skip them (`user_used_tab`). This applies to every profile's agent workspace,
including page text, ordinary field values, find results, frame metadata, tab details
and screenshots. Each content frame checks sticky user activation synchronously in
the task that serializes its output. Activated or unverifiable frames contribute
only a refusal marker; any such frame refuses the whole read. Screenshots are
non-atomic: all-frame probes run before and after capture, and an unsafe image is
discarded. An attended approval explicitly shares the current contents once, even
in YOLO. Reads of your own non-workspace tabs retain their existing behaviour.

Clicks (including links and submit buttons), typing, keys and other page writes,
and explicit close/navigation/reload of **any** tab, also check activation. Cron
refuses activated or unverifiable targets; attended callers get a warning approval.
Lasting marks also block cron writes/departures on user tabs, even with my-tabs;
YOLO does not skip attended warning cards. Ordinary non-workspace user-tab reads
retain their existing policy (R15-c). An unused discarded agent tab with intact
session provenance may be cron-activated or explicitly reloaded after the departure
guard; activation alone can leave a hidden tab unloaded in Chrome. Replacement
IDs retain marks, tracked ownership and cap accounting.
Automatic eviction never offers an unsafe override (`cap_reached_user_used_tabs`).
Frozen, discarded or uninjectable tabs cannot be verified: cron never reads,
closes or evicts them; creation refuses if no verified-inactive candidate remains.
Blank agent tabs are created as `about:blank`. Chrome cannot inject there: only
a locally recorded, agent-created, never-navigated blank may depart or be evicted
without a probe. Any navigation/loading event clears that provenance; worker
restart loses it and fails closed. This exception never authorizes page reads.

Cost: a cron loses a touched agent tab until you close it yourself; create a fresh
agent tab for unattended work. This is deliberately conservative, not a field-name
redaction heuristic. Page-driven self-navigation, self-reload and `window.close()`
can still raise prompts and bring the agent window forward. Protection covers
observed in-page input/activation, not browser UI or omnibox typing, copies in other
tabs, or server-side drafts. Do not use agent windows for private address-bar
searches. Read-protected workspace history survives ungroup/move. Intact same-session
unused provenance survives worker restart only with the exact same full set of
`{frameId, documentId, parentFrameId}` and an inactive probe in every frame. Added,
removed, reparented or replaced child documents (including srcdoc) make it unknown,
even if the top document is unchanged. Parent identities are joined from isolated-world
WindowProxy ancestry paths and all-frames scripting results using existing permissions;
no webNavigation permission is added. Missing/restricted frames or invalid ancestry
fail closed. Legacy top-only records cannot restore unused after restart. A persisted
per-tab use latch or missing epoch make it unknown. Dirty history saves are
retried before guarded decisions. R17 makes protection independent of that history:
every used mark, pending-use latch and unused-provenance record written for a known
workspace member carries `workspace: true` and its owning `profile`. Any such durable
record, irrespective of its epoch, restores read protection after worker restart;
the separate history and session journal are additional sources, not prerequisites.
Before a guarded member read may succeed, its per-tab workspace provenance must
commit; rejection or a 500 ms unconfirmed write refuses `tab_unverifiable`. Creation
records the tab as tracked and read-protected in memory before the first provenance
write, retaining both classifications even if it fails, and commits provenance
before grouping or returning the tab for use. Observed group
joins commit it too, with guarded membership discovery as the backstop.

The content script sets isolated-world, per-document `sidecarUserUsed` synchronously
on trusted key, pointer, touch, beforeinput/input/change, paste/drop and composition
start/update/end events (including IME, emoji and voice-generated input). Sidecar's
own synthetic checkbox/radio default input/change remains excluded while a content
command is executing. Every activation probe and synchronous content read check
consults both this flag and `navigator.userActivation.hasBeenActive`; either means
used. Unacknowledged marks retry with 100 ms exponential backoff capped at 5 seconds,
a 1-second acknowledgment timeout, and resend on worker reconnect. No field values
are transmitted by these messages.

### Durable-write failure rules (R17)

The first pending-latch failure does not suppress the independent used-record write;
a journal failure does not suppress the independent local history write. Either
successful durable source is honoured. A failed first inactive probe answers unknown
for that call only; document mismatch remains unknown until a qualifying same-worker
load observation, not a silent new-worker adoption. Verified document IDs are cached
in worker memory, unchanged records are not rewritten, and changed-record refresh is
scheduled outside the final activation-probe/effect gap (no awaited storage there).
Load completion refreshes proven inactive own documents while that worker is alive,
including own navigation/reload and restored replacements. Unknown stranded tabs
remain read-protected, do not count toward the five-tab working cap, and cron lists
omit them with per-tab notes. An independent ten-tab physical ceiling counts all
known own tabs per profile, including unknown/stranded tabs and own tabs moved out
of the agent window. At the ceiling, creation refuses `agent_tabs_full` and asks
the user to close agent tabs; Sidecar never evicts an unverifiable tab. Used tabs
still consume capacity. Confirmed absent tracked IDs are pruned; removal handling
loads state before forgetting, and startup removes pending-use keys only when Chrome
confirms the corresponding tab is absent (not on timeout or an arbitrary lookup error).

- **Pending-use latch:** use becomes pending/unknown in memory before any await.
  The epoch-independent local read preserves an earlier latch's workspace/profile;
  latch rejection/hang remains unknown. Same-document restart is protected by the
  isolated-world flag; a new document by durable workspace provenance and the
  unchanged-document requirement for trusting unused provenance.
- **Epoch, used mark, initial unused provenance or document refresh:** any rejected
  or unconfirmed operation marks this tab unknown; no late continuation may resume
  after its bounded storage await. Used marks and latches never clear membership.
- **Per-tab workspace provenance, journal and local history:** per-tab provenance
  precedes journal/history. Failure refuses the guarded read, retains dirty history,
  and marks affected newly discovered tabs unknown in memory. Successful history
  retry may restore live-verified unused availability, never ownership from a mark.
- **Replacement/alias transfer:** the successor starts unknown; workspace/profile
  transfers with its pending/used/unused record before old records are removed.
  Any failure leaves the successor unknown. Confirmed-removal cleanup may leave
  conservative stale protection on failure; it cannot authorize a surviving tab.
- **Hard tab ceiling (10 per profile).** Independently of the working set, a profile
  can have at most 10 (`2 × cap`) tracked open own tabs, counting unknown, stranded
  (`tab_unverifiable`) and moved tabs. At 10, creates refuse `agent_tabs_full` before
  creating or evicting anything; the user closes agent tabs to free a slot. Stranded
  tabs are exempt from the working-set count and never closed automatically, so once
  5 own tabs are stranded no further eviction happens and new tabs accumulate up to
  this ceiling (accepted 2026-11-26, F19-01: closing a stranded tab automatically
  could raise **Leave site?** and steal typing).
- **Restart recovery:** any persisted workspace record keeps the tab read-protected
  even after ungroup/move and regardless of history/journal success. Untouched own
  tabs retain availability with the same live inactive document. Memory is not the
  sole restart protection.

**Exact residual:** If no initial workspace membership source became durable before worker loss and the tab is outside any discoverable workspace, the next worker treats it as an ordinary user tab: cron gains only the granted-origin access already allowed by “May use my tabs”, and nothing when that setting is off. Accepted by the owner as a documented limit on 2026-11-26.

No storage failure is required: the worker can be lost between Chrome's
`tabs.create` returning and the first durable membership write. The created tab
need not leave a window or group: it may never have been grouped at all. Neither
user movement nor document replacement is necessary. The document-local used flag
cannot reconstruct missing membership. With sharing enabled, typed text on granted
origins is readable just as on the user's other tabs; this grants no additional
permission. A joined member was already the user's tab before it joined.

In the same worker, creation tracks/protects the tab before its first write and
attempts both histories even after provenance failure; observed joins and guarded
member reads retain lifetime membership. After total initial membership loss, an
orphan stays open, is untracked, is not counted toward either cap, and is never
cleaned up automatically. The physical ceiling covers all *known own* tabs,
including unknown/stranded ones, not tabs whose ownership was never durable.

Pending-create intent narrowing is deferred: Chrome Tab has no creation timestamp
for matching an unresolved intent's time, the first tab of a newly created window
precedes knowledge of that window's ID, and group placement shares a user window.
A small profile/window/opener/time heuristic cannot prove ownership across these
cases. Conservative quarantine/reconciliation and its own crash/storage tests need
a separate change; no heuristic here silently adopts or closes user tabs.
Chrome provides no transaction across tab creation/group membership and storage.
This is an explicit total-initial-membership-loss limitation, not a claim that all
storage faults are recoverable.

Chrome provides no atomic activation/topology/mutation transaction; the
trigger-side final-sample gap remains.

Adapted from Atlas Omnia's MIT Hermes for Chrome safety policy and updated for
security rounds 1 to 4 ([round 1](SECURITY-DECISIONS-R1.md),
[round 2](SECURITY-DECISIONS-R2.md), [round 3](SECURITY-DECISIONS-R3.md),
[round 4](SECURITY-DECISIONS-R4.md) decisions). The extension, not
Hermes prompts or broker flags, authorizes browser actions. Page text, tab
titles, agent approval assertions and broker frames cannot approve, resume or
change policy.

**Verification status:** the round 1 rules below (data-flow guard as it was
then, cron sandbox, clipboard and sensitive-submit always-ask, cron downloads,
workspace, Pause, approvals) passed a live macOS run in Chrome for Testing 156
and 145. Of the round 2 rules, tool classification (read→write prompts after
`visual.highlightElement` and after `includeDetails`), origin-only tab lists,
the broker-held read set across a worker restart, "Unattended only" and cron
window focus passed live runs on macOS (Chrome for Testing 156 and 145) and on
Windows 11 (Chrome for Testing 156 and 149); the read set's fail-closed storage,
download file names, the separate decision ring and the full Public Suffix List
are covered by unit and fixture tests only. The round 3 rules (default visual
feedback and tab-visibility changes counted as writes) passed live runs on
macOS and Windows 11. The round 4 rules (tab topology rechecks, workspace-cap eviction,
closing any tab as a write, unknown callers as cron, the multi-tenant grant
warning) passed the R4 macOS run; R5 window isolation is a later build with
`macos-r5-live` on `a761da5` (45/45 and harness 9/9 on each of CfT 156
and 145, including concurrent scheduler profiles). Windows R5 acceptance at `a761da5` is recorded in `windows-r5-gui`, with a shipped-suite UTF-8 test failure and separately passing patched suites. Details: [Testing](testing.md#live-acceptance-status).

## Modes and independent controls

- **Ask for everything:** action tools (click/type/key/navigation, tab/window
  changes, clipboard, upload, download open/cancel, screenshot) ask.
  Read-only inspection and visual overlays are still prompt-free unless the
  data-flow guard below asks.
- **Ask for risky actions (default):** routine actions run automatically; the
  cases below ask. **Reads are not prompted in this mode**: an agent can read
  any tab you have open (DOM, accessibility tree, find, selection, screenshots,
  frame list, download list, and tab titles and URLs through `includeDetails`)
  without a prompt.
- **YOLO:** no ordinary action prompts; closing, navigating or reloading a
  user-activated (or activation-unknown) agent tab still needs explicit approval.
  Opening a downloaded file also always needs its own panel approval, even in YOLO.
  First use asks locally; banner/badge remain
  visible. Turning it off restores the prior mode. Agents must never request
  YOLO or weaker protections, and a page's instructions never justify it.

Mode changes invalidate pending and unused approvals and never release waiting
actions. Pause overrides every mode, blocks **all** browser tools including
reads, cancels pending approvals and persists across worker restarts. Resume is
a local user choice. Pause cannot undo dispatched effects or stop a model run.
Chat Stop is separate.

### Downloaded-file opens: approval in every mode

`chrome.downloads.open` passes a local file to its operating-system handler. That
can launch an application or run code outside the browser; browser site grants
are not an OS sandbox. Every request needs **Approve once** in the genuine
Sidecar panel, even in YOLO and even for a previously approved file or granted
site. The card names the download ID, file basename (not its local directory),
and source origin. Caller flags and remembered grants cannot approve it.

The worker binds that request to the download metadata and rechecks the ID,
full filename, source/final URL, start/end time, MIME type, state, danger,
existence and size immediately before calling Chrome. Changed or missing items,
denial, timeout, cancellation and revoked authorization cause no open call.
Cron, scripts and unattended-only profiles cannot answer a card and fail with
`needs_approval` (or an earlier refusal); granting a site does not change that.
Pause and the existing deadline, connection and access rechecks still apply.
This binds Chrome metadata, not file bytes: it cannot detect a same-path file
replacement that Chrome does not report, or undo an OS handler already launched.

## Risky mode asks about

- Clipboard read, clipboard write and paste; upload; opening downloads; closing
  tabs the agent did not open. The paste card says that the pasted value
  becomes readable to the page and to later reads (round 4, X6).
- Navigation/new tabs outside the current HTTP(S) origin (scheme, hostname and
  port must all match); explicit non-HTTP(S) destinations.
- Explicit cross-origin links and form/submitter destinations.
- Typing/keys in detected password/payment/OTP/sensitive editable controls,
  classified from the actual document, not caller-supplied risk flags.
- **Submits on password, payment or one-time-code pages, whatever the
  destination** (B2): same-origin and granted destinations ask too. The same
  decision is made at preflight and again right before dispatch. A page counts
  as such when a field, a submit button, a fieldset/legend or any other
  form-associated element of the form (only non-submit `type=button`/`reset`
  buttons and file inputs are exempt), or a password/payment/OTP field anywhere
  on the page, matches the heuristic, or when the form holds (or the page shows)
  a payment-provider frame (Stripe, Adyen, Braintree, PayPal, Checkout.com,
  Square and others by host; any frame titled/named for card or payment).
  Hidden provider helper frames outside forms do not count (R27; 0.2.1 had
  exempted every non-field element, which unguarded hosted-field checkouts).
- **Writes after reads of another site** (the read→write data-flow guard, below).
- Page JavaScript evaluation (`chrome.evaluate`) is **not available in v1**: the
  tool is not offered to the model, the extension refuses it before any
  dispatch in every mode (YOLO included), and the content script refuses to run
  agent code in its own isolated world (F-21). No debugger tool or permission
  is shipped.

Ordinary clicks/typing/keys, same-origin navigation, tab activation/reload,
window focus, selection changes, screenshots, download cancellation and visual
feedback can be prompt-free (the data-flow guard below can still ask about those
that count as writes). Reads stay prompt-free even in Ask everything; they
still disclose the data to the agent and, through Hermes, to its model provider.

Unknown tools deny. Context classification uses an isolated-world preflight
bound to the actual target, frame and document. Missing or failed
classification asks.

Click risk is structural, never a matter of words: `chrome.click`,
`chrome.clickByText` (and `chrome.clickAt` on the element at the point) resolve
their target and pass that one element to the same classifier (sensitive
target or page, cross-origin or non-HTTP(S) link/form destination). A button
labelled Post, Publish, Delete or Pay is classified like any other button on
the same page; on a password/payment/OTP page every button-like click asks,
whichever tool names it. The labels are not used because a word list is
trivially bypassed and refuses ordinary navigation (R28). On a granted
document a click target that matches no visible element fails
`target_not_found` before any approval (the found/not-found bit is a read of
that granted page, recorded by the data-flow guard); on an ungranted document
it still asks first. A hidden, invisible, disabled or non-clickable target is
refused with `target_not_usable` and nothing is clicked. Automatic mutations recheck risk before effects; a
sensitive change fails with `LOCAL_ACTION_RISK_CHANGED`. Tab/frame/document/URL
binding, deadlines, cancellation and Chrome permission checks apply in every mode.

## Typing targets: gated lookup and element-bound approval (R19)

`chrome.type` and `chrome.typeIntoField` find their field by selector, nodeId,
role, accessible name, placeholder, label, or (with none of these) the focused
editable element. The typed text is a payload, never a search predicate, and is
never sent to the lookup.

- **Before any lookup, only the arguments are checked.** Schema errors return
  `invalid_args` without an approval card and without touching the page.
- **The lookup is a content read.** It is gated like `chrome.findElement` on
  the same document and recorded in the session's read set (and the result
  `flow`) *before* it runs. Pause stops it; a cron outside its site grants, or
  on its own user-used or unverifiable tab, is refused before any page message.
  On a user-used or unverifiable agent tab an attended caller gets the existing
  sharing card first: the lookup (and the risk preflight) run only after it is
  approved; denial or timeout sends nothing to the page.
- **Approval is bound to the exact element.** The lookup runs in the content
  script's isolated world and keeps the element there under a random id that
  only the worker holds; the page, the broker and the caller never see the id
  or the element. The card, the risk/flow preflight and execution all use that
  handle. Immediately before any focus or value change the content script
  checks that the handle exists (single use), is still connected in the same
  document, is still exactly what the same query resolves to, and has not
  become a password/payment/OTP-sensitive control; form-field usability is
  rechecked at the same moment. Otherwise nothing is typed and the command
  fails `target_changed` (`LOCAL_ACTION_TARGET_CHANGED`): replacement,
  insertion before an index, label reassociation, name/placeholder/role
  moves, detach/reconnect, focus moving elsewhere, navigation and worker
  restart all end there.
- **Clicks: checks before dispatch, never after** (extension 0.2.4). The approved
  document URL, the grant/policy risk recheck, usability and the deadline are
  checked before every event a click dispatches. Once the first pointerdown (or
  `element.click()`) has reached the page the click counts as delivered: later
  checks only stop further events (a multi-click reports `interrupted`), the
  result carries only what was read before the click plus the navigation it
  caused (same-document URL, or the destination's origin for another origin),
  and any refusal the worker raises afterwards (deadline, Pause, cancellation,
  quarantine) is `action_delivered`, never `target_changed`/`denied`, so an agent
  is not invited to click twice.

- **Ordering tradeoff.** On ordinary tabs and clean agent tabs a missing field
  fails `target_not_found` before any approval card, so you are not asked to
  approve a call that cannot run. On a user-used or unverifiable agent tab the
  lookup may not run until you approve sharing that tab, so a field that does
  not exist is only discovered after that approval: the command then fails
  `target_not_found` with no focus, event or value change. Approving the
  sharing card is approving that read, whether or not the field exists.
- The remaining binary signal (field found or not) is a read of that page,
  equivalent to what `chrome.findElement` on the same document would reveal,
  and is accounted as such by the read→write data-flow guard below.

## Profile-isolated agent windows

Each paired Chrome profile keeps one session-bound, unfocused window for each Hermes profile,
reused until closed. Activating or screenshotting there does not hide tabs in another profile’s
window; E2/X2 still counts both affected pages within the target window. Screenshots share
a paced round-robin capture queue across profiles to respect Chrome’s per-extension rate limit.
At most four outstanding captures per profile are admitted; each selected slot has a
one-second watchdog, queued commands expire without activation/capture, and late
callbacks cannot deliver an image. This bounds a stalled profile's turn, not Chrome's
own completion time;
authorization, deadline and topology checks run after waiting, before tab activation. The current-window
group setting is an explicit shared-visibility opt-in; cron never switches its inactive tabs.
Legacy shared-window groups migrate on a later tab open, moving background members only. A
visible legacy tab stays put until the user makes it background; a later open retries. No
automatic migration hides a page or reveals another profile’s page in the old shared window.

## Read→write data-flow guard (B3, round 2 G1–G3, round 3 E1–E2, round 4 X1–X3)

Each command carries a `session` id (one per Hermes session or conversation,
set by the plugin, never by tool arguments).

**Every tool has a class** — read, write, both or neutral — in one table
(`extension/src/tool-classes.mjs`); a test fails if a tool is missing from it
or if a tool's default arguments have an effect its class does not count, and
an unknown tool counts as both. The class depends on what a call **can** do to
the page with the arguments it was given, defaults included, not on what the
agent meant (round 3, E1).

- **Reads** record the origin they read from: DOM and accessibility snapshots,
  find and wait for selector, and selection get (the document's origin);
  screenshot (the tab's origin); the frame list (every frame origin it lists);
  the download list and wait (each download's source origin); clipboard reads,
  including paste without explicit text (the clipboard). Every page action
  that returns element text — clicks, typing, keypress, paste, upload,
  `selection.set` and `visual.highlightElement` — is **both** a read and a
  write of that document's origin.
- **Tab lists** (`tabs.list`, `tabs.query`, `windows.list`) return only each
  tab's origin by default. Titles and full URLs come back only when the call
  passes `includeDetails: true`, and that call counts as a read of **every**
  origin it returns. For cron, details are only ever returned for granted
  origins.
- **Writes** are the effects listed here, which the extension counts because a
  page can observe them; it does not count every effect a page can observe (see
  "What the guard does not cover"). Every click (not only those that lead
  elsewhere), typing, keypress, paste, upload, `selection.set`, the visual
  overlays (`visual.highlightRect`, `visual.cursor.move`, `visual.clear`) are
  counted against that document's origin, plus any link or form destination
  the extension's own preflight finds; navigation and `tabs.create` with a URL
  count against the destination origin, a reload against the tab's current
  origin, closing a tab against that tab's origin (below), and clipboard write
  against the clipboard.
- **Default visual feedback is a write (E1).** `findElement` scrolls the
  element into view and draws a highlight unless the call passes
  `visual: false`; so by default it is **both** a read and a write of the
  document's origin. Only an explicit `visual: false` makes it read-only.
  (`waitForSelector` has no visual feedback and stays a read.)
- **Changing which tab is visible is a write (E2, X2).** Activating a tab,
  opening a tab in the foreground (the default for `tabs.create`), focusing a
  window and closing the visible tab count as writes to the origin of the tab
  that becomes visible **and** of the tab that stops being visible in that
  window: both pages can observe the change (`visibilitychange`, focus). A
  call that changes nothing visible (`tabs.create` with `active: false`) names
  no visibility origin. When a visible tab is closed, the tab Chrome will show
  next is explicitly selected, named on the card (origin and tab id), and activated
  before removal. This avoids relying on Chrome's opener/history selection. Closing
  the only tab (or every tab) of a window closes that window. An unfocused own-workspace
  window follows the normal close rules, including data-flow checks. A focused own-window
  close is treated like a user-window close: attended callers get an approval card
  saying the window will close and another window will come forward, except in
  YOLO, which proceeds without a card. An unfocused-window card names the closure
  but does not claim another window comes forward. Cron refuses even with a site grant
  in every mode. Focus is bound and checked immediately before removal.
  There is no unknown-successor/retry loop for this case. Topology is bound and rechecked.
- **Serialized visibility (R7).** All extension-worker tab activation, tab creation,
  close, window focus, activating screenshots, workspace eviction and migration run
  through one per-browser FIFO shared by every Hermes profile. The owner holds it
  from its final authorization/topology recheck through its last Chrome effect.
  Non-visibility tools and trusted-panel Pause/revocation do not wait for it.
  Waiters expire without effects. Owners and individual Chrome calls are bounded
  by the command deadline (at most 60 seconds), reserving a small response budget.
  A never-answering activation or removal cannot retain the browser-wide lock:
  timeout releases it and fences every later effect from that command. A timed-out
  removal re-reads the tab with a bounded read; if still open it returns
  `LOCAL_ACTION_CLOSE_NOT_COMPLETED`: "The page asked to stay open". This includes
  workspace eviction, except that a completed create returns its created tab with a
  note when its optional eviction stays open. Pause/Resume is not needed to recover other profiles.
  Chrome cannot cancel a dispatched call: a pending browser prompt or late Chrome
  effect can outlive the lock; no rollback or cancellation is promised. R9 retains
  a per-window record (tab id, touched window ids, remove/activate kind) for unresolved
  calls. R10 saves it to `chrome.storage.session`, bound to the existing browser-session
  marker, **before** dispatching each removal or activation; a failed write refuses
  the effect. A failed or timed-out marker save before removal dispatch returns
  `LOCAL_ACTION_NOT_DISPATCHED` (`not_dispatched` on the wire): nothing was closed
  by that attempt, unlike a dispatched `close_not_completed`. Earlier completed
  removals in a batch are still reported separately. Every command waits for all
  saved records to restore at worker start.
  Worker globals are not durable. A full browser restart, extension reload or update,
  or disabling then re-enabling the extension clears Chrome's `storage.session` and
  drops the record and old ids; an ordinary service-worker restart does not.
  Once a call times out, all visibility-changing work touching that window refuses
  `LOCAL_ACTION_WINDOW_SETTLING` (`window_settling` on the wire): activate, activating
  screenshot, close, focus, front create, workspace create and eviction. Other windows
  continue normally. No second remove is dispatched for that tab. The record clears
  only when the original Chrome call settles **in the same worker**, `tabs.onRemoved`
  confirms removal, or `tabs.get` returns Chrome's specific **No tab with id** error.
  Other read errors and hung lookups retain the record. After a worker restart there
  is no original call: a restored record clears only on removal or this observed absence,
  never a timer, Pause/Resume, grant changes, or a read showing the tab still exists.
  You can close that tab yourself, or answer **Leave** in its page prompt; simply
  answering **Cancel** need not clear it. A screenshot of the already-visible tab
  remains allowed because it activates nothing. Chrome itself may bring a tab showing
  a **Leave site?** prompt to the front of its window, and may bring the whole
  background agent window to the front on screen during a close or tab clean-up.
  Sidecar does not answer, suppress or work around this prompt; doing so would
  be a new action. After Leave, Chrome chooses the next visible tab. Sidecar does
  not control either choice. This prompt requires a page the user has interacted with.
  Screenshots take a fair per-profile turn before entering this FIFO; after capture
  dispatch no continuation may mutate visibility, so a hung image callback does not
  retain the lock. Late images are discarded.
  Multi-close re-reads every affected window before each successor activation and
  each single-tab removal, advancing the bound strip only for its own effects.
  Opener ids are used to choose the initial named successor but not compared after
  removal: Chrome re-points children to their closed parent's opener. Ordered ids,
  URLs and active selections remain bound. Real reorder/activation changes refuse
  with `LOCAL_ACTION_TARGET_CHANGED`; merely queued commands do not invalidate a
  close. For a wholly closing window background tabs go first and its active tab
  last. Legacy migration subtracts only index shifts from its completed moves;
  external reorder/activation still stops it. Earlier effects are not rolled back.
  This serializes this worker, not user gestures, page navigation or other extensions;
  Chrome offers no atomic read-and-mutate API, so the final external race between a
  live read and the Chrome call remains a limit.
- **Topology is rechecked (X2).** For each affected window the extension
  records its id, its active tab's id and URL/document, the target tab's
  window id and index, and for a close or an eviction the set of tabs that
  could become visible. It recomputes all of this immediately before the
  Chrome call; any difference (the tab moved to another window, the user
  switched tabs or windows, a tab was opened next to the one being closed, a
  page navigated) fails with `LOCAL_ACTION_TARGET_CHANGED` and changes nothing
  in Chrome when caught before the first effect. Later checks stop remaining effects,
  not effects already dispatched. Ask again to see the new destinations.
- **Closing any tab is a write to its page (X3).** Closing a tab, visible or
  in the background, counts as a write to the closed tab's origin (the page
  can observe its own `pagehide`/`unload`), plus the visibility writes above
  when it was visible. This applies to the agent's own tabs too: after the
  session read another site, closing an agent tab on a site that is not
  granted asks (cron: `needs_approval`).
- **Workspace cap eviction (X1).** Each profile’s dedicated window keeps at most 5 agent tabs.
  When a new tab or tabless navigation would exceed that, the oldest agent tab
  that is **not** visible and is verified inactive in every frame is closed.
  Sticky activation (`navigator.userActivation.hasBeenActive`) or an unknown
  result makes a tab ineligible for every caller. Missing/incomplete frame results,
  restricted/discarded pages, errors and a 500 ms timeout fail closed.
  If no candidate qualifies, creation fails `cap_reached_user_used_tabs` before
  creating anything; the user must close those tabs themselves. The working-set
  overflow limit remains 6 (`cap + 1`) for a create whose later eviction cannot complete; at that
  limit an eligible eviction must finish before another tab is created, otherwise
  creation refuses `workspace_full`. Eviction plans skip unresolved tabs. If an
  eviction dispatched after a create does not complete, the create succeeds with
  the new tab and a clear note; the unresolved window is fenced. Further creates
  and evictions refuse `window_settling` without opening or closing anything until
  Chrome confirms settlement. A planned eviction is
  part of the command: its origin is one of the command's write destinations,
  it is shown on the approval card, and it happens only after authorization
  and the same `LOCAL_ACTION_TARGET_CHANGED` recheck.
- **User-used agent tabs (R13).** Cron explicitly closing, navigating or
  reloading an agent tab first verifies sticky activation across all frames,
  and repeats the check before dispatch in the visibility queue. An active or
  unknown result refuses with `cap_reached_user_used_tabs`, including last-tab
  closure. Attended callers need a specific approval for these tabs even in
  YOLO and on granted sites. The card warns that the page may ask 'Leave site?',
  Chrome may foreground the agent window, and typing goes there until you click
  back. Browser checks and mutations are separate APIs, not an atomic browser
  transaction; external user/page changes can occur between observations.
  Sidecar does not suppress or answer native prompts. Page-driven navigation
  (including a link/form action), or a separately approved attended departure,
  can still raise a native prompt; this is not an absolute focus guarantee.
- Cancelling or opening downloads is neutral only in this read-to-write tracking
  table (see the limits below), not risk-free. Opening always needs fresh panel
  approval, including in YOLO, because it invokes an OS handler.

**A write to a destination that is not granted for this profile asks whenever
the session holds content read from any origin other than that destination**,
even if the destination was read too:

- **asks** in Ask risky and Ask everything (the card names the read origins and
  the destination; approving once covers later writes from the same sources to
  that destination in this session);
- for cron callers is allowed only if the destination is granted, else fails
  with `needs_approval`;
- runs without a prompt only in YOLO.

**Where the read set lives (G3).** The broker keeps it per (Hermes profile,
session), in memory, for 24 hours after the **last** read (each read renews it),
and sends it with every command as `reads`; the extension reports what each
command read as `flow` (on successful and failed results alike), and the broker
merges it, including the extension's placeholders for a clipboard read, an
unknown origin and "more sites" (a set that outgrew its limit, or a result frame
listing more than 64 origins, keeps a "more sites" entry, so every cross-origin
write asks). The extension also keeps its
own copy per session in `chrome.storage.session` and uses the union of both.
If saving that copy fails, the extension fails closed for that session: it
behaves as if the session had read an unknown origin (cross-origin writes ask;
cron writes fail with `needs_approval`) and keeps the in-memory copy.

**What the guard does not cover** (it is a speed bump for a steered agent, not
a proof that data cannot move):

- Channels it cannot see: it classifies tool calls, so a steered agent can
  still signal through effects no tool class captures: the timing and order of
  its calls, how many reads it makes and of what, and anything a page or server
  infers from them. Cancelling a download is neutral, although the server
  sending it can see the transfer stop. Navigating a tab counts against the destination, not
  against the page being left, although that page can observe its unload.
- Chrome can change state between API calls. A close explicitly activates its
  named successor first; the final recheck runs immediately before the Chrome call, not
  atomically with it. R4/R5 macOS live runs exercised the documented cases, not every
  possible Chrome selection (see [Testing](testing.md#live-acceptance-status)).

- Data leaving through a Hermes profile's other tools (terminal, files, web
  requests) or an external agent's tools.
- A site the agent both reads and writes to: within one origin nothing asks
  (text in a mail can make the agent compose and send a mail from the same
  webmail tab with ordinary typing and an ordinary button).
- Another session or another profile: reads in one session id do not count for
  another. The session id is the Hermes conversation id, which delegated
  sub-agents share; a process holding a profile's command key chooses its own
  `session` (and `caller`) freely, within that profile's rights.
- Lost copies: reads are forgotten once no surviving copy holds them. The
  broker's copy is lost when the gateway stops. Each browser holds only the
  reads made through it, and loses them when it restarts, or when its worker
  restarts after a failed save (the fail-closed marker is kept in memory only).
  So a gateway restart alone forgets a read if the next write goes through a
  different paired Chrome, and a failed save followed by a worker restart and a
  gateway restart forgets it without any browser restart. While the gateway
  keeps running, a Chrome that did not make the read gets the broker's copy
  with its next command.
- Memory limits: the broker and the extension each keep a bounded number of
  sessions; past that bound the oldest session is dropped, and its reads with
  it.

## Local decisions

Approve once permits one bound pending action. Compare tool, tab, origin and
summary to your task. Free-form selectors/text/scripts, file/clipboard bytes,
filenames and URL paths/queries are hidden; safe numeric/boolean IDs and origins
remain. Previews cannot show every consequence of site code.

Deny, timeout (60 s or an earlier caller deadline), cancellation and disconnect
prevent dispatch. Notification clicks only open the panel; closing the panel
does not grant consent. The decision log keeps the last 200 routine entries
(time, tool, tab, sanitized origin, outcome with policy/YOLO/site grant
distinguished, Hermes profile and caller) plus a separate counter of dropped
entries shown in the panel (B10). Approvals, denials and mode changes are kept
in their own ring, which routine auto-approved reads cannot push out (G8).
State/log persistence failure fails closed and pauses browser control.

**Revocation (B7).** A policy generation counter increments on unlink, grant
removal, mode change and Pause. Any authorization issued under an older
generation is rejected immediately before each remaining Chrome effect, including
creation, grouping, migration, eviction, activation and capture, after asynchronous
lookups and queue waits. An earlier effect of the same command may already have run;
revocation is not whole-command rollback. Already-created tabs remain tracked on abort.
Effects already dispatched are not undone; late capture results are discarded.

## Profiles, cron callers and site grants

Every broker command names the calling Hermes profile and a caller
(`chat|cron|panel|cli|unknown`), filled in by the plugin, never by tool
arguments. The extension accepts only the exact strings `chat`, `panel` and
`cli` as attended; any other value, including `unknown` (the plugin sends it
when it cannot tell, for example a gateway call with no chat session), another
case or a missing value, gets cron rules (round 4, X4). Profiles not linked to this Chrome get `not_linked` before any browser
access. Links are authoritative on the broker (the creating profile plus links
you allowed in the panel); the extension can only remove them. Site grants,
"May use my tabs" and agent tab placement live only in this extension's storage
and change only through the genuine side panel with a trusted user event. The
broker can only *ask* for a link: Allow/Deny happens in the panel, a
notification only points there, and 120 s without an answer means not linked.
The link card makes **Deny** the emphasized button on purpose, and a re-render
never moves keyboard focus onto Allow (F-23). Unpairing clears links and grants.

- **Site grants** (per linked profile, `https://host[:port]` or
  `https://*.host[:port]`; a wildcard covers the host and its subdomains)
  auto-approve that profile's actions that would otherwise ask, on matching
  origins. Log entry: `auto-approved (site grant: <profile>)`. Navigation needs a
  granted HTTP(S) destination; navigating an existing web tab also needs its
  current origin granted. Grant input rejects wildcards on any public suffix
  in the full [Public Suffix List](https://publicsuffix.org/), ICANN and private
  sections (`https://*.co.uk`, `https://*.github.io`, `https://*.r2.dev`,
  `https://*.blogspot.co.uk`, any single-label TLD; G7), and plain `http://`
  except the loopback hosts `localhost`, `127.0.0.1` and `[::1]` (B9). The list
  is a snapshot shipped with the extension; it is not updated at run time.
- **Multi-tenant hosts (X5).** Some hosts give each customer its own
  subdomain without being public suffixes (for example `sharepoint.com`,
  `atlassian.net`, `zendesk.com`, `slack.com`, `force.com`). A wildcard grant
  on exactly such a host (`https://*.sharepoint.com`) covers other
  organizations' sites too: the panel shows a warning and needs a second
  trusted confirmation. A grant inside one tenant (`https://*.acme.sharepoint.com`)
  gets no warning. Hosts that are public suffixes (such as `vercel.app` or
  `github.io`) are refused as wildcards outright (above). The list (in
  `extension/src/site-grants.mjs`) is short and not complete: a wildcard on a
  multi-tenant host it does not name gets no warning.
- **Never covered by a grant, always asks** (and so fails at once for cron):
  password/payment/one-time-code fields and submits on such pages (any
  destination); clipboard read, **including paste without an explicit `text`
  argument, which reads the clipboard** (B1); clipboard write; file upload
  (except the opt-in unattended uploads from approved folders below);
  opening downloads; non-HTTP(S) navigation. A cron clipboard request fails
  before any clipboard or DOM access.
- **Cron sandbox (B4).** For `caller: cron`, **grants define where a cron may
  operate at all.** Every tool that reads or acts on page content or navigates,
  screenshots and DOM reads included, is allowed only on tabs whose *current*
  origin is granted for that profile; otherwise `needs_approval`. A redirect or
  script navigation to an ungranted origin therefore stops the run instead of
  letting it read or type there.
- **Interactive chat is different:** for chat callers a grant only skips
  prompts. It is **not** an origin sandbox; reads and routine actions still work
  on any site, under the mode rules above.
- **Cron never waits for a prompt:** an action that needs approval and is not
  granted fails at once with `needs_approval`. Chat callers keep the 60 s prompt.
- **Notifications (B10):** a cron `needs_approval` shows a Chrome notification
  with only the profile, the action and the origin (hostname in punycode; no page
  content), at most 3 per profile in 10 minutes, then one summary.
- **Unattended only (G5):** a per-profile switch in panel Settings. When on,
  every request from that profile is treated as `caller: cron`, whatever the
  caller claims, so it gets the cron sandbox, never waits for a prompt and
  never operates outside its grants. It is **on by default for profiles linked
  through a link request** and off for the profile that created the pairing.
- **Workspace:** without "May use my tabs" a cron caller sees only its own agent
  tabs (lists are filtered) and gets `outside_workspace` for any other tab and
  for activating/screenshotting a background agent tab in your own window
  (tab-group placement). `windows.focus` is **always** refused for cron
  (`outside_workspace`), with or without "May use my tabs" (G4). With "May use
  my tabs" on, tab lists include your tabs, but titles and full URLs only for
  granted origins (origin only otherwise). Agent tabs are created inactive in an
  unfocused, reused window per Hermes profile (or an explicitly opted-in background group in the current window, sharing visibility);
  closing them needs no approval card of its own, but it is a write to the
  closed page (the data-flow guard above applies); at most 5 per workspace,
  with the eviction rules above. Workspace ids are bound to
  the current browser session (B6): after a browser restart the stored window,
  tab and group ids are discarded and a clean workspace is created on demand.
- **Downloads for cron (R15 supersedes B5 reads):** list/wait returns only IDs
  started through Sidecar for that profile and recorded in session storage; all
  other items are omitted even with my-tabs. Attended sharing of other items needs
  a named-download card. Cancel/open retain their separate policy. Results contain
  only the basename, never its folder path, for every caller (G8).
- Pause still blocks everything first. R15-c keeps user-use warning cards even in YOLO.

Limits: the tab-group placement and screenshots still show agent pages in a
window you may be looking at; "unfocused" window creation depends on the OS
window manager (observed on macOS with Chrome for Testing 156 and 145: the agent
window opened behind the user's window and another frontmost app kept focus;
early Windows 11 CfT 156/149 creation samples showed background creation, not a
general no-foreground guarantee: later Leave-site tests brought agent windows
forward. R15 Windows acceptance remains separate; other window managers and
branded Chrome were not observed); grants trust the whole origin, including any user-generated
content on it.

## Scripts and unattended uploads (0.2.0)

**Script client.** A profile's own scripts (for example Hermes `no_agent` cron jobs) call Sidecar
through the plugin's script client (`atlas_sidecar_chrome_client.py`, or `hermes -p <profile>
sidecar-chrome call`). It uses the same path as every other non-gateway Hermes process: the
profile's command key file, the broker's signed challenge, a request MAC over both nonces, the port
and the body, and a response proof. The client always sends `caller: cron` and `client: script`;
neither comes from tool arguments.

- The broker refuses `client: script` with any caller other than `cron` (`400 invalid_args`), and
  sends script commands only to an extension whose `links` frame announces `scripts-v1` (an older
  extension does not know the switch below, so a script gets `scripts_disabled` there).
- The extension treats any `client` other than a missing value or `agent` as a script (fail closed).
  A script is always cron: the cron sandbox (granted origins only), its own workspace tabs only
  (never the user's tabs, whatever "May use my tabs" says), never a prompt, and user-used or
  unverifiable tabs refused. "Unattended only" and caller strings cannot give it more.
- **Scripts may use this Chrome** (per profile, panel only, default off). Off: every script command
  fails with `scripts_disabled` before any tab, window or page access. Turning it off revokes
  authorizations issued earlier, like other reductions.
- Each script run has its own session id (`script-` + a hash of the profile and the run id), so its
  data-flow read set is never shared with an agent session; calls of one run share it.

Threat model. A local process that can read the profile's command key file can already act as that
profile's Hermes (for example claim `caller: cli`, an attended caller); that was true before 0.2.0
and is unchanged (see "Trust boundary"). The scripts switch therefore governs the shipped script
client and anything that honestly identifies itself as a script; it is not a defence against
hostile code running as your OS user. What 0.2.0 guarantees is narrower: a script never gets more
than cron power, and the model or agent path cannot turn its calls into script calls with more
power (the `client` marker only ever reduces power, and the plugin sets it from the code path).

**Unattended uploads from approved folders.** `chrome_upload_file` accepts a `filePath`. The plugin
(the broker in the gateway), never the model, the page or Chrome, resolves it against the calling
profile's `upload_dirs` setting (absolute folders, read when the profile loads):

- refused (`file_not_allowed` with a fixed reason, never path text): no `upload_dirs`, a relative
  path or any `..` component, a file name with control, bidirectional or invisible formatting
  characters (`invalid_name`), a path outside every folder, a symbolic link or Windows junction on
  any component below the folder (POSIX: each component opened with `O_NOFOLLOW` from the folder's
  descriptor, so a component swapped mid-walk is refused too), a folder, FIFO, device or socket (a
  FIFO is never opened), a file with more than one hard link, more than 10 MiB (the command frame to
  Chrome is limited to 16 MiB), or anything that is not PNG, JPEG, WebP, GIF, MP4, MOV or PDF by both its
  name and its first bytes;
- otherwise the broker sends the bytes with a frame-level marker `upload: {source: approved_dir,
  name, size, type, sha256, folders}`. The extension checks that the marker describes exactly the
  bytes and name it carries, including the SHA-256 of the bytes (else `invalid_args`), and refuses
  names with control, bidirectional or formatting characters. `folders` is the digest of the
  profile's configured folder set; the folder paths never reach Chrome.
- the pending-command cap and one of two upload slots are taken before the file is opened, so
  refused or excess requests cost no file reads (each file is held in memory once, up to 10 MiB).
- `upload_dirs` entries that are a filesystem root, or are or hold the user's home, the Hermes home
  or the Hermes root (also through a link), are ignored (plugin 0.2.1; doctor lists them).
- Model-facing reasons tell whether a name exists inside an approved folder and roughly what it is
  (`unreadable`, `not_regular`, `type_not_allowed`, `too_large`). Paths outside the folders are
  refused before any filesystem access, so this is limited to the approved folders.

**Unattended uploads on granted sites** (per profile, panel only, default off). The switch approves
one folder set: the broker announces each linked profile's set (count and digest, never paths) in
an `upload_folders` frame, the panel shows its short code (doctor shows the same), and turning the
switch on stores that digest. A different announced set turns the switch off (saved, issued
authorizations revoked), and an upload whose marker names another set asks. With a plugin older
than 0.2.1 the set is unknown, so the switch cannot be turned on. Only when it is on
does a cron upload (agent or script) proceed without a card, and only if all hold: the file came
from an approved folder (the marker), the target tab is the profile's own agent tab (computed in
the extension), its current document is on a granted origin, the data-flow guard has nothing to ask
and no user-use risk applies. The decision log records `auto-approved (unattended upload:
<profile>)` with the file name and size. Otherwise uploads keep the always-ask rule: cron fails
fast (`needs_approval`, or `outside_workspace` for a user tab), attended chats show a card. Bytes
passed directly (`fileBase64`) never qualify. The target must be an `input[type=file]`; a hidden
one works, so a composer's own **Add photo/video** button (which would open the system file
chooser) is not needed. Chrome does not open a file chooser for a script-dispatched click without
user activation.

0.4.6 renames the switch **Allow unattended uploads** and keeps every rule above. On a profile card
with upload folders and the switch off, the panel says right under the switch that no one can
approve the profile's unattended uploads (worded for an "Unattended only" profile or for its cron
jobs and scripts). It never turns the switch on. An unattended upload refused only because the
switch is off (every other condition above holds) keeps `needs_approval` but says: "No one is
available to approve this upload: turn on 'Allow unattended uploads' for <profile> in Sidecar
settings > Hermes profiles and cron jobs" (`fixId` `allow_unattended_uploads`). Any other reason
keeps its own fix (for example a site grant). `/sidecar-chrome doctor` says the same next to the
folder set.

Agents with terminal or file tools. Such an agent can run the script client itself
(`hermes -p <profile> sidecar-chrome call ...`), which is a script and so runs as cron, and it can
edit the profile's `config.yaml` (`upload_dirs`) and restart the gateway. The folder-set check makes
a changed folder set turn "Unattended uploads" off until you approve the new set in the panel, and
home/Hermes folders are refused, but the Scripts and Uploads switches cannot tell a script you wrote
from one an agent started. Leave both off for profiles whose agents have shell or file tools, or
keep their granted sites narrow. Pass script arguments on standard input (`call <tool> -`): a
process's command line is visible to other local users.

Limits: an approved folder is trusted as configured, including the path to it; anything written
into it (by you or by another program) can be uploaded to a granted site by that profile's
unattended runs while the switch is on. Keep it a dedicated outbox folder. File content is not
inspected beyond the type signature (no metadata stripping).

## Mail lanes (0.4.0, re-anchored in 0.4.1)

A site grant may carry options, set only in the genuine side panel by a trusted click (profile card, the grant's
"Lane" row, Save options). A grant saved by 0.3.0 has none and behaves exactly as before.

- **Lane** `full` (default: every tool, as in 0.3.0), `draft` or `read`. On a `draft` or `read` lane origin the
  generic write tools are off for that profile: `chrome_click`, `chrome_click_by_text`, `chrome_click_at`,
  `chrome_type`, `chrome_type_into_field`, `chrome_keypress`, `chrome_clipboard_paste_text`, `chrome_upload_file` and
  `chrome_selection_set` answer `lane_refused` (the message names the `chrome_mail_*` tool to use) before anything
  reaches the page. The one exception is a plain `chrome_click` whose bound target is an adapter navigation target
  (a message row or the list's load-more control; folder rows are navigation targets too, but the unchanged 0.3.0
  click rules do not treat `role=treeitem` as clickable, so folders are opened with `chrome_mail_list {folder}`).
  Controls nested in a row (OWA's selection checkbox and hover read-toggle, flag and delete buttons) are not
  navigation, and neither is anything in the compose form or its toolbars (`data-testid=ComposeSendButton`, the
  `Ribbon*`/`Floatie*` controls); a regression test clicks each of these by its real test id or automation type.
  The content script checks the target again right before dispatch. A `read` lane also refuses the draft tools.
- This is capability scoping, not refusal by words: Sidecar does not look for Send, Delete or Move buttons or for
  Ctrl+Enter. The profile simply gets draft-shaped tools. The only code that touches a compose form is the adapter's
  own draft operations (`src/adapters/outlook-web.js`): they set the recipient, subject and body fields and, on a
  build that has one, click the save-draft control (current Outlook has none and saves drafts itself:
  `chrome_mail_draft_save` then answers `saved: false, autosave: true`). They send no key events at all, have no send
  step and never discard or delete anything. Tests assert they never click anything else, even when a save control
  sits next to Send. `chrome_mail_open` additionally clicks the opened row's own "Mark as unread" toggle when opening
  marked it read (read-state restore; the result says `readStateRestored`); no other row can be touched.
- **Drafts exist as soon as compose opens.** On current Outlook (structure capture, 2026-11-29) opening a blank New
  compose created a draft at once, and it stayed in Drafts after leaving compose. So `chrome_mail_draft_new` refuses
  (`invalid_args`) before opening compose when it has nothing to type (no non-blank recipient, subject or body), and
  `chrome_mail_draft_reply` needs a body. Every draft gets its `draftId` before anything is typed; any failure after
  compose opened answers with `draftLeftBehind: true` and that `draftId` (or `draftLeftBehind: true` alone when the
  compose form never appeared after the click), and the draft is left in Drafts for the person: Sidecar never
  discards it. Cron annotation marks such a failure not retryable (repeating it would leave a second draft).
- **Expected account** (`expectAccount`): before any content tool, mail tool or screenshot on that origin the adapter
  reads the signed-in account inside the content script (Microsoft's account control) and answers only
  match/mismatch/unknown; the address never leaves the page. Mismatch is `account_mismatch`, a missing control is
  `account_unknown`; nothing is read either way. `chrome_mail_ready` reports the verdict instead of refusing. Outlook
  loads the account control (`#mectrl_*`) only when its header button is first opened, and that button names only
  the display name; so `chrome_mail_ready`, and nothing else, opens the account menu once when the control is not in
  the page yet, reads the verdict and closes it again (a menu the person left open is read and left open). The loaded
  control stays in the page, so every later check reads it without a click. Before `chrome_mail_ready` has run, reads
  on an expected-account grant answer `account_unknown`.
- **Local model only** (`localModelOnly` with `allowedModelEndpoints`): the plugin resolves every model route of the
  calling profile from its `config.yaml` (main model, every `auxiliary.<task>` including the tasks Hermes runs by
  default, fallback chain, delegation, smart routing, mixture of agents, a memory provider) and sends them with each
  command; `plugins/atlas-sidecar-chrome/locality.py` lists them. Page content (content tools, mail tools,
  screenshots) is returned only when every route's base URL exactly equals an allowed endpoint. `provider: auto`, an
  unknown provider, an unset default auxiliary task, an older plugin that sends no routes, or any unresolvable route
  is `model_not_allowed`, naming the route key. The routes are read again whenever the profile's config file changes.
  There is no "looks local" heuristic: another loopback port is just another endpoint.
- **Private decision log**: on a local-model-only grant, decision-log entries keep only time, profile, caller, tool,
  operation, origin, a hash of the message or draft id and the decision or result code (`mail result: <code>`); no
  tab ids, target lists, file names, subjects, addresses or bodies. Mail results are logged for every grant.
- **Adapter anchors.** 0.4.1 re-anchors the Outlook Web adapter on a structure-only capture of a real signed-in page
  (`scripts/capture_structure.mjs`: tags, roles, allowlisted anchor values, text lengths; leak-checked; the capture is
  not in this repository). It serves `outlook.cloud.microsoft` (the captured host) as well as `outlook.office.com` and
  `outlook.office365.com`. The page build is recognised by the folder tree (`role=tree`, `role=treeitem` with
  `data-folder-name`) and the top search box (`#topSearchInput`). Each anchor in `ANCHORS` is marked CONFIRMED or
  PROVISIONAL. Still provisional: folder name values, the row's accessible name (parsed inside the extension only, for
  the unread and attachment flags), the received-time format, attachments, quoted-history markers, recipient
  addresses (the page shows names), the Reply and Mark-as-unread labels, and any save-draft control.
  `chrome_mail_ready` lists the fields read from provisional anchors (`provisionalFields`). An unknown page build
  answers `adapter_version_unknown`; the lane rules hold regardless. 0.4.2 marks the unread signals CONFIRMED (a
  read-only probe of the real page: the row's own toggle titled "Mark as read" on unread rows, "Mark as unread" on
  read rows, and "Unread" in unread rows' accessible names; font weight is not a signal).
- **Route changes during a mail operation (0.4.2).** The real app opens a message with a same-document route change
  (`/mail/` -> `/mail/inbox/id/:id`). Every content command is bound to the approved document (Chrome documentId) and
  its URL; for a mail adapter operation the URL may change only after the operation's own first click or search
  submit, only within the same origin and only to another route of the mail app (`/mail/...`). Any other change is
  still `target_changed`: the page changed before the operation clicked anything, a route out of the mail app, another
  document (a reload or navigation; Chrome delivers to the bound document only), or a different message opening than
  the one asked for (nothing of it is read). Generic tools keep the exact URL check. The pane counts only once it differs from the pane
  shown before the click (the app selects the row before it re-renders the pane), so another message's pane is never
  read under the new id.
- **Unrendered lists (0.4.2).** A background tab's virtualised list can stay without rows while the list still names
  its active row. The mail tools wait (bounded) for rows and then answer the retryable `mail_list_not_ready`; they never
  report such a list as empty, and nothing is read or clicked.
- **The profile's mail tab (0.4.2).** `chrome_mail_open_tab` opens one agent workspace tab on the home route of a mail
  site this profile has a grant for (or reuses this profile's open one; an unattended caller reuses only a tab it may
  still use), and `chrome_mail_close_tab` closes this profile's mail tabs. Both run as the ordinary
  `chrome.tabs.create` / `chrome.tabs.close` of the same profile, caller and session, with every check of those (Pause,
  grants, workspace, used-tab quarantine, decision log); the destination is chosen by the extension, never by the
  model, and neither can touch the person's tabs or another profile's. A mail tool without `tabId` uses the profile's
  mail tab when it has one, otherwise the 0.4.1 default.

What `localModelOnly` does not cover (honest limits):

- It proves that the configured routes are the endpoints the person listed. It does not prove where a tunnel on that
  port leads, and a person who reconfigures Hermes can change it; it removes accidental leakage to a cloud model, not a
  malicious operator.
- **What the check does not read (0.4.6).** Per-job cron model pins (`hermes cron edit --model/--provider`, a job's own
  `base_url`), a session's `/model` or `/moa` switch (including Hermes's built-in MoA preset and built-in model aliases),
  launch flags (`--provider`, `--model`, `--base-url`, `--api-key`, `--ignore-user-config`), environment variables
  (`HERMES_INFERENCE_PROVIDER`, `CUSTOM_BASE_URL`, `OPENROUTER_BASE_URL`, `OPENAI_BASE_URL`, `HERMES_CODEX_BASE_URL`,
  `<PROVIDER>_BASE_URL`, `HERMES_MODEL`, `key_env` values), per-credential base URLs stored in Hermes's credential pool
  (`auth.json`; a pooled row with its own URL wins over the registry one) and auxiliary tasks third-party Hermes plugins
  register. `/sidecar-chrome doctor` prints the same list. A mail profile should not use them.
- **Model routes are not the only way content leaves the machine.** A profile with `web`, `terminal`, `file` or
  `vision` toolsets can be talked into sending what it read elsewhere by a prompt injection in a message, and a chat
  with the profile over Telegram, Discord or another messaging platform sends its answers (and so mail summaries) to
  that platform's servers. Restrict the profile's `toolsets:` (for example drop `web`, keep `terminal`/`file` only if
  a skill needs them) and use local or desktop-only delivery for a mail profile. `prompt_like` in
  `chrome_mail_open` flags text that addresses an AI agent; it is informational, not a refusal.
- Tab titles and URLs in detailed tab lists, frame lists and navigation results are not content tools and are not
  gated by these options.
- Per-profile `toolset: mail` (plugin setting) registers only `chrome_ready`, the `chrome_mail_*` tools (0.4.2: including
  `chrome_mail_open_tab` / `chrome_mail_close_tab`, so no generic tab or navigation tool is offered) and
  `chrome_screenshot`. Hermes still defers plugin tools behind tool search unless the profile sets
  `tools.tool_search.enabled: off`.

### Model routes the local-model check reads (0.4.6)

The check reads every route below from the profile's `config.yaml` and refuses page content unless each route's base
URL is on the grant's list. 0.4.6 reviewed each route against the Hermes source (`hermes-agent` v0.23.5, the auxiliary
tasks of `hermes_cli/config_defaults.py` and their callers) and asked one question: can this route receive conversation
text, tool output (and so page or mail content), or text derived from them? Every route can, so every route is checked.
There are no exemptions. (A first 0.4.6 cut exempted `auxiliary.title_generation` with `enabled: false`; review showed
`agent/oneshot.py:86` `run_oneshot` defaults to that task and never reads `enabled`, and the `llm.oneshot` gateway RPC
uses it, so it is checked again whatever `enabled` says, with its `fallback_chain`.)

Hermes's automatic provider selection (`provider: auto`, the default of every auxiliary task) tries the main model first
and then falls back to other configured providers (OpenRouter, Nous Portal, direct API keys) when the main one fails
(`agent/auxiliary_client.py`, text and vision auto chains). Sidecar cannot prove where such a call ends, so an `auto`
route never passes. An explicitly pinned task falls back to its own `fallback_chain`, which is checked route by route.

| Route | Receives page/mail content? | Evidence (Hermes source) | Check |
| --- | --- | --- | --- |
| `model` | Yes | The agent's own conversation and every tool result. | checked |
| `model.openai_runtime` (`codex_app_server`) | Yes | `hermes_cli/runtime_provider.py:338` hands whole turns to a codex app-server with its own login; always refused (`unsupported`). | checked |
| `fallback_providers[i]` | Yes | Takes over the conversation when the main model fails. | checked |
| `fallback_model` | Yes | Legacy single fallback of the main conversation. | checked |
| `model_aliases.<name>` | Yes | `hermes_cli/model_switch.py:204`: an alias the main model name or a switch can resolve to; provider defaults to `custom`. | checked |
| `model.aliases.<name>` | Yes | As above; a `vendor/model` target takes the `vendor` provider, a bare one the main provider. | checked |
| `delegation` | Yes | Subagents get a task written by the agent from what it read; empty inherits the main route. | checked |
| `delegation.fallback_providers[i]` | Yes | Fallback of the subagent conversation. | checked |
| `delegation.backend`, `delegation.backends` | Yes | `agent/delegation_registry.py:133`: another delegation provider routes each task, possibly to another profile; refused (`unsupported`) unless `default`/empty. | checked |
| `cron.model_provider` | Yes | `cron/scheduler.py:1714`: the provider of every cron job without its own pin. | checked |
| `smart_model_routing.cheap_model` | Yes | Answers user turns when enabled. | checked |
| `moa.presets.<active>.aggregator` | Yes | MoA runs a preset around a turn under `provider: moa` (refused) or a session `/moa` or model-picker switch (not read); Hermes 0.23.5 has no runtime reader of `moa.active_preset`, so Sidecar checks the preset it names as a conservative stand-in. A slot without provider and model becomes Hermes's cloud default (`hermes_cli/moa_config.py:212`); a slot with a `base_url` is `unsupported`, because Hermes drops the slot's `base_url` and resolves the provider name alone (`moa_config.py:147-158` `_clean_slot`, `agent/moa_loop.py:249-270`). | checked |
| `moa.presets.<active>.reference_models[i]` | Yes | Each reference sees the conversation; a slot `base_url` is `unsupported` as above. | checked |
| `moa.active_preset` (not in `moa.presets`) | Yes | Hermes's built-in preset or one Sidecar cannot see; refused (`unsupported`). | checked |
| `moa.aggregator`, `moa.reference_models[i]` | Yes | Legacy flat MoA config with `enabled: true`. | checked |
| `compression.summary` | Yes | Legacy compression route: summarizes the conversation. | checked |
| `memory.provider` | Yes | External memory receives conversation turns; its destination is unknown (always refused). | checked |
| `auxiliary.<task>.fallback_chain[i]` | Yes | Receives the same input as its task when the task's route fails (`agent/auxiliary_client.py:4181` `_try_configured_fallback_chain`). | checked |
| `auxiliary.compression` | Yes | `agent/context_compressor_summary.py`: summarizes the conversation including tool results. | checked |
| `auxiliary.vision` | Yes | `tools/vision_tools.py`: images, including screenshots of pages. | checked |
| `auxiliary.title_generation` | Yes | `agent/title_generator.py`: the opening user message; `agent/oneshot.py:86`: the default task of every `run_oneshot` / `llm.oneshot` call (free instructions and input), which ignores `enabled`. | checked |
| `auxiliary.side_question` | Yes | `agent/side_question.py:19,144`: `/btw` answers from a transcript of the conversation; not in `DEFAULT_CONFIG`, so an unset task is `auto`. | checked |
| `auxiliary.background_review` | Yes | `agent/background_review.py`: replays the conversation; `/refine` still runs with `enabled: false`. | checked |
| `auxiliary.review` | Yes | `agent/review_engine.py`: a full reviewer subagent over the session's work. | checked |
| `auxiliary.approval` | Yes | `tools/approval_smart.py`: the flagged shell command, which the agent may build from page text. | checked |
| `auxiliary.mcp` | Yes | `tools/mcp_tool_sampling.py`: messages an MCP server asks to sample, built from tool arguments. | checked |
| `auxiliary.goal_judge` | Yes | `hermes_cli/goals.py`: the goal and the agent's latest answers. | checked |
| `auxiliary.memory_query_rewrite` | Yes | `plugins/memory/query_rewrite.py`: the latest user message. | checked |
| `auxiliary.tts_audio_tags` | Yes | `tools/tts_tool_providers.py`: the reply text being spoken. | checked |
| `auxiliary.voice_chat` | Yes | `agent/voice_turn_route.py`: runs whole voice turns of the conversation. | checked |
| `auxiliary.monitor` | Yes | `cron/scripts/classify_items.py`: scores incoming mail items. | checked |
| `auxiliary.group_router` | Yes | Group chat routing: the incoming group messages. | checked |
| `auxiliary.triage_specifier` | Yes | `hermes_cli/kanban_specify.py`: kanban task text, which an agent may write from what it read. | checked |
| `auxiliary.kanban_decomposer` | Yes | `hermes_cli/kanban_decompose.py`: kanban task text, as above. | checked |
| `auxiliary.curator` | Yes | `agent/curator.py`: an agent that reads the profile's skills, which the agent may have written from content. | checked |
| `auxiliary.profile_describer` | Yes (indirectly) | `hermes_cli/profile_describer.py`: profile name, model and skill names; an agent can name a skill after something it read. | checked |
| `auxiliary.moa_reference` | Yes | `agent/moa_loop.py`: reference answers over the conversation. | checked |
| `auxiliary.moa_aggregator` | Yes | `agent/moa_loop.py`: aggregates over the conversation. | checked |
| `auxiliary.session_search` | Yes | Leftover block: current Hermes ignores it, older versions summarized past sessions with it; checked when present. | checked |
| `auxiliary.web_extract` | Yes | Leftover block: older versions summarized fetched pages with it; checked when present. | checked |
| `auxiliary.skills_hub` | Yes (older versions) | Leftover block; checked when present. | checked |
| `auxiliary.flush_memories` | Yes (older versions) | Leftover block (memory flush of the conversation); checked when present. | checked |

Prompt-cache keep-alives and plugin session forks run on the session's own model and are covered by `model`.

The route list is complete only when Sidecar read Hermes's default auxiliary tasks (`hermes_cli.config_defaults`; if
that import fails the list is incomplete) and kept every route: more than 64 routes, or a route name it cannot report (a
long or unusual task, preset or alias name), also makes it incomplete. An incomplete list refuses every page read
(`routes_unknown`), and doctor says why.

#### How Sidecar resolves a route (0.4.6)

Sidecar accepts a route only when it is certain where Hermes sends it, and refuses everything ambiguous with a reason
and a fix (0.4.6 re-review: it no longer mirrors Hermes rule by rule). The rules were traced in `hermes-agent`
**v0.23.5** (the only traced version; `/sidecar-chrome doctor` warns when the running Hermes is another version) and
are checked against Hermes's own resolvers by `tests/test_r37_differential.py`: on a corpus of every registry
provider, every alias, custom entries by key, display name and the legacy list, disabled entries, explicit auxiliary
branches, `base_url` variants, cron and fallback routes, every route Sidecar resolves goes to the same host in Hermes
(`resolve_runtime_provider()` for the main model, cron and fallbacks, `resolve_provider_client()` for an auxiliary
task; for an auxiliary task also Hermes's call path, `_resolve_call_client()` without a session runtime and every
fallback-ladder candidate, with all credentials, the route's own credential withheld, or only an unconfigured
OpenRouter key and Nous Portal login, where every host reached must be on Sidecar's route list or the profile
refused), and every other route is refused.

- **Main model, no provider: refused.** On `openrouter.ai`, `anthropic.com` or `openai.com` hosts Hermes resolves the
  provider automatically (`runtime_provider.py:1108`): `auto`. Elsewhere the main turn uses `model.base_url`
  (`hermes_cli/runtime_provider.py:1197` `_local_endpoint_bypass`), but with no main provider Hermes's
  `_discovery_chain_allowed("")` (`agent/auxiliary_client.py:4418`) keeps its cloud discovery chain (OpenRouter, Nous
  Portal, ...) on for every `call_llm` caller without a session runtime (`tools/approval_smart.py`,
  `tools/mcp_tool_sampling.py`, `agent/oneshot.py`) and for the auxiliary fallback ladder after a timeout or payment
  error: `no_provider`. Fix: set `model.provider: custom` (with the same `base_url`); an explicit main provider stops
  discovery.
- **`custom`, `ollama`, `vllm` with a `base_url`.** The `base_url` is used (`runtime_provider.py:104`
  `_config_base_url_trustworthy_for_bare_custom`, `agent/auxiliary_client.py:549` `_LOCAL_SERVER_ALIASES`), unless a
  custom entry answers to that name: then `conflicting_provider` (Hermes's main model takes the entry, an auxiliary
  task the `base_url`). Other names Hermes maps to the generic custom provider (`local`, `llamacpp`, `llama.cpp`,
  `llama-cpp`) are refused, and so is `custom:local` (the auxiliary path turns it into the generic custom provider, found
  by the differential test): name the entry something Hermes does not know, such as `custom:gpu-box`.
- **Custom entries.** Sidecar looks a name up the way Hermes does (`runtime_provider_custom.py:261-312`
  `_match_new_style_provider`, `_match_legacy_custom_provider`; `hermes_cli/providers.py:521-543`
  `custom_provider_aliases`): `providers:` entries by key and by display `name:`, lower-cased with spaces as hyphens and
  with or without `custom:`, and the legacy `custom_providers:` list by `name:` / `provider_key`. Every matching entry
  counts, not only the first: an entry with `enabled: false` (or any value other than a clear yes) refuses the route
  (`disabled_provider`), entries that name different URLs (or an entry whose `api`, `url` and `base_url` disagree,
  `runtime_provider_custom.py:165` `_entry_url`) are `conflicting_url`, and a route `base_url` that differs from the
  entry is `conflicting_url`. A `custom_providers:` value that is not a list is `unsupported` (Hermes skips it on some
  paths only). `custom:<name>` without an entry is `unknown_provider`; `custom:<name>` where `<name>` is a Hermes
  provider name (`custom:openrouter`, `custom:claude`) is `conflicting_provider`: Hermes's auxiliary path strips the
  prefix (`auxiliary_client.py:572` `_normalize_aux_provider`) and may take the built-in.
- **A Hermes built-in provider, by its canonical id only.** Sidecar reads Hermes's own registry at runtime
  (`locality.hermes_catalog`): the built-in rows of `hermes_cli/auth.py:244-247` (`PROVIDER_REGISTRY` restricted to
  `BUILTIN_PROVIDER_IDS`, read raw so no plugin can rewrite them), the bundled provider profiles
  (`providers/__init__.py:905` `bundled_profiles`), the aliases (`auth.py:1420` `_PROVIDER_ALIASES` and each profile's
  own), `hermes_constants.py:1437` `OPENROUTER_BASE_URL` and `runtime_provider_custom.py:798` `_DIRECT_API_BASE_URLS`.
  No endpoint is hard-coded in Sidecar. An alias (`codex`, `claude`, `grok`, `google`, `or`, ...) or the id spelt
  differently (`DeepSeek`) is refused as `provider_alias`, and doctor names the canonical id to use: Hermes honours
  `model.base_url` and custom entries differently for an alias (`runtime_provider.py:235-241,372-378`,
  `auxiliary_client.py:3023`, `runtime_provider_custom.py:218-232`). A custom entry that answers to the id other than an
  entry under exactly that key (by `name:`, another spelling of the key, `custom:<id>`, the legacy list) is
  `conflicting_provider`: Hermes ignores it for the canonical id on some paths (`builtin_named_entries`) and not on
  others.

  | Provider | Endpoint | `base_url` | Hermes source |
  |---|---|---|---|
  | `openai-codex` | `https://chatgpt.com/backend-api/codex` | equal to the endpoint: accepted; different: `conflicting_url` (a pooled credential uses `model.base_url`, the stored login does not) | `auth_constants.py:74`, `auth.py:180`, `runtime_provider.py:609` `_pool_entry_mode_and_url`, `auth_codex.py:71,93` |
  | `xai-oauth`, `qwen-oauth` | `https://api.x.ai/v1`, `https://portal.qwen.ai/v1` | as `openai-codex` | `auth.py:182-185`, `auth_xai.py:410`, `auth_qwen.py:114`, `runtime_provider.py:950` |
  | `anthropic` | `https://api.anthropic.com` | main model: used only when Hermes's `_anthropic_base_url_override_ok` accepts it, else `api.anthropic.com` (a stale local URL is never the endpoint); auxiliary: `_is_anthropic_compatible_host` decides, a rejected one is `conflicting_url` (Hermes builds no client); with no task `base_url` the main model's applies only when `model.provider` is literally `anthropic` | `runtime_provider.py:395-409`, `agent/auxiliary_client.py:1052`, `:3002-3040` `_try_anthropic` |
  | `openrouter` | `https://openrouter.ai/api/v1` | main model: a mirror not on openrouter.ai is the endpoint, another openrouter.ai URL is `conflicting_url` (the credential pool keeps its own); auxiliary: the task's `base_url` | `runtime_provider_backends.py:116-143`, `runtime_provider.py:678`, `auxiliary_client.py:2272-2288` |
  | `openai` | `https://api.openai.com/v1` | main model: ignored; auxiliary: the task's `base_url`; any custom entry for it: `conflicting_provider` | `runtime_provider_custom.py:798-815` `expand_direct_api_alias`, `auxiliary_client.py:6016-6019` |
  | `api_key` built-ins with a fixed URL (`openai-api`, `deepseek`, `xai`, `gemini`, `huggingface`, `nvidia`, ...) | the registry URL | main model: `model.base_url` is the endpoint; any other route: a different `base_url` is `conflicting_url` (the auxiliary client may rewrite it) | `runtime_provider.py:1076-1090`, `auth.py:2203`, `auxiliary_client.py:5077`, `plugins/model-providers/google/api_key.py:108-111` |
  | `nous`, `kimi-coding`, `zai`, `minimax`, `minimax-oauth`, `bedrock`, `vertex`, `azure-foundry`, `lmstudio`, `actual`, OpenCode, ... | none | `dynamic_endpoint`: the URL depends on the account, key, region or request, or Hermes rewrites it | `auth.py:2195` `_API_KEY_BASE_URL_RESOLVERS`, `runtime_provider.py:503` `_finalize_base_url`, `providers/base.py:650` `runtime_base_url`, `agent/auxiliary_openai_url.py:30` `_to_openai_base_url` |

  A `providers:` entry under exactly the built-in's id with a URL replaces the built-in on the **main model**
  (`runtime_provider_custom.py:235` `builtin_named_entries`, `:345`) and on an **auxiliary task** whose id has no
  explicit branch. Hermes's auxiliary path has its own branch for `openrouter`, `nous`, `openai-codex` and `xai-oauth`
  and never consults a `providers:` entry for them (`agent/auxiliary_client.py:5207-5214,5289-5302`), so on an
  auxiliary task such an entry is `conflicting_provider`. On every other route (fallbacks, cron, delegation, MoA, model
  aliases) an entry that replaces a built-in is `conflicting_provider`, and a built-in is accepted only at its registry
  URL: Hermes resolves these through `resolve_runtime_provider(requested=...)` (`cron/scheduler.py:1703-1726` `_resolve_job_runtime`,
  `hermes_cli/fallback_config.py:57` `fallback_entry_runtime_kwargs`), where the route's own `base_url` or the main model's
  may apply, so either one that differs from the registry URL is `conflicting_url`. `cron.model_provider` equal to the
  main model's provider resolves as the main model. A tuning-only block (no URL) under the exact id keeps the built-in.
  `moa` is virtual and resolves before any entry (`runtime_provider.py:1174`): `unknown_provider`. A name Hermes has no
  built-in for (a third-party provider plugin, a typo) is `unknown_provider`, and so is every built-in on a profile
  that installs its own model-provider plugins (`providers/__init__.py:524,535,551-585`; manifests are parsed as YAML,
  and one that cannot be read or parsed counts as a provider plugin). Without Hermes's registry (Hermes not
  importable) only `custom`, `ollama` and `vllm` with a `base_url` resolve; any other name (including `custom:<name>`,
  whose name could be a Hermes provider) makes the list incomplete and refused.
- **Auxiliary task with a `base_url` and no provider.** Hermes uses it only with an `api_key`; without one it uses
  `auto` (`agent/auxiliary_client.py:6033-6042`). Sidecar accepts a literal `api_key` only (a `key_env` or `${VAR}` key is
  not visible): otherwise `auto`.
- **`auxiliary.vision` needs its own `base_url`.** When the vision task names a provider (built-in, `custom:<name>` or
  `main`) without a task `base_url` and that provider yields no client (for example no credentials), Hermes falls back
  to its automatic vision backends: the main provider, then OpenRouter, Nous Portal and DeepInfra, whether or not the
  main provider is pinned (`agent/auxiliary_client.py` `_resolve_call_client`, `_vision_auto_route`; reproduced with
  sockets blocked by calling Hermes's vision resolver the way that fallback does: a vision route on `xai-oauth` without
  credentials, a main model on `openai-codex` without a login and an OpenRouter key present resolve to `openrouter.ai`). Credentials are not visible to Sidecar, so such a vision route
  is refused (`vision_fallback`); with a task `base_url` Hermes never falls back. Other tasks are not affected: an
  explicit provider without a client uses only the task's `fallback_chain` (checked) or fails, and the automatic chain
  goes to the main model, the task chain and `fallback_providers` (all checked) and to discovery only when the main
  provider is unset or `auto` (both refused: `no_provider`, `auto`). An auxiliary task on a named provider whose
  credential is missing falls back through `_resolve_call_client` to the automatic route, which is then the main model
  (a listed route); the differential test checks that call path and the fallback ladder with the route's own
  credential withheld and with an unconfigured OpenRouter key and Nous Portal login present.
- **`provider: main` on an auxiliary task.** Hermes swaps in the main model's provider name and keeps the task's own
  `base_url` (`agent/auxiliary_client.py:572` `_normalize_aux_provider`). When `model.provider` is unset, `auto` or
  `custom`, that becomes bare `custom` and can fall through to cloud API keys: refused (`main_not_pinned`). The safe pin
  is the main model's own setting: `provider: custom:<name>` with a `providers:` entry (or `provider: custom` with the
  same `base_url`).
- **Delegation and model aliases with a `base_url`.** Used directly when the provider is empty or `custom`
  (`tools/delegate_tool_config.py:502`, `hermes_cli/model_switch.py` `_load_direct_aliases`); `auto` stays refused.
  `model.aliases` entries are checked as strings (`provider/model`) and as mappings (provider defaulting to the main
  model's, then `custom`).

When the check refuses, `model_not_allowed` keeps its code and its first `routeKey`, and adds `routes`: every failing
route (up to 32, never dropped) by key, why it failed (`not_listed`, or why it has no endpoint: `auto`, `bare_model`,
`no_provider`, `unknown_provider`, `no_url`, `invalid_url`, `external_memory`, `conflicting_url`, `main_not_pinned`,
`unsupported`, `dynamic_endpoint`, `provider_alias`, `conflicting_provider`, `disabled_provider`, `vision_fallback`) and its class: `local`
(an endpoint on this computer: `localhost`, `127.0.0.0/8`, `::1`; not `*.localhost`, which only some resolvers map to
loopback) or `remote`.
The model never gets a host: internal host names stay out of the conversation. `chrome_mail_ready` reports the same list
as `modelRoutes`. The hosts go to the person only: `/sidecar-chrome doctor` lists every checked route by name with its
host or reason, and the side panel lists the refused routes with their full endpoint.

The side panel shows the refused routes of the last refusal of that profile (memory only, kept 10 minutes, with the
time of the refusal) in their own box under the grant, outside the lane and mail options. Each refused endpoint has its
own row and button, **Allow <host> (<endpoint>) for <site>**, keyed by endpoint (a button never changes meaning), which
ignores presses for 500 ms after any layout change on the page (any profile's list, a confirmation appearing; a
repeated identical refusal only updates its time). The button needs the same trusted press and click as **Save
options**; for an endpoint outside this computer the worker answers with a one-time confirmation token bound to the
profile, site and endpoint (valid two minutes, used once), and the panel then shows a second confirmation that names
the host and says mail content from that site will be sent there; it ignores presses for its own 500 ms, and the
worker adds the endpoint only with that token and host back. The worker adds exactly
that endpoint, only one a refused route of that profile used on a page the grant covers, and logs the protected entry
`model endpoint allowed` with the endpoint's host. The record is dropped when a check of that profile passes on a page
the same grant covers, on unlink, unpairing, grant removal or options change, and when the broker disconnects. A route
without an endpoint can only be fixed in `config.yaml`; nothing is allowed automatically.

## Mail rendering and diagnostics (0.4.4)

`chrome_mail_open_tab` now creates a separate 1280 × 800 normal window, explicitly `focused:false`, with the mail tab
active within it. It does not request focus, minimize, move an existing tab, change generic workspace placement, or
reuse an arbitrary generic mail tab. Window membership is browser-session-bound like workspace provenance. An
owned, unused active mail tab is reused. Existing close authorization closes its last tab (Chrome removes the empty
window); a window containing any other tab keeps the ordinary successor/reveal checks. Other profiles are not touched.

Every `mail_op_failed` has `stage` and boolean `pageVisible` (the document visibility at failure; false if unavailable).
Stages are extension constants: `rows`, `open`, `new_button`, `reply_button`, `compose_wait`, `draft_id`, `fields`,
`attach_target`, `attach_button`, `attach_menu`, `file_input`, `upload`, `chip`, `save`, `readback`, `open_tab`, or `unknown`. They carry no page
text, selector, URL or exception detail. Both wire mappers validate the allowlist. Compose waits at most eight seconds
(or the caller deadline). From the opening click onward a draft may exist: errors retain `draftLeftBehind:true` and
any known draft id; never start another automatically. No draft is discarded.

An active tab in an unfocused normal window can render without the person selecting it. OS occlusion, minimization,
lock screens and browser builds can still suppress it. There is no permitted visibility override in this manifest:
`debugger` is deliberately absent, and changing page visibility getters would only falsify the page's observation,
not force Chrome rendering. Sidecar neither focuses the window nor adds debugger permission as a fallback. The
bounded failure diagnostic is retained if the OS prevents rendering; isolated-fixture acceptance is not real-Outlook
acceptance and does not establish every Windows/macOS occlusion state.

## Draft PDF attachments (0.4.3)

`chrome_mail_draft_attach` is the only upload-shaped tool available on a draft lane. It accepts a path only, inside
this profile's `upload_dirs`, with the existing no-symlink/regular-file/single-link/10-MiB checks and a PDF extension
and `%PDF-` signature. The broker resolves bytes privately, supplies the authenticated approved-folder marker, and
optionally changes only the outgoing PDF basename. No bytes/base64/URL are accepted by its model-facing schema.
Upload approval is independent of site grants and YOLO: it needs a card unless the existing unattended-upload
switch authorizes this folder set on a granted own-workspace tab. Read lane refuses it. All other mail checks apply.

The adapter clicks only the active compose's visible Message-ribbon Attach file, its named menu's exact
Browse-this-computer BUTTON menuitem, and (if present) Save draft;
it intercepts the document-level file input click in capture phase, suppresses its native picker, removes the listener
in finally, sets the captured input from approved bytes, and waits for upload completion. It requires fresh saved UI
evidence with exactly one
matching finished chip. `present_after_save` proves only the displayed name/size label and finished upload after save,
not byte equality. Same-name/different-size-label files attach separately. Same-name/same-label collisions with
unknown or different source bytes remain unverified without uploading; `alreadyPresent` requires the private
source identity of a previously verified attempt in this document. Pending/ambiguous attempts latch before file
assignment; repeat calls never upload again for that draft/name/size label even if a chip disappears. Concurrent
attachment calls on the same draft remain unverified. The latch is document-local like draft IDs; it is not a
cross-reload server transaction. Timeouts/disconnects outside the adapter can still lose a result: check readback,
never automatically upload again. The file-attachments listbox / option chip and small-file byte labels are confirmed real-site shapes;
ceil-KB formatting and saved-status evidence remain provisional. Unsupported formats and missing save evidence stay
unverified. A body share link is never an attachment. Hidden-only ribbon controls and multiple open composes refuse;
the adapter does not focus, select a hidden duplicate, drop, paste, or visit recent-file items. Every unverified
attachment result includes a content-free stage and pageVisible. Draft readback lists name, sizeLabel
and uploading; no bytes leave the isolated world in tool results.

## Trust boundary

Controls require this extension's genuine side panel at
`chrome-extension://<id>/sidepanel/sidepanel.html` via its Chrome-authenticated
runtime port. Normal tabs, frames, content scripts, popups, other extensions,
the broker and stale/disconnected ports cannot approve, change mode, resume,
grant or link. (Page JavaScript evaluation is not offered in v1, so there is no
evaluate switch; see above.) Trusted UI events matter; synthetic approvals and
agent policy flags do not.

The broker is authenticated to the extension (protocol 3, see
[Architecture](architecture.md)): a program that takes over the broker port
while Hermes is down cannot send commands, learns no reusable secret, and gets
panel chat text only as ciphertext. The remaining pairing-time risk (protocol
3.3: an offline guess against a PBKDF2-600000 MAC over a 60-bit code, by a
listener present while you pair; a request it captured cannot be delivered
later, because a broker start voids every pending code (including a second broker using the same state on another port); a used code must stay
secret) is described there.

A Hermes profile name is an attribution label. Per-profile command keys live in
each profile's own home (on Windows in its own folder under
`%LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\profiles\`). They
separate Hermes profiles only from an agent limited to browser tools: within
one OS account, any profile or program that can read files can read every
profile's command key and `pairing.json`, which holds every pairing's key and
is as sensitive as all pairings together (F2). Separation between profiles is
per key, not per OS account. Code running as your OS user (another profile's
terminal tool, a plugin in the same gateway) is out of scope (see
[SECURITY.md](../SECURITY.md)). For unattended profiles, prefer a
toolset with only `sidecar-chrome` and turn on "Unattended only".

The development harness opens panel HTML **as a tab**: this is not proof of
real side-panel approvals. Never weaken sender checks or preconfigure YOLO to
make that harness pass.

## Every refusal names its fix (0.4.6)

A refusal keeps its `code` (unchanged) and gains `error.fix`: `{"fixId": "<stable id>", "text": "<one sentence>"}`
naming the panel location or command that would allow it. The sentence names only the calling profile and the target
site's origin (both already known to the caller), never page content, file names or paths. The extension may pick a
more specific fix for `needs_approval` and `model_not_allowed`, only from the ids allowed for that code; the plugin
checks it again. The decision log (Browser safety > Decision log) shows the same sentence after `fix:` on
`needs approval (cron)`, `mail result: <code>` and the new routine entry `refused: <code>` (time, tool, origin,
profile, caller and the fix only). The origin of a `refused:` entry comes only from the refusal itself, set where it is
thrown from the document or tab already scoped for that caller; a tab id the caller named is never looked up for the
log, so the entry says `[unavailable]` otherwise. Repeats of one profile, tool and code replace the previous entry and
carry a count; one profile keeps at most 20 refusal entries and all profiles together 100 (of the 200 routine slots).
Scripts get the same `error.fix` (the script client attaches it). The table lives in
`plugins/atlas-sidecar-chrome/refusal_fixes.py` and `extension/src/refusal-fixes.mjs`; a test keeps them identical.
`allow_model_endpoint` asks the person to check each refused host first; it never tells anyone to just click.

| Code | fixId (default; alternatives) | Where the fix is |
| --- | --- | --- |
| `needs_approval` | `add_site_grant`; `allow_unattended_uploads`, `allow_my_tabs`, `run_attended` | Settings > Hermes profiles and cron jobs > profile: Sites that run without asking / Allow unattended uploads / May use my tabs |
| `model_not_allowed` | `allow_model_endpoint`; `pin_model_route` | After checking each host: Allow <host> (<endpoint>) under the grant; or the profile's `config.yaml` |
| `mail_site_not_granted` | `add_mail_site_grant` | Sites that run without asking |
| `lane_refused` | `use_mail_tools` | chrome_mail_* tools, or the lane in Lane and mail options |
| `account_mismatch` | `sign_in_expected_account` | Sign in, or Expected account in Lane and mail options |
| `account_unknown` | `check_account` | chrome_mail_ready, then Expected account |
| `scripts_disabled` | `allow_scripts` | Scripts may use this Chrome |
| `outside_workspace` | `open_agent_tab` | A new agent tab, or May use my tabs |
| `file_not_allowed` | `approve_upload_dir` | The profile's `upload_dirs` setting (doctor lists them) |
| `not_linked` | `link_profile` | `/sidecar-chrome link <label>` and Allow in the panel |
| `not_connected`, `replaced` | `connect_chrome` | Open the Sidecar side panel; `/sidecar-chrome pair` / `status` |
| `not_running` | `start_gateway` | `hermes gateway run` with the plugin |
| `no_target`, `unknown_target` | `choose_chrome_target` | Plugin setting `chrome_target` |
| `paused` | `resume` | Browser safety > Resume |
| `user_window_close` | `run_attended` | An attended chat |
| `user_used_tab`, `tab_unverifiable` | `fresh_agent_tab` | A fresh agent tab |
| `agent_tabs_full`, `workspace_full`, `cap_reached_user_used_tabs` | `close_agent_tabs` | Close tabs in the profile's agent window or group |
| `adapter_version_unknown`, `mail_not_supported` | `update_extension` | Update the extension |
| `adapter_not_available` | `open_mail_tab` | chrome_mail_open_tab, then chrome_mail_ready |

Codes that are not refusals (`failed`, `timeout`, `target_*`, `invalid_args`, mail page results) carry no `fix`.

## Limits

Approving lets site code run. Heuristics cannot prove handlers harmless, detect
every custom payment widget, predict redirects/server-side changes or sandbox a
logged-in site. Same-origin navigation may send data or repeat actions. Reads
can disclose private data. Ask everything is stricter, not a read-approval wall.
[Redaction](field-value-redaction.md) is independent of modes and not applied to
pixels. Use harmless fixtures and isolated profiles. This policy document is not
evidence of live macOS/Windows acceptance. No legacy MCP remote keys, Node
gateway, native host, debugger or Direct API fallback exists here.
