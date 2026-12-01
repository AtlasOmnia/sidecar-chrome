# Field-value redaction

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
unused provenance survives worker restart only with the same live top-frame
documentId and a complete inactive-frame probe. Changed documents, a persisted
per-tab use latch or missing epoch make it unknown. Dirty history saves are
retried before guarded decisions; a session journal preserves discovered
protection if the local save fails before restart. See the R16 cron contract for
the precise persistence and availability rules. Chrome provides no atomic activation/topology/
mutation transaction; the trigger-side final-sample gap remains.

Ported from Atlas Omnia's MIT Hermes for Chrome policy. The shared
`extension/redaction-policy.js` must be loaded; absence fails closed.

- Ordinary text/search/url inputs, textarea and contenteditable values remain
  plaintext, including empty strings. Email/tel/name/username types alone do
  not classify a field as sensitive.
- Password/hidden, cc-*, OTP/current/new-password autocomplete, payment/card/
  CVC/SSN/IBAN vocabulary, private/hidden hints and affirmative data-sensitive/
  data-private markers identify sensitive values. False/0 cannot exempt another
  sensitive signal. Ancestors, open shadow targets and frames retain the rule.
- Sensitive values/aliases become `[REDACTED]`; `<key>Meta` preserves redacted,
  original UTF-16 length and presence. Selection offsets remain numeric.
  Nested/case-varied aliases and repeat sanitization retain metadata.
- Transient known-secret pre/post-command matching also sanitizes matching
  HTML/text, aliases, arrays and errors. Identical text can be conservatively
  hidden elsewhere; no persistent secret index is stored.
- DOM HTML is cloned, not changed on the page. Current values are reflected in
  the clone; sensitive values are replaced before escaping/truncation, with
  length/presence metadata attributes.

Content-script result sanitization covers typing, field-fill, clipboard paste,
find/wait, DOM/accessibility, selection, element descriptions and errors (page
JavaScript evaluation is not available in v1). No removed Node/MCP client or virtual-workflow sanitizer exists in
this port. Guarded field-fill/paste still refuses sensitive/unsupported targets.
Locally approved low-level type may remain possible; agents must leave credentials
to the person instead of seeking this route.

Global clipboard reads (`chrome.clipboard.readText`) lack field provenance and
return metadata only. Paste without an explicit `text` argument is a clipboard
read too: it always asks and is never covered by a site grant (cron fails before
touching the clipboard). Once approved, the pasted text lands in an ordinary
field and can come back in the result like any ordinary value. Approval
previews hide all free-form arguments; safe numeric/boolean IDs and destination
origins remain. Decision logs retain no argument values or lengths.

This is **not** general DLP, OCR, a secret manager or a privacy firewall.
Screenshots contain unredacted pixels; page JavaScript evaluation is not
available in v1 and no debugger tool exists. Unrecognized fields/rendered secrets may leak. Never
reconstruct redactions or switch tools to evade them. See [Privacy](privacy.md)
and [Safety](safety.md).
