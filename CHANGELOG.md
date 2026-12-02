# Changelog

## Unreleased — downloaded-file approval in YOLO

- `chrome.downloads.open` now always requires a fresh **Approve once** in the
  genuine panel, including YOLO. Previously YOLO downgraded the always-confirm
  classification and could open a file without asking. OS handlers may launch
  applications or execute code outside the browser. Site grants never cover it.
- The card names the download ID, basename and source origin. A private single-use
  binding rechecks the exact download metadata and current authority before Chrome
  is called. Denial, timeout, cancellation, revocation and changed targets do not
  open files; unattended callers fail instead of waiting for a card.
- Invalid modes/unknown tools still deny; other tool policies are unchanged.
  Regressions exercise the registered worker and panel-port decisions against an
  inert Chrome API fake, not real downloaded files or native OS handlers.
- YOLO confirm, banner, settings and README copy now say that cross-site
  read-to-write checks are off in YOLO and that user-tab sharing warnings still ask,
  instead of claiming every sharing safeguard remains. Download-open refusals name
  the download rather than a visible tab (same `LOCAL_ACTION_TARGET_CHANGED` code).
- Local-only candidate: no version bump, installation, release or new live receipt.

## Unreleased — Hermes YAML compatibility

- Read profile routes, plugin manifests and cron doctor configuration with Hermes's
  `hermes_yaml.safe_load`, not the optional PyYAML package. Without PyYAML, valid
  configurations were reported unreadable and ordinary plugins counted as model providers.
- Malformed, non-mapping and unreadable configuration still fails closed; unreadable
  manifests still count as possible model providers. No browser policy changes.
- Regressions use the real core parser with `yaml` imports blocked, including a separate
  test environment without PyYAML. Five regression cases fail on the reviewed baseline.

## Extension 0.4.6.2, plugin 0.4.6.2 — catalog submission

0.4.6.2: docs and metadata only; no behavior change.

- New `plugins/atlas-sidecar-chrome/README.md` for the plugin's catalog page: what it is, requirements, install (by
  catalog name or from GitHub), loading the extension zip with its checksum, pairing, approvals, site grants, cron and
  the Outlook lanes, safety links and license.
- The README, `SECURITY.md` and the status lines in the docs describe installation from the Hermes plugin catalog once
  the listing is live, or directly from GitHub, so they stay true before and after the listing.
- The broker's status and version string is now `0.4.6.2` (it still said 0.4.6 in 0.4.6.1), matching the extension
  and plugin versions.
- Internal reviewer-profile labels and an internal folder reference are replaced with neutral wording ("two independent
  security reviews", reviewer A/B); finding IDs are kept. A pairing-label test fixture is now "Mod account".
- Local suites only (macOS); no cross-platform CI, live Chrome or real-site run.

## Extension 0.4.6.1, plugin 0.4.6.1 — neutral examples

0.4.6.1: docs/tests and example text only; no behavior change.

- Real-site examples replaced with neutral ones: the x.com profile, post id and `/<profile>/status/` selectors in the
  R28/R29/R22 tests and the CHANGELOG now use `x.com/example`, `/example/status/` and a made-up post id; the subreddit
  in the R22 navigation test is `r/example`.
- The example local model endpoint is `http://127.0.0.1:8080/v1` (it used a five-digit port before; a second local endpoint
  in tests is port 8081), in tests and in the two shipped example strings: the allowed-endpoints placeholder in the side panel and
  the "a full URL like ..." message when an endpoint is not a URL.
- README: describes the published release (plugin from this repository, zip and `SHA256SUMS` on Releases; not in
  the Hermes plugin catalog yet; releases unsigned, without attestations) and a shorter license line.
- Catalog entry (`catalog/atlas-sidecar-chrome.yaml`) brought in line with 0.4.6.1: version, the 48 tools the plugin
  registers (including `chrome_ready` and the `chrome_mail_*` tools), hooks `pre_tool_call` and `pre_llm_call`, no
  required env (`API_SERVER_KEY` is optional), a current description and the still-true known issues; the draft header
  and dated evidence lines are gone, and `sha` stays TODO (the upstream catalog entry pins the published commit). A
  new test keeps the catalog's version, tools and hooks equal to `plugin.yaml` and the registered tools.
- Release-status prose: `SECURITY.md`, `docs/privacy.md`, `docs/testing.md`, `docs/architecture.md`,
  `release/README.md` and the release manifest's open items describe the published release (submitted for the Hermes
  plugin catalog; the catalog entry pins the published commit). `plugin.yaml` says 48 tools (it said 47).
- Version 0.4.6.1 for the extension and the plugin. Local suites only (macOS); no cross-platform CI, live Chrome or
  real-site run.

## Extension 0.4.6, plugin 0.4.6 — friction fixes (R37)

What broke: on a mail profile with a local-model-only Outlook grant, the model-endpoint check answered a bare
`model_not_allowed` (first for automatic-provider auxiliary routes, then for the main model's endpoint) without saying
which routes or hosts; an "Unattended only" profile with approved upload folders got `needs_approval` from
`chrome_mail_draft_attach` with nobody to approve and no mention of the switch that fixes it; other refusals did not name
the setting that would allow them.

- **Model-route scope.** Every route the check reads was reviewed against the Hermes source (table in
  `docs/safety.md`, "Model routes the local-model check reads"). All of them can receive conversation or tool output
  and stay checked. There are no exemptions (review: a first cut exempted `auxiliary.title_generation` with
  `enabled: false`, but `run_oneshot` / `llm.oneshot` use that task without reading `enabled`; it is checked again, with
  its `fallback_chain`). `provider: auto` still never passes (it can fall back to other providers). New and stricter:
  each auxiliary task's own `fallback_chain`, `auxiliary.side_question` (always), `cron.model_provider`, the preset in
  `moa.active_preset`, a non-default `delegation.backend` / `delegation.backends` (refused), every `model_aliases` /
  `model.aliases` target and `model.openai_runtime: codex_app_server` (refused).
- **`base_url` only where Hermes uses it (review).** A route's `base_url` decides its endpoint only for `custom`, `ollama`, `vllm`, a
  `providers:` entry (a different `base_url` is `conflicting_url`), an auxiliary route with a literal `api_key`, and
  delegation. An auxiliary `base_url` without provider or key is `auto`; `provider: main` while `model.provider` is
  unset, `auto` or `custom` is `main_not_pinned`. Each case cites the Hermes source in `docs/safety.md`, "How Sidecar
  resolves a route". Stricter than 0.4.5, which let all of these pass.
- **Built-in providers resolve to the endpoint Hermes calls (regression fix).** The review build refused every named or
  OAuth provider as `unknown_provider`, which broke a correctly configured profile whose main model is `openai-codex`
  with its codex endpoint on the grant's allowlist (0.4.5 accepted it). Sidecar now reads Hermes's own provider
  registry at runtime (built-in rows, bundled provider profiles, aliases; no endpoint is hard-coded) and applies a
  `base_url` only where Hermes does: `openai-codex` is `https://chatgpt.com/backend-api/codex` (a different `base_url`
  is `conflicting_url`); `anthropic` with a stale non-Anthropic `base_url` is `https://api.anthropic.com`, never the
  stale URL; `openrouter`, `openai`, `deepseek`, `xai`, `gemini` and other fixed-URL API-key providers resolve to their
  registry endpoint on the main model, auxiliary tasks, fallbacks, cron and MoA slots alike. Providers whose endpoint
  depends on the account, key, region or request (`nous`, `kimi-coding`, `minimax`, `bedrock`, `vertex`,
  `azure-foundry`, ...) are refused with the new reason `dynamic_endpoint`; `moa`, third-party provider plugins, unknown
  names, and every built-in on a profile that installs its own model-provider plugins stay `unknown_provider`; without
  Hermes's registry such a profile is incomplete (refused). A `providers:` entry's `api`, `url` and `base_url` must
  agree. Table with Hermes source citations in `docs/safety.md`. Nothing passes that 0.4.5 refused except a built-in
  route whose real endpoint is on the grant's allowlist.
- **Only what Sidecar can be certain of (re-review).** Two re-reviews found the regression fix resolving routes Hermes
  sends elsewhere: a built-in alias with a `base_url` (`grok`, `claude`, `or`, ...), an alias or `openai` shadowed by a
  custom entry matched by display `name:` or the legacy `custom_providers:` list, a disabled entry masking or masked, a
  `providers:` entry under `openrouter`, `nous`, `openai-codex` or `xai-oauth` that Hermes's auxiliary path ignores, and
  `custom:<builtin>` / `custom:local`. Sidecar no longer mirrors Hermes rule by rule; it accepts only what it can be
  certain of and refuses the rest with a reason and a fix: a built-in only under its canonical id (an alias or another
  spelling is `provider_alias`, and doctor names the id to use); custom entries looked up the way Hermes does (key,
  display name, legacy list, `custom:` forms), where any entry that answers to a built-in name other than the exact-key
  override Hermes honours on that route is `conflicting_provider`, a disabled one is `disabled_provider`, and entries
  that disagree are `conflicting_url`; fallbacks, cron, delegation, MoA and model aliases accept a built-in only at its
  registry URL; `model.aliases` mappings are checked; without Hermes's registry only `custom`, `ollama` and `vllm` with
  a `base_url` resolve. Plugin manifests are parsed as YAML (an unreadable one counts as a provider plugin) and a
  manifest edited in place is noticed. A differential test runs Hermes's own `resolve_runtime_provider()` and
  `resolve_provider_client()` on a 900-case corpus (fake keys, sockets blocked, scratch home) and requires every route
  Sidecar resolves to go to the same host in Hermes. The traced Hermes version (0.23.5) is stated; doctor warns on
  another. Still supported: a main model on `openai-codex` with its codex endpoint allowed and every other route on
  `custom` with a local `base_url`. Found while verifying: `auxiliary.vision` without its own `base_url` falls back in
  Hermes to automatic vision backends (OpenRouter, Nous Portal, DeepInfra) when its provider has no credentials, even
  with a pinned main model; such a vision route is now refused as `vision_fallback`. Stricter than the review build everywhere; the only route that passes and 0.4.5
  refused remains a built-in under its canonical id whose real endpoint is on the grant's allowlist.
- **Final check.** A main model with a `base_url` and no `model.provider` is now refused (`no_provider`; fix: set
  `model.provider: custom`): with no main provider Hermes keeps its cloud discovery chain (OpenRouter, Nous Portal) on
  for `call_llm` callers without a session and for the auxiliary fallback ladder, so a fully local profile could still
  reach a cloud host. A MoA preset slot with a `base_url` is `unsupported` (Hermes drops it and resolves the provider
  name alone). The differential test now also follows each auxiliary route through Hermes's call path
  (`_resolve_call_client` with no session runtime, then every fallback-ladder candidate) with all credentials, with
  the route's own credential withheld, and with only an unconfigured OpenRouter key and Nous Portal login: every host
  reached is on Sidecar's route list or Sidecar refuses the profile; an explicit main provider (`custom`,
  `openai-codex`) blocks discovery. Panel: a link-request card and a profile card added or removed arm the 500 ms
  guard. Worker: a wrong host spends the confirmation token, and clearing a profile's refused routes revokes its
  tokens. The differential test skips when Hermes is not fully importable. Stricter than before; nothing relaxed.
- **Fail closed (review).** The route list is incomplete (every page read refused, doctor says why) when Hermes's
  default auxiliary tasks cannot be read, when there are more than 64 routes, or when a route name cannot be reported.
- **Failing-route diagnostics.** `model_not_allowed` keeps its code and first `routeKey` and adds `routes`: every failing
  route (up to 32, never dropped) by key, reason (`not_listed`, `auto`, `bare_model`, `no_provider`, `unknown_provider`,
  `no_url`, `invalid_url`, `external_memory`, `conflicting_url`, `main_not_pinned`, `unsupported`, `dynamic_endpoint`,
  `provider_alias`, `conflicting_provider`, `disabled_provider`, `vision_fallback`, `unresolved`, `routes_unknown`) and class (`local` = this computer, `remote`). The model never gets a host (review); `chrome_mail_ready`
  returns the same list (`modelRoutes`). `/sidecar-chrome doctor` lists every checked route by name with its host or
  reason and what the check does not read (per-job cron pins, `/model` and `/moa` switches, launch flags, environment
  variables).
- **Allow <host> (<endpoint>) for <site>.** Under a local-model-only grant the panel lists the refused routes of the
  profile's last refusal (memory only, 10 minutes, with its time) in their own box, outside the lane and mail options,
  which no longer open themselves. Each refused endpoint has its own row and button naming the exact host and endpoint,
  keyed by endpoint, ignoring presses for 500 ms after any layout change on the page (re-review: page-wide, and a
  repeated identical refusal only updates its time). It needs the same trusted press and click as Save options, and a
  host outside this computer needs a second trusted confirmation that names it and says mail content will be sent
  there: the worker issues a one-time token bound to profile, site and endpoint (two minutes, once) and adds the
  endpoint only with that token and host back; the confirmation ignores presses for its own 500 ms. Only `localhost`,
  `127.0.0.0/8` and `::1` count as this computer (not `*.localhost`). The worker adds only an endpoint a refused route of that
  profile used on a page the grant covers, revokes issued authorizations like any options change, and logs the
  protected decision `model endpoint allowed` with the endpoint's host. The record is dropped when a check passes on a
  page the same grant covers, on unlink, unpairing, grant removal or options change, and on broker disconnect. Routes
  without an endpoint can only be fixed in `config.yaml`. Nothing is allowed automatically.
- **Unattended uploads.** The switch is now named **Allow unattended uploads** (default off; same folder-set binding).
  A profile card with upload folders and the switch off says right there that no one can approve its uploads. An
  unattended upload refused only because the switch is off keeps `needs_approval` but says "No one is available to approve
  this upload: turn on 'Allow unattended uploads' for <profile> in Sidecar settings > Hermes profiles and cron jobs";
  doctor says the same next to the folder set. No rule is relaxed.
- **Every refusal names its fix.** 25 refusal codes gain `error.fix` (`fixId` + one sentence naming the panel location
  or command; table in `docs/safety.md`), for agent tools and scripts alike (review: the script client attaches it too).
  Codes are unchanged. The sentence carries only the calling profile and the site origin; `allow_model_endpoint` asks
  the person to check each host first and never says to just click. The decision log shows the fix on
  `needs approval (cron)`, `mail result: <code>` and a new routine entry `refused: <code>` (time, tool, origin, profile,
  effective caller, fix; no tab ids, targets, files or content). Review: that origin comes only from the page already
  scoped for the command (never from a tab id the caller named; otherwise `[unavailable]`), repeats of one profile, tool
  and code collapse into one entry with a count, and refusal entries are capped per profile (20) and in total (100), so
  no caller can push other entries out. `site grant options changed` is now a protected decision. The stale cron
  remediation label "Sites cron jobs may use" now matches the panel ("Sites that run without asking").
- Still refused: every route that can receive content and is not on the grant's list, `auto` routes, unresolved routes,
  missing or incomplete route lists, uploads without the switch on unattended runs, and everything refused before.
- Tests: new `test_r37_friction.py` (plugin), `r37-friction.test.js` (extension) and `access-ui.test.mjs` with a minimal
  panel DOM (side panel). On the 0.4.5 code the new tests failed first: plugin 13 of 17 with only the new table module
  copied in (the 4 that pass exercise that module alone; without it the file does not import), extension 8 of 8, side
  panel 3 of 4 (the passing one guards the existing trusted-press rule). Two existing
  assertions were widened for the new fields (`resolve_routes` result shape; the private-log key list now allows `fixId`
  and `fix`). Review fixes: new `test_r37_review.py`, `r37-review.test.js` and `access-ui-review.test.mjs` replay both
  security reviews' probes; on the first 0.4.6 cut they failed 18 of 18 (plugin), 7 of 8 (extension; the passing one
  checks that lane refusals keep their page origin) and 6 of 6 (side panel). First-cut R37 tests whose behaviour the
  review changed were updated (no exemption, route `class` instead of `host`, the remote-host confirmation, the
  `side_question` route in fixtures). Re-review fixes: new `test_r37_certain.py`, `test_r37_differential.py`
  (plugin), `r37-rereview.test.js` (extension) and `access-ui-rereview.test.mjs` (side panel); on the regression-fix
  build (`9a1a239`) the differential found 231 routes where Sidecar named an endpoint Hermes does not use, and the new
  tests failed 18 (plugin, with Hermes importable), 5 of 5 (extension) and 4 of 4 (side panel); the `vision_fallback`
  tests failed 2 of 3 (plugin), 1 (extension) and 1 (side panel) before that rule. Tests whose behaviour
  the re-review changed were updated (`custom:gpu-box` instead of `custom:local`, the one-time confirmation token). The
  Windows-only `ScriptFix` failure was a test fixture pointing at a Hermes home that did not exist; the test now
  creates one. Local suites only (macOS); no cross-platform CI and no live Chrome or real-site run for this candidate.

## Extension 0.4.5, plugin 0.4.5 — direct background Outlook attachments (R36 final)

- The ribbon becomes an inert CSS-hidden measuring copy in an occluded window. Attach now assigns approved PDF
  bytes directly to Outlook's first `input[type=file][data-testid=local-computer-filein]` without an `accept`
  attribute (the image-only first input is skipped). No ribbon, menu, picker interception, paste or drop is used.
- Require the target compose to be connected and the document's only compose (`attach_target` otherwise).
  Verify exactly one finished name/size option in that compose's `file attachments` listbox, then fresh saved
  evidence. Byte, KB and MB labels are parsed for attach and readback; missing/busy/ambiguous chips stay
  unverified at `chip`. Display-size evidence is not server byte equality.
- Preserve approved upload directories, PDF/source checks, upload approval, account/lane/model/workspace guards,
  no-duplicate attempt latches and source-bound alreadyPresent. Only the diagnostic allowlist/tool copy changes
  in the plugin; versions stay 0.4.5 for this unshipped candidate amendment.
- Normalize whitespace in attachment chip labels, including Outlook's trailing space. Recognize the compose-local
  `Draft saved at <time>` line as saved-draft evidence and report `saveEvidence` (`save_line_changed` or
  `draft_saved_line`) on successful attach; missing or uncertain evidence remains unverified.
- Preserve compose `#Signature` while writing and verifying the body above it, including a signature added late.
  Signature text is not counted as the requested body. Fixtures cover signatures present on open and added late.
- Mail windows are 1280 × 800, normal and unfocused, so Outlook can render its compose. Skip the CSS-hidden duplicate
  New button; require a usable command. Allowlisted failure stages retain `draftLeftBehind`, known draft ids and
  `pageVisible` diagnostics without exposing page/account content or weakening lane/account/model/workspace guards.
- Final code suites passed on macOS, Linux Docker and Windows SSH with Python 3.11/3.13: extension 1043/1043,
  side panel 43/43 and all three vendor pins in every lane. Python platform skips are recorded in the final receipt.
- Real Outlook acceptance supplied by the supervising operator on the final extension code: open_tab ok; ready
  ready/match/modelEndpoints allowed; draft_new ok; draft_attach attached:true, present_after_save,
  saveEvidence:save_line_changed; draft_readback saved:true with the attachment and correct subject; close_tab ok.
  Nothing sent. This supersedes the earlier real-site attachment HOLD for this exact build, not a general claim of
  hidden/occluded-window acceptance. The release task did not repeat live actions or install either component.

## Extension 0.4.4, plugin 0.4.4 — mail rendering and safe failure stages (R35)

- A newly opened mail tab gets its own 640 × 720 normal window (`focused:false`), with its tab active inside that
  window. It is reused while still owned, unused and active. Generic workspace placement and other profiles do not
  change. Closing the owned last tab closes its window; no window-focus or minimize call is used.
- Outlook can defer compose rendering in hidden tabs. The isolated R35 fixture gates list/compose rendering on
  visibility and animation frames. Five new extension tests failed first on 0.4.3.
- `mail_op_failed` carries allowlisted `stage` and boolean `pageVisible` through content, extension and broker.
  Compose is bounded at eight seconds (or the caller deadline); from the opening click onward failures retain
  `draftLeftBehind:true`, even if no root or draft id appeared. Known draft ids survive later failures.
- Lane/account/model/workspace/quarantine/upload checks stay in force; no debugger permission, raw evaluation,
  send/discard path, focus request or global browser setting is added. Covered/minimized/locked desktop behavior
  remains subject to Chrome and OS rendering; an unfocused window is not a guarantee on every desktop.

## Extension 0.4.3, plugin 0.4.3 — approved PDF draft attachments (R34)

- Add `chrome_mail_draft_attach {draftId,filePath,fileName?,tabId?,timeoutMs?}` to the mail toolset. Broker-only local
  PDF resolution reuses the approved upload-folder source checks; outgoing rename never changes the source file.
- Upload approval (or the existing opt-in unattended upload permission), lane/account/model/site/workspace checks
  apply. Generic draft-lane upload stays refused. There is no send operation or arbitrary bytes/URL input.
- Wait for a finished name/size chip and fresh saved-draft UI evidence; return `present_after_save` or `unverified`.
  Verification is not byte equality. Same-name/same-size retries do not duplicate; uncertain attempts never re-upload.
- R34 integration fixed a false `alreadyPresent` claim for different/unknown source bytes with identical name/size
  labels. A private source identity now binds verified retries; ambiguous collisions stay unverified without upload.
  Two added regression tests failed before this fix. Different size labels still attach separately.
- Draft readback includes `attachments: [{name,sizeLabel,uploading}]`. Attachment, menu, size-format and save anchors
  are explicitly PROVISIONAL: unit/isolated-fixture evidence is not real-Outlook acceptance.
- Failing first: 9 extension tests and 5 new plugin tests failed on 0.4.2 (the plugin feature-gate setup also refuses
  the unknown feature on that version). Evidence retained privately in the R34 product evidence directory.

## Extension 0.4.2, plugin 0.4.2 — Mail Lane on the real Outlook app: open, background lists, own mail tab (R33)

What broke (0.4.1 on the owner's real Outlook on the web, `outlook.cloud.microsoft`, run by the real cron scheduler in
a mail profile with a small local model; codes only):

- `chrome_mail_open` answered `target_changed` for every message. Opening a message on the real app is a
  same-document route change (`/mail/` -> `/mail/inbox/id/:id`) caused by the adapter's own row click; the content
  script compared the document's URL with the exact URL bound at authorization and refused the operation's own effect.
  The unread count was unchanged (the read-state restore never ran).
- After a reload in a background tab the virtualised message list (`virtuoso-item-list`) rendered no rows for over
  30 s while its listbox existed. Sidecar's agent tabs are background tabs, so a list at that moment would have read
  as an empty folder.
- The small model called a generic tab tool by a name the mail toolset did not offer, never closed its tab and filled
  its report with invented step results: the mail toolset needed tab handling the model could not do.

What changed:

- Extension (content script + adapter): a mail adapter operation is bound to the tab, its approved document and
  origin, and the adapter operation, not to the exact URL. From the operation's own first click or search submit on,
  a route of the same mail app on the same origin (`/mail/...`, adapter `sameApp`) is part of the operation. Still
  `target_changed`: a URL change before the operation clicked anything, a route out of the mail app, another document
  (unchanged: Chrome delivers only to the bound documentId) and a different message opening than the one asked for
  (detected from the list's selected row; nothing of it is read). Generic tools keep the exact URL check. Folder
  clicks that route (`/mail/sentitems`) and search are covered the same way. Read state is still restored only with
  the opened row's own toggle.
- Extension (adapter): unread signals CONFIRMED on the real page by a read-only probe: the row's own toggle titled
  (and labelled) "Mark as read" means unread, "Mark as unread" means read (the toggle decides), else "Unread" anywhere
  in the row's accessible name. `list.unread` is no longer in `provisionalFields`.
- Extension (adapter): when the list names an active row (`aria-activedescendant`, CONFIRMED) that is not in the DOM
  and no row is rendered, list/search/open/draft_reply wait up to 6 s (bounded by the command deadline) and then answer
  `MAIL_LIST_NOT_READY` (broker `mail_list_not_ready`, retryable after 5 s); nothing is read or clicked. An empty folder
  (no active row named) is still an empty list. `chrome_mail_ready` on a page whose app has not rendered yet waits up
  to 10 s for it.
- Extension (adapter), found by the isolated live run of the first 0.4.2 candidate in background agent tabs (timers
  clamped to 1 s): the real app selects the clicked row at once and re-renders the reading pane later, so `open` could
  read the previous message's pane under the new id (also in 0.4.1), and a second click on the open row re-rendered the
  pane under a reply compose (`draft_not_found` on save, unread state lost). `open` now counts a pane only once it
  differs from the pane shown before the click, and reads an already open message without clicking it. Mail content
  commands may wait on the page up to 20 s (default; a caller's lower `timeoutMs` and the command deadline still win)
  instead of the generic 5 s, so the bounded waits above can finish.
- Extension (worker) and plugin: new tools `chrome_mail_open_tab` and `chrome_mail_close_tab` (extension feature
  `mail-tab-v1`; an older extension answers `mail_not_supported`). `open_tab` opens one agent workspace tab on the home
  route of the mail site this profile has a grant for (`site` only when several are granted and none or several carry
  mail options), or reuses this profile's open mail tab (unattended callers only one they may still use), and waits for
  it to load; `close_tab` closes this profile's mail tabs. Both run as the ordinary `chrome.tabs.create` /
  `chrome.tabs.close` broker commands of the same profile, caller and session, so Pause, grants, the workspace rules,
  used-tab quarantine and the decision log apply unchanged; the destination comes from the extension's own list of
  mail sites (equal to the adapters' hosts, tested). No grant on a mail site: `mail_site_not_granted`, no tab opened.
  A mail tool called without `tabId` uses the profile's mail tab when it has one, otherwise exactly the 0.4.1 default.
- Plugin: the `toolset: mail` setting no longer offers `chrome_tabs_list` or `chrome_navigate` (it offers
  `chrome_ready`, `chrome_screenshot` and the 11 `chrome_mail_*` tools). Mail tool descriptions say exactly what to
  pass (`{}`, `{"limit": 5}`, `{"id": "<id>"}`), the step order (open_tab, ready, ..., close_tab), that `tabId` is to be
  left out, and that `mail_list_not_ready` is not an empty mailbox. `adapter_not_available` now points to
  `chrome_mail_open_tab {}`.

What stays refused: everything 0.4.1 refused. Lanes, account binding, local-model-only and the draft rules are
unchanged; the new tools cannot open any site other than a granted mail site's home route, cannot close any tab other
than the profile's own mail tabs, and add no approval path.

Tests: new `extension/test/r33-mail-route.test.js` (13) and `plugins/atlas-sidecar-chrome/tests/test_r33_mail_tab.py`
(7); `extension/test/fixtures/owa-dom.js` now models the real app (pushState on row and folder clicks, the pane
re-rendered on a later task, `aria-activedescendant`, unread names not starting with "Unread", unrendered rows) and
`linkOwaTab` keeps a worker fixture's tab URL in step with the page like Chrome. Failing first on 0.4.1: all 13 new
extension tests, 4 existing R31/R32 worker tests on the new fixture (`target_changed`), and all 7 plugin tests; on the
first 0.4.2 candidate (c8bb995, excluded live run) 4 of the 13 (the three live-run regressions and the re-open in the
route test).

## Extension 0.4.1, plugin 0.4.1 — Mail Lane re-anchored on the real Outlook structure (R32)

What broke: 0.4.0's Outlook Web adapter was built on PROVISIONAL anchors. A structure-only capture of a real
signed-in Outlook on the web page (2026-11-29; tags, roles, allowlisted anchor values and text lengths only, leak-checked,
not in this repository) showed that on that page every mail tool would have failed or misread:

- the page is served from `outlook.cloud.microsoft` (route `/mail/inbox/id/:id`), which the adapter did not serve
  (`adapter_not_available`);
- message rows have no `time[datetime]` and no subject/preview test ids (subject, received time and snippet empty);
  the reading pane is not `[aria-label="Reading Pane"]` but `role=main` with `data-testid=RecipientWell`,
  `SentReceivedSavedTime` and a `role=document` body; recipients show names, not addresses;
- the account control (`#mectrl_*`) exists only after the account menu has been opened once (the header button names
  only the display name), so every expected-account grant answered `account_unknown`;
- the New command is the ribbon split button labelled "New" (not "New mail"); compose has no `[aria-label="Compose
  message"]` root, no save-draft button and no "Draft saved" status; its body is `role=textbox` and its Send control is
  `data-testid=ComposeSendButton`;
- **opening a blank New compose creates a draft at once** (Drafts 0 -> 1, kept after leaving compose). 0.4.0 opened
  compose before checking anything and, on a later failure, returned no draftId, so a retry left a second draft.

What changed:

- Extension (`src/adapters/outlook-web.js`): hosts `outlook.cloud.microsoft`, `outlook.office.com`,
  `outlook.office365.com`; version probe `owa-cloud-2026-11` = folder tree with `data-folder-name` items plus
  `#topSearchInput`. Rows are read from their structure (titled sender span, untitled subject span, titled time span,
  category chip and preview; buttons and hidden spans skipped); the row's accessible name is parsed defensively inside
  the extension only, for the unread and attachment flags, with the row's own read toggle as the second signal. The
  reading pane is found by its test ids; read state is restored with the opened row's own "Mark as unread" toggle (no
  other row can be touched). Folder names match `data-folder-name`, the label or the title without case or spaces
  (`sentitems` = "Sent Items"). Compose is the ancestor of the `role=textbox` body that holds `ComposeSendButton` (a
  landmark only, never clicked). Every anchor is marked CONFIRMED or PROVISIONAL; `chrome_mail_ready` lists the
  fields still read from provisional anchors (`provisionalFields`).
- Extension: `chrome_mail_ready` (only it) opens the account menu once when the account control is not loaded yet,
  reads match/mismatch/unknown and closes the menu again; a menu left open by the person is read and left open. No
  other tool opens the menu.
- Extension: `chrome_mail_draft_new` opens compose only when it has something to type (a non-blank recipient, subject
  or body; otherwise `invalid_args` and nothing opened) and only via the "New" primary button (never its menu half).
  `chrome_mail_draft_reply` needs a body. The draftId is assigned before typing; any failure after compose opened
  answers with `draftLeftBehind: true` and the draftId (or `draftLeftBehind: true` alone when the form never appeared
  after the click). Nothing is ever discarded or deleted. Without a save control `chrome_mail_draft_save` answers
  `saved: false, autosave: true` (Outlook saves drafts itself) and readback reports `autosave: true`.
- Extension/plugin: `draftLeftBehind` and a validated `draftId` (`d-` + 24 hex) pass from the content script through
  the worker and broker client to the tool result with fixed text; cron annotation marks such a failure not retryable
  with a remediation that says not to start another draft. Tool descriptions of `chrome_mail_ready`, `draft_new`,
  `draft_reply` and `draft_save` explain the behaviour. `account_unknown` text points to `chrome_mail_ready`.

What stays refused: everything 0.4.0 refused. Lanes are unchanged: on draft/read lane origins generic tools cannot
reach `ComposeSendButton`, the `Ribbon*`/`Floatie*` toolbar controls or Discard (new regression rows use the real test
ids and automation types). Still PROVISIONAL (not visible in the capture): folder name values, the row's accessible
name format, the received-time text format, attachments, quoted-history markers, recipient addresses, the Reply and
Mark-as-unread labels, a save-draft control and the search result view.

Tests: new `extension/test/r32-mail-reanchor.test.js` (11) and `plugins/atlas-sidecar-chrome/tests/test_r32_mail_reanchor.py`
(5); `extension/test/fixtures/owa-dom.js` rebuilt from the captured shapes with synthetic content, and the R31 tests
moved onto it (`r31-mail-adapter.test.js`, `r31-lanes.test.js`). Failing first on 0.4.0: 30 of 34 extension mail tests
and all 5 plugin tests.

## Extension 0.4.0, plugin 0.4.0 — Mail Lane (R31)

Why: a local-model Hermes profile (first user: a work mail profile) should read, triage and draft Outlook on the web
mail with draft-only guarantees enforced by Sidecar, not by prompt text, and without over-restricting anything else.
Nothing was broken in 0.3.0; it had no per-profile read/draft mode, no account binding and no model-locality check.

What changed:

- Extension: site grants may carry options (lane `full`/`draft`/`read`, `expectAccount`, `localModelOnly` with
  `allowedModelEndpoints`), set only from the side panel by a trusted click; a grant without options (every 0.3.0
  grant) behaves exactly as before. Any change revokes the profile's issued authorizations and cancels its pending
  cards. Unreadable stored options load as the strictest lane.
- Extension: on `draft`/`read` lane origins the generic write tools answer `lane_refused` before anything reaches the
  page, except a plain `chrome.click` on an adapter navigation target (message row, load more), rechecked in the
  page right before dispatch. No Send/Delete/shortcut detection: capability scoping (docs/safety.md "Mail lanes").
- Extension: a site-adapter registry (`src/adapters/index.js`) and the Outlook Web adapter (`outlook-web.js`, anchors
  PROVISIONAL until a Phase 0 capture). Nine tools: `chrome.mail.ready`, `list`, `search`, `open`, `draftNew`,
  `draftReply`, `draftUpdate`, `draftSave`, `draftReadback`. Draft operations have no send step and send no keys.
  `open` returns cleaned text (hidden text, zero-width characters, images and link tracking removed; quoted history
  separate; `prompt_like` flag) and puts back the unread state it changed. `draftReadback` returns a body hash, never
  the body.
- Extension: account binding (adapter probe answers match/mismatch/unknown only), the model-endpoint check of
  `localModelOnly` grants (content tools, mail tools, screenshots) and a private decision log for those grants.
- Plugin: the nine `chrome_mail_*` tools; `locality.py` resolves every model route of the profile from its
  `config.yaml` (re-read on change) and the broker sends them with each command (`modelRoutes`); `provider: auto` and
  unresolvable routes are never allowed. New error codes with fixed text and remediation: `lane_refused` (names the
  replacement tool), `account_mismatch`, `account_unknown`, `model_not_allowed` (names the route), `adapter_version_unknown`,
  `adapter_not_available`, `mail_item_not_found`, `mail_folder_not_found`, `draft_not_found`, `mail_op_failed`,
  `mail_not_supported` (extension older than 0.4.0; `mail-v1` feature). Plugin setting `toolset: mail`. Hub API 8
  (all profiles in one gateway must run plugin 0.4.0).
- `scripts/capture_structure.mjs`: Phase 0 structure-only page capture (text as lengths, keyed hashes, allowlisted
  anchor values, leak check before any write). Not run against a real mailbox in this release.

What stays refused: everything 0.3.0 refused. Sensitive fields, cron outside grants, user tabs, used tabs and the
data-flow guard are unchanged and run before the lane checks. Deferred to 0.4.1: thread view, changes cursor,
attachment text, the side-panel Drafts review queue.

Tests: `extension/test/r31-mail-adapter.test.js` (11), `extension/test/r31-lanes.test.js` (11),
`plugins/atlas-sidecar-chrome/tests/test_r31_mail_lane.py` (15), `scripts/test_capture_structure.mjs` (4, run by
`scripts/test_capture_structure.py`). Inventory tests updated for the 9 new tools.

## Extension 0.3.0, plugin 0.3.0 — cron reliability (R30)

What broke, seen in the owner's Hermes cron runs on macOS during the week of 2026-11-23:

- **Every cron got `not_connected` after a Mac restart.** The extension was not running (that install
  loaded it unpacked over CDP, which does not survive a restart). A normally installed MV3 worker that is
  asleep, or a reconnect gap after a gateway restart, also failed every call at once: the broker answered
  `not_connected` the moment no socket was open, the keepalive alarm fired once a minute (and was
  re-created, so postponed, on every worker start), and reconnect backoff grew to 30 s.
- **Agents did not find or misused the tools.** With Hermes tool search on, plugin tools sit behind
  `tool_search`/`tool_describe`/`tool_call`; cron sessions tried similarly named legacy MCP tools, and calls
  with `index`/`exact`/`button` on `chrome_click` got a bare `invalid_args` ("check the tool schema").
- **`tab_unverifiable` on an agent tab blocked whole runs.** After an extension update/reload or a lost
  worker, a profile's earlier agent tabs cannot be re-verified (their provenance lived in session storage or
  their frame set changed). Crons that reused those tab ids stopped there.
- **A job whose `enabled_toolsets` omits `sidecar-chrome` has no chrome tools at all,** and unpaired, unlinked
  or ungranted profiles got refusals with no clear fix in the cron report.

What changed:

- Plugin: unattended calls wait (setting `connect_wait_seconds`, default 45, at most 60, bounded by the
  command deadline; attended calls at most 10 s) for the linked Chrome to connect. They never wait when no
  pairing links the profile (`not_linked` at once), and a script waits until the extension announced its
  features. Outside the gateway a call is retried while the broker cannot be reached and nothing was sent; a
  connection lost after sending is `timeout` (the action may have run), never a retryable `not_running`.
- Plugin (found by the R30 live matrix, also in 0.2.3): with two paired Chromes, a profile whose own Chrome was
  disconnected got `not_linked` (and so no wait) whenever the other Chrome was connected. Routing now answers
  `not_connected` for any profile a pairing links; `not_linked` only when no pairing links it.
- Extension: element lookups (selector, role/name/label/text/placeholder candidates, `nodeId`) now reach open
  shadow roots. Reddit's submit page renders the title `<textarea>` and the Post button inside shadow roots; a
  granted cron click there resolved to nothing (0.2.2: `needs_approval`, 0.2.3+: `target_not_found`; growth-profile
  cron 2026-11-27/28). The light DOM is searched first, so results and `index` order on pages without shadow roots
  are unchanged; closed shadow roots stay unreachable; an `aria-hidden`/`hidden`/`inert` or invisible shadow host
  now hides its shadow tree from lookups and clicks. Risk classification is unchanged (it already searched shadow
  roots): shadow-DOM payment and password pages still ask. Tests: `r30-shadow-lookup.test.js` (6; 4 fail on 0.2.4).
- Plugin (R30 live finding): `chrome_ready` right after a worker wakes could answer before the extension announced
  its features ("extension older than 0.3.0", no checks). Readiness now waits up to 3 s for that frame.
- Plugin: new tool `chrome_ready {origins?, waitSeconds?, target?}` (toolset `sidecar-chrome`; also
  `sidecar-chrome ready --origin URL` and `SidecarClient.ready()` for scripts). One verdict with an exact fix:
  `ready`, `broker_not_running`, `not_paired`, `not_linked`, `extension_not_connected`, `paused`,
  `scripts_disabled`, `origin_not_granted`, `several_chromes`, `unknown_target`. It reads no page content.
- Plugin: every failure carries `retryable`, `retryAfterMs` (when retryable) and a fixed `remediation`;
  `action_delivered` also carries `neverRetry: true`. Wrong argument names get a precise hint naming what to use
  instead (for example `chrome_click` + `index` -> find the element with `chrome_find_element {…, index}` and click
  its `nodeId`) and nothing is sent. Only same-meaning spellings are fixed silently (`tab_id` -> `tabId`, `"42"` ->
  `42` for numeric parameters). Through Hermes's tool-search bridge (`tool_call`) Hermes validates arguments against
  the schema first and refuses unknown names itself ("'index' was unexpected … The tool was NOT invoked"), so the
  plugin hints and aliases apply to direct tool calls and the script client.
- Plugin: a `pre_llm_call` hook adds a short guidance note to the first turn of a cron run whose prompt mentions
  the browser (how to reach the tools through tool search, `chrome_ready` first, retry rules). Chats get nothing.
  The `chrome-guidance` skill (1.4.0) has a cron section; `/sidecar-chrome doctor` adds a readiness line and cron
  checks: plugin not enabled, `agent.disabled_toolsets`, a `platform_toolsets.cron` list saved without the
  toolset, and every enabled agent job that mentions Sidecar but whose `enabled_toolsets` omit it (with the fix).
- Extension: keepalive alarm every 30 s (Chrome's minimum), kept when already live; backoff 1, 2, 4, then 5 s; an
  alarm drops a socket that went silent while the machine slept and reconnects at once.
- Extension: new `ready-v1` frame. The answer holds only the asking profile's own switches (linked, paused,
  scripts allowed) and, for at most 10 origins the job named, whether its cron grants cover them.
- Extension: a cron `chrome_navigate` naming an own tab whose provenance is unknown never touches that tab: a fresh
  agent tab is opened in the profile's workspace (same grant check, cap and eviction rules as navigate without
  `tabId`) and the answer carries `replacedTabId` and `recovery: 'fresh_tab'`. Cron tab-list notes say the same.

What stays refused: a tab the person used (`user_used_tab`), the person's own tabs and other profiles' tabs
(`outside_workspace`), ungranted origins, payment/password/one-time-code fields, Pause, scripts without the
per-profile switch. Unverifiable tabs are never read, adopted, navigated or closed by Sidecar; they still count
toward the 10-tab ceiling (F19-01 unchanged), so the guidance tells crons to close the tabs they opened.

Tests: `test_r30_cron_reliability.py` (29; 20 fail on plugin 0.2.3 with the new pure helper module copied in, the
other 9 test only that module) and `r30-cron-reliability.test.js` (9; 8 fail on extension 0.2.4, the passing one is
the kept used-tab/user-tab guard). Existing tests updated for intended changes: feature list `ready-v1`, 30 s
alarm, 5 s backoff cap, `not_linked` after unpair, 36 tools, the extra hook, redirect instead of refusal for a
cron navigation naming an unverifiable own tab (the old tab is still never updated).

## Extension 0.2.4, plugin 0.2.3 — selector index, delivered clicks, post text, snapshot links (R29)

What broke, seen live on an x.com profile page with 0.2.3 (cron caller, granted origin):

- **`chrome_find_element {selector, index:N}` returned the pinned post for every N.** The selector branch
  of the content script's target resolver returned the first usable match and never read `index`; only
  role/name/text lookups honoured it.
- **A `chrome_click` on a post link navigated the tab and still answered `target_changed`.** After the
  click, the content script's answer path re-ran the approved-document URL check (and the grant-risk
  recheck) before sending the result. X's router changes the URL in place (`history.pushState`) inside the
  click handler, so the check saw a different URL and reported "Approved document URL changed; action not
  performed" for a click that had happened. An agent retrying it could click (or post) twice. The same
  applied to `chrome_click_by_text` and `chrome_click_at`, and the worker turned a deadline, Pause or
  cancellation that came after a delivered click into `denied`/`paused`.
- **`chrome_find_element {text:'One user runs Hermes agents with Vikunja'}` found nothing** although the
  text was on screen. Text lookups considered only clickable/semantic elements (links, buttons, `[role]`)
  and compared their whole text exactly; X renders post text in `div[role=link] > div > span`, split
  across spans, with `<a>` mentions and `<img alt>` emoji, so neither the card (whole text differs) nor
  the spans (not candidates) matched.
- **`chrome_dom_snapshot` showed no status links.** It returns the page html capped at 150,000 characters;
  X's html starts with a large inline stylesheet, so the timeline (and its hrefs) lie beyond the cap.

What changed:

- Extension: with a selector, `index` (0-based) picks the Nth usable (visible, not in a hidden/aria-hidden/
  inert subtree) match in document order; beyond the last one it is `target_not_found`. Index 0 or no index
  is unchanged (with no usable match the first match is kept, so a hidden-only page still says
  `target_not_usable`). The click risk preflight resolves the same element.
- Extension: clicks are checked before dispatch only. From the first pointerdown (or `element.click()`) the
  click is delivered: the answer skips the post-click document/risk/deadline check, carries the element as
  it was before the click, and adds `navigated: true` with the new same-document `url` (or, for a
  cross-document navigation the click started, its `url` on the same origin or only its `origin`). A
  multi-click (`chrome.clickAt clickCount`) whose page changes after the first click stops there and
  reports `clicks` and `interrupted`. In the worker, a refusal after a delivered click (deadline, Pause,
  cancellation, quarantine) is `action_delivered`. `target_changed` keeps meaning the document changed
  before anything was dispatched.
- Extension: `chrome.findElement {text}` with no clickable/semantic match falls back to the smallest
  visible elements whose visible text contains the query: whitespace collapsed, case ignored, text across
  child elements, `<img alt>` counted; hidden, aria-hidden, inert, display:none and opacity-0 subtrees,
  sensitive regions (password/payment/one-time-code/`data-private`/`data-sensitive`) and field contents
  are never searched. Substring by default, whole text with an explicit `exact: true`; `index` picks among
  the matches. Clicks keep their exact clickable-text matching: a phrase inside a post is not a click target.
- Extension: `chrome.dom.snapshot` adds `links` (up to 200 visible http(s) links: absolute `href`, text,
  `aria-label`; hidden copies skipped, duplicates once), `linkCount` and `truncated.linksTruncated`,
  placed before `html`.
- Plugin: `action_delivered`'s fixed text names every cause; tool descriptions for `chrome_find_element`,
  `chrome_click`, `chrome_click_by_text` and `chrome_dom_snapshot` document index, text, navigation and
  links semantics; the guidance skill says never to click again after `action_delivered`.

What stays refused: hidden-only targets (`target_not_usable`), clicks on a payment page (`needs_approval`,
also when the button is picked by selector + index), ungranted origins for cron, and any document change
before dispatch (`target_changed`). `chrome_click` still rejects `index`.

Tests: `extension/test/r29-index-text.test.js` (14; 12 failed on 0.2.3, the 2 that passed are the kept
guards: change before dispatch still `target_changed`, a non-navigating click reports no navigation) and
`plugins/atlas-sidecar-chrome/tests/test_r29_index_text.py` (4; all failed on 0.2.2).

## Extension 0.2.3, plugin 0.2.2 — honest click refusals, X post links (R28)

What broke, seen live on an x.com profile page with a granted cron profile:

- **`chrome_click` on X post/timestamp links returned `invalid_args`** ("check the tool schema").
  A read-only probe of the page found every `article a[href*="/example/status/"]` inside a copy
  of the timeline that X keeps mounted under `<div hidden>` (display:none, zero-size rects). The
  selector fell back to the first match because no match was usable, and the click was refused with
  "Target element is not usable" (hidden ancestor). Refusing a hidden target is right; the defect was
  the code: content-script refusals had no code, became `VALIDATION_ERROR` and then `invalid_args`, so
  agents kept retrying good arguments. A `nodeId` whose element had left the page (X re-renders its
  timeline) failed the same way ("findElement requires nodeId, …").
- **`chrome_click_by_text` always returned `needs_approval` for cron on a granted site**
  (`{text:'Post your reply'}`, `{role:'link', text:'30s', exact:true}`) while `chrome_click` there was
  auto-approved. Both tools resolve the target through the same lookup and classifier. The difference
  was the lookup: text/role lookups skip hidden copies, so with no visible match the risk preflight
  threw, and a failed preflight is classified "sensitive" (never grant-covered). A cron run therefore
  got `needs_approval` for a click that could never happen. ("Post your reply" is X's composer
  placeholder, not any element's text, so it matched nothing either.) No word in the text played a part.

What changed:

- Extension: click usability refusals carry `LOCAL_ACTION_TARGET_NOT_USABLE` (broker code
  `target_not_usable`); "no element for selector", "no element matched query" and a stale `nodeId` carry
  `LOCAL_ACTION_TARGET_NOT_FOUND` (`target_not_found`). A missing or invalid selector stays
  `invalid_args`.
- Extension: the click risk preflight reports `targetNotFound` (still risky and sensitive). On a
  granted document, `chrome.click`/`chrome.clickByText` then fail `target_not_found` before any
  approval, and the lookup is recorded as a read of that page for the data-flow guard. On an ungranted
  document the card is shown first, as before.
- Extension: `chrome.findElement` (and every result that describes an element) includes a link's
  absolute `href`.
- Plugin: `target_not_usable` is relayed with fixed text; `target_not_found`'s text now covers clicks.
  Tool descriptions: `chrome_find_element` says to open a link unattended by reading `href` and calling
  `chrome_navigate`; `chrome_click` and `chrome_click_by_text` name both refusal codes.
- Docs: docs/safety.md states that click risk is structural (the same classifier for every click tool
  on the same element; button words such as Post, Pay or Delete are not used) and documents the
  not-found ordering.

What stays refused: hidden, aria-hidden, inert, invisible, disabled and non-clickable targets; clicks
that are sensitive (password/payment/OTP target or page) or go to an ungranted cross-origin destination
still ask (cron: `needs_approval`), for `chrome_click` and `chrome_click_by_text` alike, e.g. "Pay now"
on a card form.

Tests: extension/test/r28-x-links.test.js (11 tests, fixture mirroring the probed X markup; 7 failed on
0.2.2), plugins/atlas-sidecar-chrome/tests/test_r28_click_codes.py (3 tests failed on 0.2.1). The
fake-DOM fixture's selector matcher gained the descendant combinator and `[attr*=v]`/`[attr^=v]`.

## Extension 0.2.2, plugin 0.2.1 — security review fixes (R27)

Fixes from the independent review of extension 0.2.1 / plugin 0.2.0.

- **F1 (high), extension.** What broke: 0.2.1 (R26) stopped counting every non-data-entry form
  element as a page-sensitivity signal. On hosted-field checkouts (card inputs in a cross-origin
  Stripe, Adyen or Braintree frame) the top document's only signal was often the submit button or
  fieldset ("Pay with card", "Save card", "Card details") or a form-associated custom element, so a
  click there became a routine click: no card for a chat in the default Risky mode, and covered by a
  site grant for cron and scripts. What changed: only non-submit buttons (`<button type=button|reset>`,
  `input type=button|reset|file`) are exempt; submit buttons, image inputs, fieldsets (and their
  legend), objects, outputs and custom elements count again. New: a payment-provider frame inside the
  form, or visible on the page (Stripe, Adyen, Braintree, PayPal, Checkout.com, Square, Recurly,
  Chargebee, Authorize.net, Worldpay, Klarna and others by host; any frame whose title, name, label or
  id says card/payment/CVC/checkout/IBAN/billing), makes the page sensitive. Hidden helper frames
  outside forms (Stripe.js's controller) do not. Stays fixed: X's `type=button` "Remove card preview"
  does not make the Reply click sensitive (R26). Plain "Pay now" with hosted fields, which 0.1.3 did
  not catch either, now asks when the provider's frame is recognized.
- **F2 (medium), plugin + extension.** `upload_dirs` ignores a filesystem root and any folder that is
  or holds the user's home, the Hermes home or the Hermes root (also through a link); doctor says so.
  The broker announces each linked profile's folder set (count + SHA-256 digest, never paths) in an
  `upload_folders` frame to extensions that announce `uploads-v1`, and puts the digest in every upload
  marker. The panel shows the set's short code by the upload switch (doctor shows the same code).
  Turning "Unattended uploads" on stores the digest; a different announced set turns the switch off
  (saved, authorizations revoked), and an upload naming another set asks. Switches saved by 0.2.1 load
  as off (they named no set). With plugin 0.2.0 the set is unknown and the switch cannot be turned on.
  docs/safety.md now says that agents with terminal/file tools can run the script client and edit
  `upload_dirs`.
- **F3 (low), plugin.** The pending-command cap and one of two upload slots are taken before the file
  is opened; refused or excess uploads read nothing. The base64 copy is dropped once the frame is sent.
- **F6 (nit), extension.** The upload marker's sha256 is checked against the received bytes.
- **F7 (nit), plugin + extension.** Upload names with control, bidirectional, format or line/paragraph
  separator characters are refused (`invalid_name` in the plugin, invalid frame in the extension); the
  decision log replaces them.
- **F8 (nit), plugin.** The script CLI prints a fixed JSON error (`state_unavailable`, exit 3) instead of
  a traceback with local paths when the profile's state is missing, unreadable or not private, or when
  sending fails.
- **F4/F5 (docs).** README examples pass script arguments on standard input (`-`); docs/safety.md
  describes the existence oracle inside approved folders. Doctor's script lines use `-` too.
- Tests (failing first): `extension/test/r27-page-sensitivity.test.js` (10/12 failed on 0.2.1),
  `extension/test/r27-uploads.test.js` (6/7 failed), a broker-client `upload_folders` test (failed),
  `plugins/atlas-sidecar-chrome/tests/test_r27_review_fixes.py` (9/10 failed). R26's element-exemption
  test and R25's upload fixtures were updated to the narrowed rule and to real marker hashes and folder
  sets; Chrome worker fixtures now provide `atob`, as the real service worker does.

## Extension 0.2.1 — clicking Reply in X's reply composer with a link card (R26)

- Forward-port of the 0.1.4 hotfix (branch `hotfix/0.1.4`, made from 0.1.3) onto 0.2.0; same code
  change and tests. Plugin unchanged (0.2.0).
- Fix: on x.com/compose/post?in_reply_to=..., a granted cron `chrome_click` on the Reply button
  returned `needs_approval` ("Chrome needs approval for chrome.click on https://x.com"). The
  sensitive-page check, which makes every button click on a password/payment/OTP page ask, ran the
  field-name heuristic over all of the form's `form.elements`, buttons included. X's link-card
  preview puts a `<button aria-label="Remove card preview">` in the reply form, and "card" is a
  payment word, so the whole page counted as a payment page. A new post without a link card was
  not affected. Confirmed with a read-only attribute dump of the live page; the aria-hidden
  background controls (search combobox, its unlabelled `-hidden-input`, file inputs, the "What's
  happening?" textarea) were not the cause.
- The sensitive-page check now looks only at data-entry fields: `input` (except types button,
  submit, reset, image and file), `textarea`, `select`, contenteditable and `role=textbox`.
  Buttons, fieldsets, outputs and file inputs no longer make a page sensitive.
- Unchanged security: a password, payment (name or `cc-*` autocomplete), one-time-code or
  `data-sensitive`/`data-private` field anywhere on the page or in the form still makes button
  clicks and submits sensitive, including hidden and `type=hidden` fields (no hidden-field
  exemption was added). Field-name matching, typing and approval binding are unchanged.
- Failing-first tests: `extension/test/r26-x-reply-card.test.js` (X reply-compose fixture; 3/6
  fail on 0.1.3 and on 0.2.0). Two older preflight tests stubbed `document.querySelectorAll` with a
  non-element `{}`, which real Chrome never returns; their stubs now return an input element.

## Extension 0.2.0, plugin 0.2.0 — script client and unattended uploads from approved folders (R25)

- New: **script client** for a profile's own deterministic scripts (Hermes `no_agent` cron jobs,
  Python, Node or any language through JSON): `atlas_sidecar_chrome_client.py` in the plugin folder
  (`SidecarClient().call(tool, args)`, or `call <tool> '<json>' [--session ID]`) and
  `hermes -p <profile> sidecar-chrome call ...` where Hermes supports plugin CLI commands.
  `/sidecar-chrome doctor` prints the path. It reuses the non-gateway command-key path (challenge,
  request MAC, response proof), always sends `caller: cron` + `client: script`, and returns the
  tool's `{ok, data|error}` JSON. Exit codes: 0 ok, 1 refused/failed, 2 usage, 3 not reachable.
- New per-profile panel switch **Scripts may use this Chrome** (default off). Off: script commands
  fail with `scripts_disabled` before any browser access. Scripts always get the cron rules and
  only their own workspace tabs, never "May use my tabs", chat or panel rules. The broker refuses
  `client: script` with a non-cron caller and sends script commands only to an extension that
  announces `scripts-v1` in its `links` frame.
- New plugin setting **`upload_dirs`** and `chrome_upload_file` parameter **`filePath`**: the plugin
  reads the file from an approved folder (absolute, no `..`, no symbolic links or junctions, a
  regular single-link file, at most 10 MiB, PNG/JPEG/WebP/GIF/MP4/MOV by name and bytes); otherwise
  `file_not_allowed` with a reason. The extension receives the bytes plus an `upload` marker and
  checks that it matches them.
- New per-profile panel switch **Unattended uploads on granted sites** (default off). On: a cron
  (agent or script) upload of an approved-folder file into the profile's own agent tab on a granted
  site runs without a card, logged with the file name and size. Everything else keeps the
  always-ask rule. Hidden `input[type=file]` targets (Meta Business Suite-style composers) work;
  no file-chooser click is needed.
- Protocol: command frames carry `client` (`agent`/`script`) and, for path uploads, `upload`;
  `links` frames carry `features`. Older extensions ignore them (and get no script commands);
  older brokers ignore `features`. Plugin hub API 7. Broker version string 0.2.0.
- Failing-first tests: `extension/test/r25-scripts-uploads.test.js`,
  `plugins/atlas-sidecar-chrome/tests/test_scripts_uploads.py`.

## Extension 0.1.3 — typing and clicking in X's compose modal (R24)

- Fix: on x.com/compose/post, `chrome_type_into_field` failed `target_not_editable` and
  `chrome_find_element`/`chrome_click` picked the wrong element. X's composer is a plain
  `<textarea aria-label="What's happening?">` inside `pointer-events:none` modal layers whose
  dialog sets `pointer-events:auto` again; the visibility check refused any target with a
  `pointer-events:none` ancestor. `pointer-events` is inherited, so only the target's own
  computed value now decides; display, visibility and opacity remain ancestor checks. This
  applies everywhere the check is used: typing, clicks, `chrome_find_element` and the
  accessibility snapshot's visible filter, and rich-text hosts.
- Role/name/text/label lookups (`chrome_find_element`, typing, `chrome_click`,
  `chrome_click_by_text`) follow the accessibility tree: elements inside an `aria-hidden="true"`,
  `inert` or `hidden` subtree (the page behind a modal) are no longer candidates unless
  `includeHidden` is set. With the modal open, `role: textbox, name: "What's happening?"`
  resolves to the dialog textarea and `role: button, name: Post` to the dialog's button, not
  the timeline duplicates. Two or more usable matches keep the existing `index` behaviour.
- An explicit `selector` that matches several elements resolves to the first usable one
  (visible, not aria-hidden/inert); if none is usable it keeps the first match, which the
  usability checks then refuse as before.
- Unchanged security: a target whose own computed `pointer-events` is `none`, or that is hidden,
  inert, aria-hidden, disabled, read-only or sensitive, is still refused; approval binding and
  sensitive-field rules are unchanged. `chrome_click` already accepted `role` + `name` (since
  0.1.0); the plugin is unchanged (0.1.2). The `invalid_args` agents saw from
  `chrome_click {role: "button", name: "Post"}` on X was the click refusal "Target element is
  not usable" (the aria-hidden sidebar button was resolved first), which the broker maps to
  `invalid_args`; 0.1.3 resolves the dialog's button instead.
- Failing-first tests: `extension/test/r24-x-compose-modal.test.js` (X-like modal fixture; 2/10
  pass on 0.1.2) and updated pointer-events cases in `extension/test/content-script.test.js`.

## Extension 0.1.2, plugin 0.1.2 — typing into rich-text editors (R23)

- Fix: `chrome_type_into_field` and `chrome_type` failed with `failed` on every rich-text
  editor (X/Twitter's Draft.js composer, Reddit and Facebook composers, Lexical, ProseMirror,
  Slate). The form-field guard refused contenteditable targets, the insertion wrote
  `value`/`selectionStart` (inputs only), and `chrome.type` assigned `textContent`, which
  editors ignore or are corrupted by.
- Rich-text targets now type through the editor's own input paths, confined to the bound
  element's editing host: a synthetic plain-text paste (Draft.js, Lexical, ProseMirror and
  Slate insert it through their model, with line breaks as paragraphs); if no editor claims
  it, `document.execCommand('insertText'/'insertParagraph')`; then synthetic `beforeinput`.
  Focus and a selection inside the host, the approval binding, usability, sensitivity and the
  deadline are rechecked before every step. The text is read back from the editor; text that did
  not land fails `editor_rejected_text`, never silently and never typed twice. No debugger
  permission and no CDP.
- `chrome_type_into_field` accepts the contenteditable found by `chrome_find_element` (nodeId,
  role/name) and a role=textbox wrapper whose single editable field is unambiguous; two or more
  fields fail `target_ambiguous`; a node inside an editor or a sensitive (password, payment,
  one-time-code, data-private/data-sensitive) editor fails `target_not_editable` before focus.
  The approval binds the wrapper and its editing host; a swap of either after approval types
  nothing (`target_changed`). Editing hosts report role `textbox`.
- The extension's own synchronous editing commands no longer quarantine its agent tab as
  user-used (their beforeinput/input events are trusted); real user input still does.
- Plugin 0.1.2: fixed messages for `editor_rejected_text`, `target_ambiguous` and
  `target_not_editable` (previously all `failed`), and clearer `chrome_type_into_field`,
  `chrome_type` and `chrome_click` descriptions. `chrome_click` accepts `{tabId, selector}` and
  `{tabId, nodeId}`; extra keys copied from `chrome_find_element` (`index`, `exact`) or `button`
  fail `invalid_args`, which the description now says. Schemas and the security model are unchanged.
- Failing-first tests: `extension/test/r23-richtext-typing.test.js` (Draft.js-like, Lexical-like,
  beforeinput-only and plain editors, nested wrapper; sensitive, ambiguous, swapped, rejecting,
  selection-escape, focus-refusal and deadline negatives).
- Unchanged: `chrome_clipboard_paste_text` still refuses contenteditable targets.

## Extension 0.1.1 — unattended reads after the agent's own navigation (R22)

- Fix: cron reads of the agent's own, never-user-touched workspace tabs no longer turn
  into `tab_unverifiable` on real sites. The all-frame activation probe located each
  frame through `window.frames`, which lists document-tree frames only; a child iframe in
  a shadow tree (reddit's devvit webview) made every probe fail, so reads, `tabs_list`
  details and navigating away were refused for as long as that page stayed open.
- Each frame now also counts its child frames in open and closed shadow trees
  (`chrome.dom.openOrClosedShadowRoot`). A frame absent from its parent's `window.frames`
  must be matched exactly by that parent's shadow-tree count; omitted, extra, ambiguous
  (nested under shadow siblings) or malformed frames, and shadow-tree `<embed>`, remain
  unknown and refuse. Activation in a shadow-tree frame is now reported as user use
  instead of unverifiable. The persisted frame-identity record format is unchanged.
- Cron reads (and cron departure checks for navigate/reload/close) of a tab that is still
  loading wait, bounded (8 s and half the remaining command deadline), for load
  completion and this worker's own completion certification, then check again. Waiting
  reads no page content; a read that still cannot be verified refuses as before and does
  not change the tab's provenance, so a later read succeeds once the page has loaded.
- Failing-first tests: `extension/test/security-r22-navigation.test.js` (real Chrome
  create → loading read → navigate → shadow-tree iframe → back → restart sequence,
  long loads, redirects, concurrent sessions, and refusal controls).
- Plugin unchanged (0.1.1).

## 0.1.1 — messaging-gateway-only broker host

- Require the actual `hermes gateway run` command, in addition to gateway startup
  readiness, before binding the broker. Desktop/dashboard imports of `gateway.run`
  also set `_HERMES_GATEWAY`; they are not gateway identity.
- Keep background plugin-discovery startup bounded to real gateway launches,
  including multiplex mode. Dashboard, CLI, TUI, ACP and standalone cron workers
  use the existing per-profile command-key remote path; cron retains `caller=cron`.
- Doctor explains broker ownership and non-gateway port-holder misconfiguration.
- Plugin version is 0.1.1; the unchanged extension remains 0.1.0 (same zip bytes).

## Unreleased — R20 revocation-safe binding and strict typing usability

- FINAL17 F19-01: typing binding checks the captured policy/access generation, connection
  and cancellation before each dispatch/retry, after read accounting, and before accepting
  either a match or miss reply. Revoked requests disclose neither target-existence result.
- FINAL17 F19-02: both typing tools share connectedness, visibility, disabled/read-only,
  hidden/inert and sensitivity checks before focus, after focus, each value/selection write,
  and each input/change event. Unusable fields fail without action with
  `FORM_MUTATION_TARGET_UNUSABLE`; changed bound identity/sensitivity uses
  `LOCAL_ACTION_TARGET_CHANGED`. Contenteditable typing retains the same strict checks.
- Click DOM/risk preflight is suppressed until explicit sharing approval on used or
  unverifiable workspace tabs; unknown write destinations are conservatively included on
  the forced card, and the approved click performs its normal execution safety inspection.
- Failing-first FINAL17 reproductions cover held read-accounting revocation, bind reply/retry
  revocation, both typing tools' pending-card/focus-handler usability races, and click denial
  in every mode. Read-redaction tests now seed sensitive page values after proving typing
  is refused, rather than requiring a forbidden sensitive write.

## Unreleased — R19 element-bound typing approval and gated target lookup

Fixes the FINAL16 release blockers (reviewer B: F18-05/F18-06; reviewer A: F20-01 to F20-05).

- **Approval is bound to the exact element (F18-05).** The typing target is resolved once in
  the content script's isolated world (`hermes-local-bind`) and kept there under a random,
  single-use id that only the worker holds; the page, broker and caller never see it. The risk
  and flow preflight and execution use that handle. Right before focus and every value change
  the content script requires the handle to be present, connected, in the same document, still
  exactly what the same query resolves to, and not newly sensitive; form usability is rechecked
  at the same moment. Otherwise nothing is typed and the command fails `target_changed`
  (`LOCAL_ACTION_TARGET_CHANGED`). Covers selector, nodeId, role, name, placeholder, label and
  the focused-element fallback.
- **The target lookup is a gated, accounted content read (F18-06, F20-01, F20-02).** The R18
  pre-approval `hermes-local-validate` message is removed. Before any page access only the schema
  is checked. The lookup is gated like `chrome.findElement` on the same document and recorded in
  the session's read set and result `flow` before it runs. On a user-used or unverifiable agent
  tab, attended callers get the existing sharing card first and the lookup (and risk preflight)
  run only after approval; cron is refused before any page message. The bind message carries the
  content script's quarantine check (F20-03).
- **New `target_not_found` result.** No matching field: nothing is typed. On ordinary and clean
  agent tabs this is answered before any card; on quarantined/unverifiable agent tabs only after
  the sharing approval (ordering tradeoff documented in docs/safety.md).
- **Label/name lookup on ordinary markup (F20-04).** Typing lookups by label, name, placeholder
  or role rank only editable fields, so a `<label>` before or around its input no longer wins;
  the accessible name used for matching includes a wrapping label.
- **Missing content script (F20-05).** The bind injects the content script once into the pinned
  document and retries, as commands already did.
- Tests: `extension/test/r19-typing-binding.test.js` (56; failing-first, 50 of 56 fail on R18
  sources) and updated R18/R3/local-confirmation fixtures for the bind message.

## Unreleased — R18 field lookup and portable text fixtures

- Separate typing payload text from target lookup for `chrome.typeIntoField` and
  `chrome.type`: label, accessible name, placeholder and role no longer accidentally
  require the field's existing text to equal the inserted payload. Selector/nodeId
  keep working; omitted target criteria use the active editable element.
- Resolve typing targets with a read-only document-pinned preflight before asking
  for approval in every mode. Schema validation remains the shared first admission
  check for every tool. Existing risk, sharing, quarantine and approval gates are
  unchanged; document/target changes after approval still fail closed.
- Add failing-first target-form and no-approval-on-invalid-arguments regressions,
  including the real worker-to-content-listener approval path for label/name.
- Read repository text and read/write text fixtures explicitly as UTF-8 in Python
  tests, fixing the catalog read on Windows' cp1252 default.

## Unreleased — catalog and release metadata

- Rewrite the draft catalog for R17e plus the license metadata, including the
  accepted initial-membership residual, F19-01 and qualified live-test results.
- Reconfirm `requires_hermes: ">=0.23.1"` from released Hermes source: stable
  conversation IDs in tools/pre-tool hooks set the floor; see `docs/testing.md`.
- Releases ship the extension zip and `SHA256SUMS` only, **unsigned, with no
  attestation** (owner decision 2026-11-26), same as Sidecar for LibreOffice.
  Checksums show integrity, not builder identity. No runtime code changed.

## Unreleased — R17e acceptance and tidy-ups

- Live acceptance registered: `macos-r17e-live` (CfT 156/145) and `windows-r17e-gui`
  (CfT 156/149) on commit b39a2e8, tree 99e4c765. Docs only plus test fixture.
- Test fake storage now returns copies with recursively reversed object keys, as
  real Chrome storage may; this would have caught the R17e key-order defect (F19-03).
- Docs: 6 is the working-set overflow limit, 10 the hard ceiling (F19-04); the
  no-auto-eviction-once-5-stranded behavior (F19-01) and the initial-membership
  residual are accepted and documented.

## Unreleased — R17e restart availability

- Compare canonical frame/document/parent identities by field, not JSON object key
  order. Chrome session storage can reorder dictionary keys; unchanged provenance
  must remain usable after worker restart, including the last own navigate/reload.
- Sorted-storage regression tests retain refusal for replaced, omitted, reparented
  and malformed frame identities. No permission or quarantine policy changes.

## Unreleased — R17d code-only follow-up

- Ten-open-own-tab hard ceiling per profile, counting unknown/stranded and moved
  tabs; `agent_tabs_full` refuses before create/eviction and asks the user to close
  agent tabs. Unknown tabs are never automatically closed.
- Correct total-initial-membership-loss residual (no storage fault, move or
  document replacement required); pending-create intent reconciliation deferred.
- Correct confirmed-absent/discard-replacement comment; fail-closed behavior unchanged.
- Offline-only verification; browser-backed panel smokes and live acceptance NOT_RUN.

## Unreleased — R17 structural storage-fault protection

- Replacement candidate fixes failed-first-creation candidate classification; adds
  load-complete document refresh, stranded-tab working-cap exemption and cron-list
  omission notes, independent second-write attempts, cached identities with no
  awaited post-probe storage, nonsticky transient probe failures, pre-load forget,
  confirmed-absence pruning and startup pending-key cleanup. Dead invalid-epoch
  reads are removed. R16 fallback reproduction did not exhibit the creation gap.

- Workspace/profile tags on every known-member pending-use, used and unused record;
  restart classification unions those records with history/journal, without adopting
  protected IDs as owned tabs. Per-tab provenance commits before grouping or a read.
- Isolated-world per-document `sidecarUserUsed` survives worker death even when sticky
  activation is false; all probes/read checks consult it. Failed/unacknowledged input
  marks retry with bounded backoff and on reconnect, including IME composition input.
- Storage failures remain tab-scoped and fail closed. The first-ever never-persisted
  membership-loss residual is explicit in `docs/safety.md`.
- Tests-first FINAL13 reproductions and FINAL12/13 storage-boundary matrix run through
  actual content/runtime/read handlers. Hash-bound live acceptance remains external.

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

## Unreleased — R13 user-activation typing-leak guard

- Cron refuses close, explicit navigation and reload of user-activated or
  activation-unknown agent tabs. All-frame sticky activation checks fail closed
  on errors, missing frames, discarded/restricted pages and timeout, and run
  again in the serialized visibility queue before dispatch.
- Automatic cap eviction for every caller selects only verified-inactive
  background tabs, oldest first; otherwise `cap_reached_user_used_tabs` tells
  the user to close tabs themselves. No unsafe eviction approval shortcut.
- Attended callers must explicitly approve close/navigation/reload of such tabs,
  including in YOLO. The card warns about Leave site?, foreground takeover and
  typing reaching that window until the user clicks back.
- Register the verified r12 Mac receipt for cb8ce3f separately. Windows r12
  failed the real typing check on both browsers and is not registered as passing.

## Unreleased — R12 window-close regressions

- Advance the close focus baseline only for an intended, confirmed whole-window
  removal; multi-close can finish across two unfocused windows without accepting
  external focus changes. Ignore unrelated unfocused windows opening meanwhile.
- Include popup windows in the final populated strip read, with normal-window
  focus comparison kept separate.
- Return a created workspace tab with an old-tab-not-closed note when eviction's
  safety record cannot be saved; partial batch diagnostics name earlier closes.
- Document Chrome bringing the whole background agent window forward for a
  Leave site? prompt; Sidecar neither answers nor suppresses the prompt.
- Register the hash-verified macos-r11-live receipt for 86283aa.

## Unreleased — R11 final close guards

- Retain unresolved records on non-absence Chrome read errors and hung lookups;
  only Chrome's specific No tab with id answer proves observed absence.
- Bind the final window focus and ordered tab strip in one populated window read.
- Distinguish a failed/timed-out safety-record save before removal dispatch as
  `not_dispatched`, with no close by that attempt, from a dispatched stuck close.
- Document session-record loss on extension reload/update/disable-reenable and
  Chrome's own beforeunload tab-selection behavior.
- Register the hash-verified macos-r10-live and windows-r10-gui receipts for f4aa767.

## Unreleased — R10 durable unresolved actions

- Save unresolved remove/activate markers before dispatch and restore them before
  command admission after a service-worker restart; fail closed on storage errors.
  Browser-session changes discard stale ids. Restored records require confirmed
  removal/absence, not a timer or a generic prompt answer.
- Final close-strip checks now follow marker persistence and the bounded call's
  target reads; screenshots of an already-visible fenced tab remain read-only.
- Settling guidance offers closing the tab yourself or choosing Leave. Window-close
  cards claim focus transfer only for focused windows; attended YOLO closes without
  a card, while cron restrictions remain unchanged. Queued close calls retain the
  owner's deadline for close-not-completed diagnostics. Approval expiry has its own
  wrapping line at narrow panel widths.
- Both R9 receipts are registered for 45a2062 with verified artifact/document hashes.
  R10 live evidence is a separate hash-bound gate.

## Unreleased — R9 unresolved-window fencing

- Unresolved tab removals and activations fence visibility work in that window
  after timeout; other windows continue. Records clear only on original-call
  settlement, tab removal events or observed absence, never a timer or Pause.
- Focused own-workspace window closure asks attended callers and refuses cron;
  cards name the focus transfer and removal rechecks the bound focus.
- Eviction skips unresolved tabs and enforces a hard cap + 1 ceiling. A completed
  create whose eviction stays open returns the created tab with a clear note;
  subsequent creates refuse without effects until the window settles.
- Target-change diagnostics no longer claim nothing happened; structured tab IDs
  report earlier closes without echoing page text.
- R8 Mac and Windows receipts registered for 549c3e0, retaining composite CfT 156
  coverage and the Windows TEMP-permission exception. R9 live evidence is separate.

## Unreleased — R8 bounded tab actions

- Deadline-bounded visibility ownership and Chrome mutations; a cancelled close
  prompt reports `LOCAL_ACTION_CLOSE_NOT_COMPLETED` without wedging other profiles.
  Late continuations cannot dispatch additional effects; Chrome calls already sent
  cannot be cancelled or rolled back.
- Queued unrelated work no longer aborts a close. Multi-close tolerates Chrome's
  opener re-pointing while retaining external reorder/activation checks.
- Closing the only workspace tab closes its window under normal policy; attended
  user-window cards name the closure and cron refuses user-window closure.
- Legacy migration accounts for its own completed moves shifting later indices.
- R7 Mac receipt registered for 783912c. Windows doctor read-denial diagnostics
  and damaged-state fixture use the supplied Windows R7 fix; its unpatched
  receipt is not registered. R8 live acceptance is a separate hash-bound gate.

## Unreleased — R7 visibility serialization and diagnostics

- One per-browser FIFO for worker visibility mutations, deadline-bounded waiters,
  per-effect close revalidation and one-tab-at-a-time removal. Competing visibility
  intents invalidate an in-flight close before its next effect. External Chrome
  changes remain non-atomic; effects already dispatched are not rolled back.
- True screenshot round-robin across three or more profiles, retaining per-profile
  admission caps, global quota pacing, slot watchdogs and late-result fencing.
- Unreadable/invalid pairing.json now fails closed without replacement, with a
  fixed log line and explicit status/doctor recovery diagnostic.
- R6 macOS receipt registered for cc049ca. R6 also added post-revocation eviction
  fencing, explicit close successors and stricter pairing validators. R7 live
  evidence is a separate hash-bound gate; no Windows R7 result is claimed here.

## Unreleased — per-profile windows (R5)

- `a761da5` passed `macos-r5-live`: 45/45 checks and shipped harness 9/9 on each
  of CfT 156 and 145; concurrent scheduler profiles included. Windows R5 product acceptance is recorded with its shipped-suite UTF-8 test failure and separately passing patched suites. See `docs/testing.md` for scope.

- Each Hermes profile now gets its own unfocused, browser-session-bound agent window per
  paired Chrome profile, reused across runs and worker restarts, recreated only after close.
  Groups retain `Sidecar · <profile>` names; cap/eviction is local to the profile window.
- Screenshots are globally paced across windows to respect Chrome’s extension-wide capture
  quota; authorization and topology are checked after waiting, before any tab activation.
- Legacy shared-window groups migrate lazily without hiding the visible legacy tab.
  Current-window groups remain an explicit opt-in with a shared-visibility warning.
- Cross-profile create/activate/screenshot coverage checks zero visibility writes to other
  profile windows. R4 receipt registered; protocol 3.3 vectors use the neutral profile `main`.

## 0.1.0 — Unreleased (not yet published)

Security round 4 (design decided in `docs/SECURITY-DECISIONS-R4.md`; covered by unit, fixture and
cross-implementation tests; passed the hash-bound R4 macOS run; R5 Windows product acceptance later recorded with a test-only UTF-8 failure in the shipped suites — see `docs/testing.md`):

- Protocol 3.3 pairing (protocol 3.2 and 3.1 requests are refused with `426 update_extension`). The
  request MAC also binds the label and Chrome profile (`… + "|" + sha256(label) + "|" +
  sha256(chromeProfile)`, an absent value hashed as `""`), and the answer's proof also binds the
  profile the panel will link and the label it will store; a relay can no longer rename a pairing,
  revoke another pairing by naming its label, or change the linked profile. Each pending code keeps
  the nonces it has seen and refuses a request whose nonce it already saw; a code is consumed only by
  a successful pairing. A broker start voids every pending code, so a request captured while the
  broker was down can never be delivered later (a code made before a Hermes restart is unusable; run
  `/sidecar-chrome pair` again). New `pair33` vectors; `pair32` and `pair31` are kept marked legacy.
  A successful pairing's key derives from the code and public values, so a code must stay secret
  after use.
- Panel pairing messages: a refused pairing (`401`) no longer says "Get a fresh code" (the port may
  be wrong, or Hermes may not be running); it says the same code may still work if Hermes was not
  restarted, and that a restart voids it. Only a malformed code marks the code field invalid; an
  impostor's refusal, `401`, `429` and busy keep it unmarked.
- Windows profile folders: a readable name of at most 16 characters plus the **full** 64-hex
  SHA-256 of the exact profile name, and a private `profile-name` record in each folder; a record
  naming another profile fails closed (nothing read or written, one log line). Round 3's 8 hex
  digits were not enough: two valid names were shown to share a folder. Older folders are adopted
  only under the round 3 privacy checks and only when their recorded or derivable name matches
  exactly; ambiguous ones are left alone.
- Tab visibility: before every activation, focus, foreground creation, close or eviction the
  extension records each affected window's id and active tab (id, URL/document), the target's
  window and index and, for a close, the tabs that could become visible; it recomputes them right
  before the Chrome call and fails with `LOCAL_ACTION_TARGET_CHANGED`, changing nothing, on any
  difference.
- Closing any tab, background tabs included, is a write to the closed tab's origin (plus the
  visibility writes when it was visible).
- Workspace cap: eviction never closes a tab that is visible in its window (if only visible tabs
  are left, the cap may be exceeded by one until a later call); a planned eviction is a write
  destination of the command, shown on the card, and runs only after authorization and the same
  recheck.
- Callers: any value other than exactly `chat`, `panel` or `cli` (including `unknown`) gets cron
  rules.
- Wildcard site grants on known multi-tenant hosts that are not public suffixes (`*.sharepoint.com`,
  `*.atlassian.net`, `*.slack.com`, `*.zendesk.com` and others on a short list) show a warning and
  need a second confirmation in the panel.
- The paste card says the pasted value becomes readable to the page and to later reads.
- The doctor's old-state line says whether the gateway will move an old `pairing.json` or leave it
  in place (it then still holds keys).
- Docs: the profile-folder claims (round 3 called the 8-hex names injective and said profiles never
  share a folder), the "every visible-tab change" and "any action a page can observe" wording are
  narrowed to the rules above, with the guard's remaining blind spots listed in `docs/safety.md`.
  `scripts/e2e_harness.mjs` speaks protocol 3.3: it recomputes the request MAC and the answer's
  proof from the code it was given and checks that the same request sent again is refused.

Security round 3 (design decided in `docs/SECURITY-DECISIONS-R3.md`; covered by unit, fixture and
cross-implementation tests; the round 3 commit passed live runs on macOS and Windows 11, receipts
`macos-r3-live` and `windows-r3-gui` — see `docs/testing.md`):

- Protocol 3.2 pairing (replaced by 3.3 in round 4): no secret travels in either direction. The request MAC binds the port the
  panel connects to (`mac = HMAC(PK, "pair|extensionId|nc|port")`), so a request relayed to a
  broker on another port fails. The broker answers `{pairing, profile, label, ns, proof}` with no
  token; both sides derive `T = HMAC(PK, "pair-key|nc|ns|port|pairing")` and K from it as before.
  The panel refuses an answer that contains a `token`. New `pair32` vectors; `pair31` is kept
  marked legacy. Remaining pairing-time risk: an offline guess against a PBKDF2-600000 MAC over a
  60-bit code, by a listener present at pairing time.
- Data-flow guard: `findElement` draws a highlight and scrolls by default, so it counts as read
  **and** write unless called with `visual: false`; a test checks every tool's default arguments
  against its class. Activating a tab, opening one in the foreground, focusing a window and closing
  the visible tab count as writes to the origin of the tab shown and of the tab hidden. (Round 4
  found two gaps — the workspace cap closing a visible tab, and topology changes while a card
  waits — and added closing a background tab.)
- Pairing rate limit: a request refused by the origin or shape checks no longer uses up an
  attempt; the panel shows "Too many attempts — wait a moment" for `429` instead of "wrong code".
- The protocol 1 pairing-file import reads and deletes nothing unless that old folder and each
  file pass the same privacy checks as the current location; otherwise it is ignored.
- Windows: the `<root id>` folder name is derived from the Hermes root folder's identity (canonical
  final path, volume serial and file id), so different spellings of one folder share state and
  different folders never do. Profile folder names add 8 hex digits of SHA-256 over the exact
  profile name, so names differing only in case or punctuation get different folders; 8 digits
  still let two valid names collide (replaced by the full hash in round 4).
- The broker's replay cache is kept per pairing, so one pairing's requests cannot push out
  another's.
- Docs: one statement per fact across README, SECURITY, CHANGELOG, catalog and docs (Windows
  state location, live-test status per receipt, pairing residual, guard limits including restart
  cases, per-profile key separation within one OS account, decision-log rings). New
  `scripts/release_manifest.py`: `release/MANIFEST.json` binds a commit's plugin files and
  extension zip hash to the receipts (`scripts/release_receipts.json`) that tested those exact
  hashes. `scripts/e2e_harness.mjs` spoke protocol 3.2 and checked that neither pairing message
  carries a secret.

Windows state location (I3):

- On Windows Sidecar's secret state no longer lives in the Hermes home: other programs often give
  extra accounts write access there, and Sidecar (correctly) refused to start. It now lives in
  `%LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\` (one folder per Hermes install,
  per-profile command keys and screenshots under `profiles\<profile slug>\`), every folder created
  private; %LOCALAPPDATA% and the shared Atlas Omnia folders may be readable but not writable by
  others. macOS and Linux are unchanged. A private old `pairing.json` is moved on the first gateway
  start; one that is not private is ignored (pair again). An old file is also left in place when
  the new folder already has state; it still holds keys, so delete it.
- New read-only `/sidecar-chrome doctor` (and `plugins/atlas-sidecar-chrome/doctor.py` without
  Hermes): the chosen state location and PASS/FAIL per folder and file; it changes nothing.

Security round 2 (design decided in `docs/SECURITY-DECISIONS-R2.md`; covered by unit, fixture and
cross-implementation tests, by a live macOS run in Chrome for Testing 156 and 145, and, with the
I3 state location, by a live Windows 11 run in Chrome for Testing 156 and 149; neither run
exercised every control — see `docs/testing.md`):

- Protocol 3.1 pairing (replaced by 3.2 in round 3): 12-symbol codes (`XXXX-XXXX-XXXX`, 60 bits) with no public code id; both
  pairing MACs keyed by PBKDF2-HMAC-SHA256 of the code (600 000 iterations, salt bound to the
  extension id and nonce); at most one pending code per profile; `/sidecar-chrome pair` issues a
  code only when the broker is provably listening and prints its port. Pending codes stay in
  clear in the private `pairing.json` (they were never hashed in protocol 3).
- `/v1/pair` answers 403 to any Origin other than the shipped extension id or one in the new
  setting `extra_extension_ids` (round 1 documented this but did not enforce it); attempts are
  limited by time per origin (1 per 2 s, burst 3) instead of "void after five"; constant work when
  no code is pending.
- Panel chat bodies are AES-256-GCM encrypted under a key derived from K; plaintext chat bodies are
  refused; a fresh signed status check precedes every chat post. Signed requests older than the
  broker's start are refused.
- `/v1/status` returns only the calling pairing's own label and links. A reserved pre-auth slot for
  a known pairing, a `busy` answer the panel shows as "Sidecar is busy — retrying", a 64 KiB read
  limit before MAC checks on the small panel endpoints (`/v1/chat` has its own 1 MiB limit), and a
  dummy proof for unknown command-key ids.
- Every tool is classified read / write / both / neutral in one tested table
  (`extension/src/tool-classes.mjs`; round 3 widened it for default visual feedback and tab
  visibility); reads now include `visual.highlightElement`, frame and
  download lists and the element text that page actions return; every page action (every click,
  `selection.set`, the visual overlays) counts as a write to the page's origin, a reload as a write
  to the tab's origin. Tab and window lists return origins
  only unless `includeDetails: true`, which counts as a read of every returned origin (cron: details
  only for granted origins).
- The read set lives on the broker per (profile, session), 24 h after the last read, sent with
  every command; the extension merges its own copy and fails closed for a session whose copy it
  cannot save. The worker now actually sends each command's read origins as `flow` in its result
  frames (ok and error; capped at 64 with a "more sites" entry); the broker keeps the clipboard /
  unknown / "more sites" placeholders and marks a set that outgrew its limit.
- The model can now ask for tab/window details: `includeDetails` is in the plugin's
  `chrome_tabs_list`, `chrome_tabs_query` and `chrome_windows_list` schemas (they refuse unknown
  properties). The redundant `activeTab` permission is gone (`<all_urls>` covers it).
- Found in the round 2 live run: Hermes can load plugins on a background thread before the gateway
  module is imported, so a `hermes gateway run` process sometimes registered the plugin before it
  could tell it was the gateway, and that profile never attached to the broker (no command key;
  `/sidecar-chrome pair` refused). A process launched as `gateway run` now waits (up to 120 s) until
  it is provably the gateway and then attaches; other processes never wait.
- Cron: `windows.focus` is always refused. New per-profile "Unattended only" switch (on by default
  for profiles linked by a link request) treats every request of that profile as cron.
- Tab context in panel chat is now actually labelled as untrusted page data (title JSON-escaped,
  200 characters; URL origin + path only). Round 1 documented this but did not implement it.
- Grants: wildcards on any suffix of the full Public Suffix List (ICANN and private sections) are
  refused; the list ships as a generated module (MPL-2.0, see NOTICE).
- Approvals, denials and mode changes have their own log ring that routine reads cannot evict;
  download results give the file's base name only; dead evaluate/debugger entries removed.
- Windows: every state directory must be owned by the user and not writable by others (checked
  from the Hermes root down in round 2; from %LOCALAPPDATA% down since I3); secret files are
  created with their private ACL in place.
- Docs: claims corrected against the code (pending codes are not hashed, `pairing.json` is as
  sensitive as every pairing, downloads for cron are all or nothing, the guard's limits), live
  test status stated per run. `scripts/e2e_harness.mjs` spoke protocol 3.1 (passed live on macOS and
  Windows 11).

Security round 1 (design decided in `docs/SECURITY-DECISIONS-R1.md`, including its integration
amendments; covered by unit, fixture and cross-implementation tests):

- Wire protocol 3, mutual authentication. Both sides keep only K = HMAC-SHA256(token,
  "sidecar-chrome/k1"); the token never travels after pairing. The extension verifies the
  broker's proof before sending anything; panel HTTP requests are signed (timestamp + nonce,
  replay cache) and every response is signed. Protocols 1 and 2 are refused.
- Pairing codes are 10 characters (`XXXXX-XXXXX`); the code never travels (code id + MAC, and
  the broker proves it knew the code). Wrong attempts count per code. Residual pairing-time risk
  is documented. (Replaced by protocol 3.1 in round 2.)
- Per-profile command keys in each profile's own home; the broker derives the profile from the
  key, challenges every request on the same connection and signs its responses. The 30 s
  verified-broker cache is gone.
- Links are broker-authoritative: the extension can only remove links.
- Pre-auth limits: 4 unauthenticated connections, 4 KiB pre-auth budget, fragment-count limit.
- `API_SERVER_KEY` is sent only to an API listener proven to belong to this gateway process.
- State files fail closed: owner/mode/no-symlink checks on POSIX, ACL read-back on Windows;
  no secrets written when privacy cannot be verified.
- Browser policy: paste without explicit text is a clipboard read (always asks, never
  grant-covered); clipboard write is never grant-covered; sensitive submits ask regardless of
  destination; read→write data-flow guard per session (a write to an ungranted destination asks
  when the session read any other origin; link/form destinations come from the extension's own
  preflight); for cron, grants define where it may
  operate at all (reads included); cron downloads need "May use my tabs"; workspace ids bound to
  the browser session; a policy generation counter invalidates older authorizations on unlink,
  grant removal, mode change and Pause.
- `minimum_chrome_version` 140; the worker fails closed if storage cannot be limited to trusted
  contexts. Grant input rejects public-suffix wildcards and plain `http://` (except loopback hosts).
- Notifications: at most 3 per profile per 10 minutes, then a summary; punycode hostnames. The
  decision log keeps 200 entries plus a dropped-entry counter.
- `chrome_evaluate` is not available in v1: removed from the tool list (35 tools), refused by the
  extension before dispatch, no evaluate switch in Settings. Link cards keep focus off
  Allow (Deny is the emphasized button); screenshot capture is serialized per window; tool errors
  never list pairing labels.
- `identity`/`identity.email` permissions removed; a pairing's default name is `Chrome`.
- Extension ZIP built from an explicit runtime allowlist; an unlisted file fails the build.
- A pairing revoked in Hermes (unpair or replaced label) gets a signed "pair again" answer for
  30 days instead of looking like an impostor.
- Worker: pairing changes link the creating profile before the new socket sends its first
  `links` frame (links frames can only remove links on the broker).
- New `SECURITY.md`; docs rewritten for protocol 3; local paths and internal names removed.
- Test evidence is no longer kept in the repository; smokes write it outside the tree.
- Protocol 3 cross-implementation test (Python broker + the extension's own JS under Node) and
  a protocol 3 `scripts/e2e_harness.mjs`.
- Live: on macOS the round 1 build passed 28 of 28 checks in Chrome for Testing 156 and 145; on
  Windows real-ACL checks and a protocol 3 broker probe (36/36) passed and the suites ran, without
  a real Chrome. See `docs/testing.md`.

Earlier pre-release hardening:

- The keep-alive `alarms.onAlarm` listener is registered at worker top level.
- Pairing changes are coalesced into one reconnect, only when the stored pairing or port differs
  from the live socket's.
- A panel opened as a normal tab shows "Paired" after saving and relies on status polling.
- Tool error codes `target_changed`, `busy` and `forbidden`, each with a fixed plugin message.
- Screenshot fallback directory keeps at most the 20 newest PNGs and none older than 24 hours.
- Windows state files: protected DACL for the current user's SID, SYSTEM and Administrators,
  inheritable on directories, via `SetNamedSecurityInfoW`.
- `requires_hermes` stays `>=0.23.1`, with the reason recorded in `plugin.yaml`.

Unattended (cron) mode:

- One broker per gateway shared by every Hermes profile; pairing state in the Hermes root.
- Several Chrome pairings, link requests allowed in the panel, `chrome_target` routing.
- Agent workspace (unfocused agent window or tab group), per-profile site grants, `needs_approval`
  fast-fail with a Chrome notification.

Initial build:

- Sidecar for Chrome native Hermes plugin and companion MV3 extension.
- Loopback broker and user-initiated pairing.
- Browser tools, extension-owned approvals/Pause and field redaction; evaluate off by default,
  debugger excluded.
- Side panel pairing/chat/settings; API credentials stay server-side.
- macOS and Windows release targets; live acceptance pending.
- Bundled guidance, privacy/safety/architecture docs, draft catalog, deterministic packaging
  and a later-run Playwright harness.
- Ported Atlas Omnia's MIT Hermes for Chrome; removed Node gateway, native host, MCP bridge and
  panel Direct API client.

## Operational reference carried forward from the pre-0.4.5 README

These detailed behavior and historical version notes were moved out of the README for 0.4.5. Version-specific observations describe their original release, not new acceptance evidence; the current release entries above supersede older limitations. Current setup and policy summaries are in README.md and docs/safety.md.

### Restart recovery and unavailable agent tabs (R17)

After a gateway restart, lost connection or sleep, Chrome may restart Sidecar's
worker. If an own tab changed documents while that worker was down, unattended
operations can answer `tab_unverifiable`: Sidecar cannot establish that the current
page is the untouched one it recorded. This is not permission to read it as a user
tab. An attended request shows an explicit sharing card; closing the tab clears its
quarantine, and cron can create a fresh tab instead. Stranded unverifiable tabs do
not consume the five-tab working cap and are never automatically evicted. They
still count toward a separate ten-open-own-tab ceiling per profile, including own
tabs moved out of the agent window. At that ceiling, `agent_tabs_full` asks you to
close agent tabs yourself before creating another. Cron
detailed lists omit each such tab and include a per-tab `tab_unverifiable` note.
While the worker is alive, complete inactive-document verification refreshes its
record on load completion (including own navigate/reload and restored replacements).
Transient probe failure affects that call only; it does not poison the worker lifetime.

### User-used agent tabs (R15)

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
These lasting marks also apply to your own user tabs for **writes/departures**:
cron with my-tabs is refused after observed use, and YOLO does not skip attended
warning cards. Ordinary non-workspace user-tab reads keep their existing policy.
Automatic eviction never offers an unsafe override (`cap_reached_user_used_tabs`).
An unused discarded agent tab with intact session provenance may be activated
by cron after the departure guard; used/unknown discarded tabs refuse. Chrome may
leave a hidden activated tab unloaded; an explicit guarded reload is also allowed
only with intact unused provenance. Activation does not promise document restoration.
Replacement tab IDs retain marks, ownership and cap accounting.
Frozen, discarded or uninjectable tabs cannot be verified: cron never reads,
closes or evicts them; creation refuses if no verified-inactive candidate remains.
Blank agent tabs are created as `about:blank`. Chrome cannot inject there: only
a locally recorded, agent-created, never-navigated blank may depart or be evicted
without a probe. Any navigation/loading event clears that provenance; worker
restart loses it and fails closed. This exception never authorizes page reads.

Cost: a cron loses a touched agent tab until you close it yourself; create a fresh
agent tab for unattended work. This is deliberately conservative, not a field-name
redaction heuristic. Page-driven self-navigation, self-reload and `window.close()`
can still raise prompts and bring the agent window forward. Protection begins when
an in-page event or activation check observes use. Browser UI/omnibox typing is not
a content-script event and is NOT covered by this promise; do not use agent windows
for private address-bar searches. Copies in other tabs/server-side drafts are also
outside this tab-local protection. Chrome provides no atomic activation/topology/
mutation transaction; the trigger-side final-sample gap remains.

### Use with Hermes cron jobs

Hermes cron jobs of any profile can drive the Chrome you are already signed in
to, instead of Hermes's own browser. Example: a moderation profile, here called
`moderation`, that moderates a forum at `example.com` with the Chrome profile
signed in to the moderator account.

1. **Pair** that Chrome profile once from any Hermes profile, here `main`:
   `/sidecar-chrome pair Mod`, then enter the code in that Chrome's Sidecar
   panel. The pairing profile (`main`) is linked automatically.
2. **Link** the cron profile: in a `moderation` chat run
   `/sidecar-chrome link Mod`. The panel shows “Hermes profile `moderation`
   wants to use this Chrome”; click **Allow** in the panel (a Chrome
   notification points there if it is closed). No answer in 2 minutes = not
   linked. Remove a link in panel **Settings → Linked Hermes profiles**.
3. **Grant sites**: in **Settings**, under `moderation`, add
   `https://*.example.com` (scheme + host; `*.` covers the domain and its
   subdomains; ports must match; no paths; no wildcards on public suffixes such
   as `*.co.uk`; `http://` only for localhost, 127.0.0.1 and [::1]). A wildcard on a
   known multi-tenant host such as `*.sharepoint.com` or `*.atlassian.net`
   covers other organizations' sites too: the panel warns and asks you to
   confirm twice (the list of such hosts is short). Grants exist only in that panel;
   Hermes, the broker and tool arguments cannot add them. **For cron runs the
   grants are the only sites the run may read or act on at all.**
4. **Pick the Chrome** in the profile: set the plugin setting
   `chrome_target: Mod` for `moderation` (not needed when only one Chrome is
   linked to it).
5. **Unattended only** (panel **Settings**, per profile) is already on for
   `moderation`, because it was linked through a link request: every request
   from that profile, including its interactive chats and CLI calls, is then
   treated as a cron run. It is off for the profile that created the pairing;
   turn it on there too if that profile should never act outside its grants.
   A request whose caller is not exactly a chat, panel or CLI call is treated
   as a cron run too.

What a cron run can do:

- New agent tabs open in the background in a **separate agent window per Hermes profile** (created
  unfocused on first use, reused by later runs, recreated after you close it or
  restart the browser) in a tab group `Sidecar · moderation`. Two profiles never share the default window.
  Settings can explicitly opt in to a tab group in your current window, sharing visibility
  with your tabs and other groups. Existing shared-window groups migrate lazily: background
  tabs move on the next open; a visible legacy tab waits until made background. Agent tabs are never activated in your
  window, `chrome_windows_focus` is always refused for cron, and a workspace
  normally keeps at most 5 agent tabs: eviction picks the oldest background tab
  verified to have no sticky user activation in any frame. Activated or unknown
  tabs (including restricted, discarded, incomplete or timed-out checks) are never
  evicted. With no safe candidate, creation refuses `cap_reached_user_used_tabs`;
  close those tabs yourself. Cron also cannot explicitly close, navigate or reload
  an activated/unknown agent tab. Attended close/navigation/reload requires a
  specific approval even in YOLO, warning that **Leave site?** may bring the agent
  window forward and typing goes there until you click back. Checks run again in
  the visibility queue before dispatch. The working-set overflow limit is 6 tabs; the hard
  ceiling is 10 own tabs per profile, counting stranded and unknown ones
  (`agent_tabs_full`; never closed automatically). If
  an old tab does not finish closing, the create returns its new tab with a note;
  further creates and visibility changes in that window refuse until Chrome
  confirms settlement. The session-bound record survives service-worker restarts,
  but a full browser restart, extension reload/update, or disabling then re-enabling
  the extension clears Chrome's `storage.session` and drops it. Observed absence
  means Chrome's specific **No tab with id** answer, not another read error or a
  hung lookup. You can close that tab yourself, or answer
  **Leave** in its page prompt; **Cancel** need not clear the record. A screenshot
  of the already-visible tab still works because it activates nothing. Chrome itself
  may bring a tab showing a **Leave site?** prompt to the front of its window,
  and may bring the whole background agent window to the front on screen during
  a close or tab clean-up. Sidecar does not answer, suppress or work around this
  prompt; doing so would be a new action. After Leave, Chrome chooses the next
  visible tab. Sidecar controls neither choice.
  This prompt needs a page the user interacted with. Other
  windows continue normally. Closing unfocused own workspace windows follows
  normal policy; closing a focused own window asks in attended chat (except YOLO,
  which proceeds without a card) and is refused for cron in every mode. Closing its own agent tabs needs
  no separate approval otherwise, but
  closing a tab counts as a write to that page (see **Limits and risks**). Whether a new window really stays behind yours depends on
  the OS and page behaviour. Earlier Windows no-focus checks did not cover the
  later reproduced “Leave site?” foreground/typing failure. The quarantine guards
  reads and actions; it is not a promise that Chrome will never raise a window.
- Cron jobs see and act only on that profile's agent tabs, and only while the
  tab's current origin is granted. If a page redirects to an ungranted site, the
  next read or action fails with `needs_approval`. Turn on **May use my tabs**
  for the profile to let it read and act on your own tabs, still only on granted
  origins; tab lists then include your tabs, with titles and URLs only for
  granted origins.
- Cron download reads list/wait only for download IDs started through Sidecar by
  that Hermes profile and recorded in session storage; all other items are omitted,
  even with **May use my tabs**. Page-initiated downloads are not attributed to
  Sidecar. Attended reads of other items require approval naming the downloads.
  Cancel/open retain their separate policy; opening still asks.
- Granted sites run that profile's risky actions without asking (logged as
  `auto-approved (site grant: moderation)`); cross-origin links and navigation
  run only when the destination is granted too.
- **Always asks, even on granted sites** (so a cron run fails): password,
  payment and one-time-code fields and submits on such pages (whatever the
  destination); clipboard read, including paste without explicit text;
  clipboard write; file upload (unless **Unattended uploads on granted sites** is on, see
  below); opening downloads; navigation to non-HTTP(S) URLs.
- When a cron action needs approval that is not granted, it fails at once with
  `needs_approval` (no 60 s wait) and Chrome shows “moderation's cron needed
  approval for <action> on <origin>” (no page content; at most 3 such
  notifications per profile in 10 minutes, then a summary). Pause blocks every
  tool; YOLO is unchanged and separate.
- Requirements: the computer is awake, Chrome is running with the extension
  loaded, and the Hermes gateway runs the plugin. The side panel may be closed.
- For an unattended profile prefer a toolset with only `sidecar-chrome`: other
  tools (terminal, files, web) are outside the browser gate.

#### Draft PDF attachments (0.4.3)

`chrome_mail_draft_attach {draftId, filePath, fileName?, tabId?, timeoutMs?}` attaches a local PDF from this profile's
approved `upload_dirs` (maximum 10 MiB). `fileName` changes only the outgoing basename; the source is unchanged.
It uses the upload approval card, or the existing opt-in unattended-upload permission on a granted own-workspace tab.
Draft/read lane, expected-account, model-endpoint, Pause and workspace checks still apply; generic uploads remain
refused in the draft lane. There is no send step. The tool is included in `toolset: mail`.

`present_after_save` means one matching name/size-label chip, upload finished, plus fresh saved-draft UI evidence.
It does **not** prove byte equality. Same-name/same-size-label chips are not uploaded twice: `alreadyPresent: true`
requires the identical source from a verified attempt in this document; different or unknown source bytes stay
`unverified` without another upload. A different size label is a distinct attachment.
An uncertain/failed upload answers `attached: false, status: unverified`; do not retry it. Readback now includes
`attachments: [{name,sizeLabel,uploading}]`. Attachment/menu/size/save anchors are **provisional**, fixture-tested,
not observed on real Outlook. Unknown size formats or missing saved evidence remain unverified.

#### Mail lanes (0.4.0 - 0.4.2)

For a mail profile, give its grant on the Outlook origin the browser shows (`https://outlook.cloud.microsoft` or
`https://outlook.office.com`) a **draft** (or **read**) lane in the Sidecar
panel: the profile then reads and drafts through `chrome_mail_*` tools (list, search, open, draft new/reply/update/
save/readback; no send tool exists) and generic clicks, typing and keys are off on that site. The same grant can bind
the expected signed-in account and require that every model route of the profile is one of the listed endpoints
(local model only). Profiles and grants without these options behave exactly as in 0.3.0. Since 0.4.1 the Outlook
adapter is anchored on a structure-only capture of the real page (some fields are still provisional; `chrome_mail_ready`
lists them). Outlook creates a draft as soon as compose opens, so a failed draft operation reports `draftLeftBehind`
with its `draftId` instead of silently leaving an extra draft. Since 0.4.2 a mail job needs no tab tools:
`chrome_mail_open_tab {}` opens (or reuses) the profile's own mail tab on its granted mail site, the other mail tools
use it without a `tabId`, and `chrome_mail_close_tab {}` closes it; opening a message on the real app (a same-page
route change) works, and a list that a background tab has not drawn yet answers the retryable `mail_list_not_ready`
instead of an empty list. Details and limits: [docs/safety.md, "Mail lanes"](docs/safety.md).

#### Using Sidecar from cron jobs (0.3.0)

Any agent cron job of a profile where the plugin is enabled can use Sidecar:

- **Toolset.** Plugin toolsets are on by default for cron, so a job **without** its own
  toolset list gets `sidecar-chrome`. A job **with** an `enabled_toolsets` list must name
  `sidecar-chrome` in it (Hermes treats that list as an allowlist; a plugin cannot add itself).
  `/sidecar-chrome doctor` lists every enabled job of the profile whose prompt mentions Sidecar
  or `chrome_*` tools but whose list omits `sidecar-chrome`, with the fix. It also flags a
  `platform_toolsets.cron` list saved without it, `agent.disabled_toolsets` containing it, and
  the plugin not being enabled.
- **Discovery.** With Hermes tool search on (the default), plugin tools sit behind
  `tool_search` / `tool_describe` / `tool_call`. The plugin adds a short guidance note to
  every cron run whose prompt mentions the browser (a `pre_llm_call` context), and the
  `atlas-sidecar-chrome:chrome-guidance` skill can be attached to a job (`skills`).
- **Waiting instead of failing.** Unattended calls wait up to `connect_wait_seconds`
  (plugin setting, default 45, at most 60; bounded by the command deadline) for Chrome to
  connect: an MV3 worker that is asleep is woken by its 30 s keepalive alarm, and a gateway
  restart is found within 5 s of reconnect backoff. Outside the gateway (an external cron
  worker or a script) a call is retried while the gateway's broker is down and nothing was
  sent; a command that reached the broker is never sent twice.
- **Readiness.** `chrome_ready {origins:[...]}` returns one verdict (`ready`,
  `broker_not_running`, `not_paired`, `not_linked`, `extension_not_connected`, `paused`,
  `scripts_disabled`, `origin_not_granted`, `several_chromes`) with the exact fix. It reads no
  page content.
- **Stale tabs.** After an extension update/reload or a lost worker, old agent tabs cannot be
  verified. Cron lists omit them with a note; `chrome_navigate` naming one opens a fresh agent
  tab instead (same grants and cap) and answers `replacedTabId`. The old tab is never read,
  navigated, adopted or closed by Sidecar. Close old tabs yourself (the `Sidecar · <profile>`
  window); the 10-tab ceiling still counts them.
- **Retry semantics.** Every failure carries `retryable`, `retryAfterMs` (when retryable) and
  a fixed `remediation`; `action_delivered` also carries `neverRetry: true`.

Copy-paste preamble for a cron prompt (adjust the sites):

```text
Browser work uses Sidecar for Chrome (toolset sidecar-chrome; if chrome_* tools are not listed,
find them with tool_search "sidecar chrome" and run them with tool_call). Never use other
browser or MCP tools. First call chrome_ready {origins:["https://example.com"]}; if data.ready
is false, skip the browser steps and report data.fix verbatim. Open pages with chrome_navigate
{url} without tabId (or chrome_tabs_create {url, active:false}); reuse a tabId only within this
run, and use the new tab.id if a reply has replacedTabId. Find elements with chrome_find_element
(selector, role+name or text, index) and act on the returned nodeId with chrome_click or
chrome_type_into_field (chrome_click takes no index, exact or button). On a failure follow
error.remediation; retry only if error.retryable, once, after error.retryAfterMs; never retry
action_delivered. Close the tabs you opened with chrome_tabs_close at the end.
```

Troubleshooting a cron report (error code -> fix):

| Code / verdict | Fix |
|---|---|
| no `chrome_*` tools in the run | Add `sidecar-chrome` to the job's `enabled_toolsets` (or remove the list); `/sidecar-chrome doctor` names the job |
| `not_running` / `broker_not_running` | Start the Hermes gateway (`hermes gateway run` or its service) with the plugin enabled |
| `not_paired` | `/sidecar-chrome pair` from a chat of the profile; enter the code in the panel |
| `not_linked` | `/sidecar-chrome link <label>` from a chat of the profile; click Allow in the panel |
| `not_connected` / `extension_not_connected` | Chrome running with the extension installed and enabled (chrome://extensions). An unpacked extension loaded with `--load-extension` does not survive a Chrome restart: install it normally |
| `paused` | Resume in the Sidecar panel |
| `scripts_disabled` | Panel Settings: turn on **Scripts may use this Chrome** for the profile |
| `needs_approval` / `origin_not_granted` | Panel Settings: add the site to the profile's grants (payment, password, one-time-code, clipboard and uploads keep asking by design) |
| `tab_unverifiable` | Open a fresh tab (`chrome_navigate {url}` without `tabId`); close the old tabs yourself |
| `user_used_tab` | You used that tab: Sidecar will not touch it unattended; the job should open a fresh tab |
| `agent_tabs_full` | Close old tabs in the `Sidecar · <profile>` window |
| `invalid_args` | The message names the wrong argument and what to use; nothing was sent. Through tool search, Hermes itself refuses unknown argument names ("… was unexpected … NOT invoked") and shows the schema |
| `action_delivered` | The action may have happened: check the page; never retried automatically |
| `target_not_found` / `target_not_usable` | Nothing was clicked or typed. Find the element again with `chrome_find_element` (open shadow roots are searched since 0.3.0, e.g. Reddit's submit form); type into fields with `chrome_type_into_field` instead of clicking them |

### Using Sidecar from scripts

Sidecar 0.2.0 (plugin and extension) lets a profile's own deterministic scripts, for example
Hermes `no_agent` cron jobs, call Sidecar tools without a model. Two switches in the panel
(**Settings → Linked Hermes profiles**, per profile, both **off** by default) control it:

- **Scripts may use this Chrome**: the profile's scripts may run tools here. Off: every script
  call fails with `scripts_disabled` and nothing reaches the browser.
- **Unattended uploads on granted sites**: the profile's cron jobs and scripts may attach a file
  from its approved upload folders to its own agent tab on a granted site without a card.
  Off: uploads keep asking (cron fails fast with `needs_approval`).

A script call is always a cron call: granted sites only, the profile's own agent tabs only (never
your tabs, even with **May use my tabs**), never waits for an approval, and user-used or unknown
agent tabs are refused. A script never gets chat, panel or CLI rules, and a tool argument cannot
change that. Calls use the same per-profile command key and signed challenge as other non-gateway
Hermes processes, so the Hermes gateway with the plugin must be running.

**Python** (stdlib only; the client file ships in the plugin folder, and `/sidecar-chrome doctor`
prints its path):

```python
import sys
sys.path.insert(0, "<plugin-directory>")   # from /sidecar-chrome doctor
import atlas_sidecar_chrome_client as sidecar

client = sidecar.SidecarClient()          # profile from $HERMES_HOME; one session for this run
tab = client.call("chrome_tabs_create", {"url": "https://example.com/compose"})
if not tab["ok"]:
    raise SystemExit(tab["error"]["code"])   # e.g. scripts_disabled, needs_approval, not_connected
tab_id = tab["data"]["tab"]["id"]
client.call("chrome_type_into_field", {"tabId": tab_id, "role": "textbox", "text": "Hello"})
client.call("chrome_upload_file", {"tabId": tab_id, "selector": "input[type=file]",
                                   "filePath": "<approved-upload-folder>/today.png"})
```

**Any language** (JSON in, JSON out; one call per process):

```sh
RUN=$(python3 "$PLUGIN/atlas_sidecar_chrome_client.py" new-session)
echo '{}' | python3 "$PLUGIN/atlas_sidecar_chrome_client.py" call chrome_tabs_list - --session "$RUN"
echo '{}' | hermes -p social sidecar-chrome call chrome_tabs_list -   # the same, through the Hermes CLI
```

Pass the arguments on standard input (`-`), as above, rather than as a command-line argument:
other processes and users on the machine can read a process's command line (`ps`), and arguments
can hold typed text, URLs and file paths. The command key is never on the command line either way.

```js
// Node: shell out to the client; reuse one --session for the calls of one run.
const { execFileSync } = require('node:child_process')
const CLIENT = process.env.SIDECAR_CLIENT // .../atlas-sidecar-chrome/atlas_sidecar_chrome_client.py
const session = execFileSync('python3', [CLIENT, 'new-session'], { encoding: 'utf8' }).trim()
function sidecar (tool, args = {}) {
  try {
    return JSON.parse(execFileSync('python3', [CLIENT, 'call', tool, '-', '--session', session],
      { input: JSON.stringify(args), encoding: 'utf8' }))
  } catch (error) { return JSON.parse(error.stdout) } // exit code 1-3: { ok: false, error }
}
const tabs = sidecar('chrome_tabs_list')
```

Results are the tool's JSON value, `{"ok": true, "data": ...}` or `{"ok": false, "error": {"code",
"message"}}`. Exit codes: `0` ok; `1` Sidecar or Chrome refused or the action failed; `2` bad usage
or arguments (nothing was sent); `3` Sidecar not reachable (`not_running`, `not_connected`, or
`state_unavailable`: the profile's local Sidecar state is missing, unreadable or not private; run
doctor). Errors are always JSON, never a traceback. Pass
the same `--session` (or set `SIDECAR_CHROME_SESSION`) to every call of one run; a new run gets a
new id. The client reads `HERMES_HOME`, which Hermes sets for cron scripts; pass `--home` (Python:
`SidecarClient(home=...)`) elsewhere. `--target <label>` picks a Chrome when several are linked.
Screenshots come back as a `data:image/png` URL in `data.dataUrl`.

**Uploads from an approved folder.** Set the profile's plugin setting `upload_dirs` to absolute
folders (in that profile's `config.yaml`: `plugins.entries.atlas-sidecar-chrome.settings.upload_dirs`)
and restart the gateway. `chrome_upload_file` then accepts `filePath` instead of file bytes. The
plugin, inside the gateway, reads the file: never the model, the page or Chrome. It must be inside
one of those folders (no `..`, no symbolic links or junctions on the way, a regular file with one
link), at most 10 MiB, and a PNG, JPEG, WebP, GIF, MP4 or MOV whose bytes match its name. Anything
else returns `file_not_allowed` with a reason, and Chrome receives nothing. Chrome learns the file
name, size and type; the panel's decision log records the name and size. Without the upload switch,
or on an ungranted site, a user tab or another profile's tab, the upload asks (cron: `needs_approval`
or `outside_workspace`). Bytes passed directly as `fileBase64` always ask.

`upload_dirs` never accepts a filesystem root, your home folder, the Hermes home or root, or a folder
that holds any of them (plugin 0.2.1); doctor lists ignored entries. The panel shows the configured
**folder set** next to the upload switch (a 12-character code and a folder count; doctor shows the
same code). The switch approves that set: when `upload_dirs` changes (after the gateway restarts),
"Unattended uploads" turns itself off, and you turn it on again for the new set (extension 0.2.2
with plugin 0.2.1; with an older plugin the set is unknown and the switch cannot be turned on).
An agent that has terminal or file tools can edit `config.yaml` and run the script client itself;
the folder-set check makes such a change visible and switches uploads off, but see docs/safety.md.

Composers such as Meta Business Suite open the file chooser from an **Add photo/video** button
backed by a hidden `<input type="file">`. Do not click that button (unattended, Chrome will not
open the system file picker anyway). Find the input itself, for example
`chrome_find_element {"selector": "input[type=file][accept*=image]"}`, and pass that `nodeId` or
selector to `chrome_upload_file`: the hidden input receives the file and the page sees its usual
`input` and `change` events. Check the composer's preview before you submit.


### Limits and risks

- **Reads are not prompted in Risky mode** (the default), and not in Ask
  everything either: an agent can read any open tab, its fields, and (by asking
  for details) tab titles and URLs, and take screenshots, without asking. Pause
  is the only thing that stops reads.
- **Site grants are not an origin sandbox for interactive chat** — they only
  skip prompts there. **For cron runs, grants are the only places a cron may
  operate**: reads and actions anywhere else fail with `needs_approval`.
- **Reading one site and writing to another asks** (Risky and Everything): every
  tool is classed as a read, a write, both or neither. Once the agent has read
  from a site in a conversation (snapshots, find, selection, screenshots, frame
  and download lists, element text returned by clicks and typing, tab titles
  and URLs), any write — a click, typing, pasting, an upload, a selection, an
  on-page highlight or cursor (including the highlight that finding an element
  draws unless called with `visual: false`), navigation, a reload, a new tab,
  closing any tab (a write to the closed page), or activating, focusing,
  opening in the foreground or closing a visible tab (a write to both the page
  shown and the page hidden) — to a site that is not granted asks first if
  anything was read from a *different* site (even if the destination was read
  too). If the tabs or windows change while the card waits, nothing runs
  (`target_changed`). Cron runs fail with `needs_approval` instead. It is a
  guard, not a seal: it does not cover data leaving through other Hermes
  tools, through a site the agent reads and writes to itself, through another
  conversation or profile, through channels no tool class captures (the timing
  and order of calls, a server seeing a download cancelled, a page seeing that
  it is navigated away from), or reads forgotten once no copy survives (a
  gateway restart alone can be enough when the next write goes through another
  paired Chrome). See [Safety](docs/safety.md).
- **Broad browser authority:** `<all_urls>`, tab/scripting/download/clipboard
  permissions expose requested page data, tab titles and URLs. A logged-in site
  can perform actions with your session. Browser changes are not generally undoable.
- **Approval is not a sandbox:** routine clicks/typing and same-origin navigation
  run without prompts by default. Site scripts have hidden effects. YOLO removes
  action prompts; agents must never ask you to enable it.
- **Prompt injection:** hostile pages and tab titles may contain instructions;
  the agent should treat them as data. Tab context added to a panel chat is
  labelled as untrusted page data, which helps the model but is not a control.
  Use separate browser and Hermes profiles for sensitive separation.
- **Panel chat is limited to browser tools:** a panel chat is an ordinary Hermes
  run in the pairing's profile, with that profile's model and the memory Hermes
  loads at the start of a chat, and it is saved in that profile's history. While
  the plugin is loaded, its `pre_tool_call` hook lets panel chats call only the
  `chrome_*` tools plus `skill_view`, `skills_list`, `tool_search` and
  `tool_describe`; terminal, files, memory writes and every other tool are refused,
  in every approval mode including YOLO. Ask in Hermes itself for those. The limit
  is a Hermes hook, not a sandbox: external-agent runtimes and their built-in tools
  do not pass through Hermes hooks, and memory a provider saves automatically after
  each turn is not a tool call. Chats from Hermes itself and cron jobs keep the
  profile's full tools. Use a dedicated restricted profile if that matters.
- **Pairing-time risk:** if another program is listening on the port the panel
  uses while you enter the code, it receives one pairing request derived from
  the code. Each offline guess costs 600 000 PBKDF2 iterations over a 60-bit
  code: impractical, not impossible, and not limited by the 10-minute expiry.
  It gets no key any other way: the broker's answer carries no secret, a
  request relayed to a broker on another port fails, and it cannot change the
  pairing's name or linked profile. Nor can it deliver that request later: it
  can hold the port only while no broker listens there, and a broker start
  voids every pending code (after a Hermes restart, run `/sidecar-chrome pair`
  again). A pairing key depends only on the code and public values, so keep
  codes secret after use and unpair what you do not recognize. After pairing, a program that takes over
  the port gets no commands, no reusable secret and no readable chat text.
- **Same-account code is out of scope:** any program running as your OS user,
  including another Hermes profile's terminal tool or another plugin in the same
  gateway, can read Sidecar's state and the browser profile. Per-profile command
  keys separate Hermes profiles only from an agent limited to browser tools:
  within one OS account, any profile that can read files can read every
  profile's key and `pairing.json`, which holds every pairing's key.
- **Stored state:** on macOS/Linux shared pairing state lives under
  `<hermes root>/sidecar-chrome/`; each profile's command key and screenshots
  live under `<profile home>/sidecar-chrome/`. On Windows all of it lives in
  `%LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\` (one folder per
  Hermes root folder; profiles under `profiles\`), never in the Hermes home;
  `/sidecar-chrome doctor` prints the exact folder, see
  [Windows state location](docs/architecture.md#windows-state-location).
  `pairing.json` is as sensitive as every pairing together, and holds pending
  pair codes in clear until used or expired. Files must be private (POSIX 0600
  owned by you; Windows owned by you with a protected ACL, and no other account
  able to add or change entries in any folder from %LOCALAPPDATA% down); if that
  cannot be verified, the plugin refuses to write secrets. The extension stores
  a derived key in `chrome.storage.local`, limited to trusted contexts.
- **Release origin:** the extension ID comes from a public manifest key, and a
  `SHA256SUMS` file shows integrity, not origin. Releases are unsigned, with no
  attestation (owner decision 2026-11-26; same as Sidecar for LibreOffice).
- **Coverage:** macOS and Windows are targets. Current live evidence is R20 (see above):
  Chrome for Testing on both platforms with a fake model, plus one branded Google Chrome
  trial with a real model on macOS. Earlier rounds are listed in docs/testing.md.


Extension 0.2.4 (plugin 0.2.3): a click that reached the page is reported as done even when the page
navigated the tab in place (X's post links): the result says `navigated: true` with the new `url`
(or its origin). `target_changed` now only means the page changed before anything was clicked, and a
refusal raised after a click was delivered (deadline, Pause, cancellation) is `action_delivered`:
the click happened, do not click again. `index` picks the Nth visible match for a selector too
(`chrome_find_element {selector: 'article a[href*="/status/"]', index: 2}`); past the last match it is
`target_not_found`. `chrome_find_element {text}` finds text inside posts (the smallest visible element
containing it; substring unless `exact: true`), and `chrome_dom_snapshot` lists the page's visible links
with absolute `href` under `links`, ahead of the capped html.

Extension 0.2.3 (plugin 0.2.2) reports click refusals honestly: a hidden, invisible, disabled or
non-clickable target is `target_not_usable`, and a target that matches nothing (or a stale nodeId)
is `target_not_found`; both used to show as `invalid_args`. On a granted site, a cron
`chrome_click_by_text` whose text matches no visible element now fails `target_not_found` at once
instead of `needs_approval`. `chrome_find_element` returns a link's `href`: to open a link unattended,
read it and call `chrome_navigate`.

Extension 0.2.2 restores the payment-page check that 0.2.1 narrowed too far: on checkouts whose
card fields sit in a payment provider's frame (Stripe, Adyen, Braintree, PayPal, Checkout.com,
Square and others), clicking **Pay with card**, **Save card** or **Place order** asks again, also
for a granted cron job (`needs_approval`). X's Reply with a link card stays a routine click.

Extension 0.2.1 (and the 0.1.4 hotfix) lets a granted cron click Reply in X's reply composer
when a link card is attached: a button labelled "Remove card preview" no longer makes the page
count as a payment page. Real password, payment and one-time-code fields still make clicks on
that page ask.

Extension 0.1.3 types and clicks inside modal dialogs such as X's compose window
(x.com/compose/post): role/name lookups skip the aria-hidden page behind the dialog, and a
`pointer-events:none` modal layer no longer makes the dialog's own fields look unusable.
Recipe: `chrome_find_element {role: "textbox", name: "What's happening?"}`, then
`chrome_type_into_field {nodeId, text}`, then `chrome_find_element {role: "button", name: "Post"}`
and `chrome_click {nodeId}` (or `{role: "button", name: "Post"}`). Do not pass `index`/`exact`
to `chrome_click`.

Extension 0.1.2 types into rich-text editors (X, Reddit and Facebook composers and other
contenteditable editors) through the editor's own paste/input handling and reads the text back.
If an editor does not take the text you get `editor_rejected_text` instead of a silent success;
check the field before typing again. Password, payment and one-time-code editors stay refused.

Extension 0.1.1 fixes unattended (cron) reads that returned `tab_unverifiable` on the
agent's own tabs after it navigated to pages with iframes inside shadow DOM (for
example reddit), and reads made while the agent's own tab was still loading (they now
wait for the page to finish loading, up to 8 seconds). Pairing, links and site grants
survive updating the unpacked folder and reloading the extension. Agent tabs opened
before the reload do not: Chrome clears the session-only provenance on reload, so those
tabs (including any 0.1.0 already refused) stay `tab_unverifiable` for cron. Close them
(or the agent window); tabs the agent opens afterwards are readable.

Only the messaging gateway (`hermes gateway run`, including multiplex mode) hosts
Sidecar's broker. Desktop/dashboard, CLI, TUI, ACP and dashboard-ticked cron calls
use its per-profile command key remotely. A dashboard or other non-gateway process
holding the broker port is a misconfiguration: stop that holder deliberately, update
the plugin, and start the messaging gateway; do not forward gateway calls to it.
`/sidecar-chrome doctor` explains the hosting policy and this process's role.
