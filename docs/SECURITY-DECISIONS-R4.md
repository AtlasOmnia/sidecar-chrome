# Sidecar for Chrome — security round 4 decisions (coordinator, 2026-11-25)

Inputs: `FINAL-dev-critic.md` (PASS_WITH_FIXES; F4-01, F4-02, nits R3-08, R3-09, R3-11, R2-14) and
`FINAL-dev-critic2.md` (FAIL; R4-01, R4-02, R4-03) in the private review handoff folder, on 3cea18b.
Amends R1–R3. Failing-first tests with zero-side-effect assertions for every item.

## Plugin
K1 (R4-01). Profile directory names: readable slug (≤ 40 chars) + "-" + FULL 64-hex sha256 of the exact profile name.
    Implemented with a 16-char readable part: 40 would put a screenshot path at ~255 of Windows' 260 (MAX_PATH).
    Each profile directory holds a private `profile-name` record with the exact name; on open, a mismatch fails closed
    (no read, no write, fixed log line). Old 8-hex directories are adopted only under the B1 privacy rules AND only when
    their recorded/derivable name matches exactly; ambiguous ones are ignored. Tests: the two colliding names from the
    review, generated adversarial names, case-insensitive filesystems.
K2 (F4-01). Protocol 3.3 pairing (3.2 refused with 426 update_extension, like 3.1):
    mac   = hex HMAC(PK, "pair|" + extensionId + "|" + nc + "|" + port + "|" + sha256hex(label) + "|" + sha256hex(chromeProfile))
    proof = hex HMAC(PK, "pair-ok|" + nc + "|" + ns + "|" + port + "|" + pairing + "|" + sha256hex(profile) + "|" + sha256hex(label))
    T     = hex HMAC(PK, "pair-key|" + nc + "|" + ns + "|" + port + "|" + pairing)   (unchanged), K as before.
    label/chromeProfile default to "" when absent (hash of ""). Each pending code records every nc it has seen; a request
    whose nc was already seen for that code is refused (401). A code is consumed only by a successful pairing; after
    that no request can use it. Amended by the coordinator (I4): pending codes are VOIDED when the broker starts (a code
    issued before a restart is unusable; the user runs /sidecar-chrome pair again), replacing "persist across restarts".
    New vectors section `pair33`; pair31/pair32 marked legacy.
K3 (R3-09). Doctor/old-location messages match behaviour (the old file stays; nothing "moves").

## Extension
X1 (R4-02). Workspace cap eviction never closes a tab that is visible in its window; if the only candidates are visible,
    skip eviction (cap may be exceeded by one until a later call). Every planned eviction is included in the command's
    flow destinations and shown on the card; evictions happen only after authorization and the same TARGET_CHANGED check.
X2 (R4-03). Visibility bookkeeping binds topology: for each affected window its id, its active tab id + URL/document id,
    the target tab's window id and index, and (for close/eviction) the candidate set that could become visible. Recompute
    immediately before the Chrome call; any difference → LOCAL_ACTION_TARGET_CHANGED with zero Chrome mutations.
X3 (F4-02). Closing any tab (active or background) is a write to the origin of the closed tab (pagehide/unload are
    observable), plus the visibility write when it was visible.
X4 (R3-08). Caller values other than the exact strings "chat", "panel", "cli" are treated as "cron" (fail closed).
X5 (R3-11). Grants on known multi-tenant hosts (*.sharepoint.com, *.atlassian.net, *.zendesk.com, *.slack.com,
    *.github.io-like platforms not in the PSL, *.myshopify.com, *.herokuapp.com, *.vercel.app, *.netlify.app, …) show
    a clear warning in the panel and require a second trusted confirmation; keep a small list in site-grants.mjs.
X6 (R2-14). Paste card wording names that the pasted value becomes readable to the page and to later reads.

## Docs
Qualify every "injective"/"never share folders" and "every visible-tab change" claim to the implemented rules above;
document protocol 3.3, the seen-nc rule, the multi-tenant warning, caller fail-closed rule; keep live-status honest.
