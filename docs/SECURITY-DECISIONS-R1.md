# Sidecar for Chrome — security round 1 decisions (coordinator, 2026-11-24)

Inputs: two internal security reviews (findings F-01…F-23 and SC2-01…SC2-08), both on snapshot a5bca31.
Both reviews are required reading for implementers; they are kept outside this repository.
These decisions amend CONTRACT.md and CONTRACT-cron-mode.md; where they conflict, this file wins.
Every fix ships with a failing-first regression test that asserts zero side effects (not just an error string).

## A. Transport identity (SC2-01, F-01, SC2-08, F-12, SC2-04, F-06, F-08, F-10, F-07)

A1. Protocol 3. The pairing token T never travels after pairing. Both sides hold K = HMAC-SHA256(T, "sidecar-chrome/k1")
    (broker stores K per pairing instead of hash(T); extension may keep T or K only — store K only).
A2. WebSocket handshake: client's first frame `{"type":"hello","protocol":3,"pairing":"<pairing id>","nc":"<32B b64url>"}`
    (no secret). Server: `{"type":"challenge","ns":"<32B>","proof":HMAC(K,"srv|"+nc+"|"+ns+"|"+port)}`; client verifies
    with compare (constant time) BEFORE sending anything else; then `{"type":"auth","proof":HMAC(K,"cli|"+ns+"|"+nc+"|"+port)}`;
    server verifies, then `ready`. Any failure: close, no retry storm, panel shows "This isn't your Hermes broker" state.
    `pairing id` = random public id assigned at pairing (not the label).
A3. Panel HTTP requests: no Bearer. Header `Authorization: Sidecar id=<pairing id>, ts=<ms>, n=<nonce>, mac=<HMAC(K, method|path|query|ts|n|sha256(body)|port)>`;
    server rejects |now-ts| > 60 s and replayed nonces (bounded cache). Server signs responses:
    `X-Sidecar-Proof: HMAC(K, "resp|"+n+"|"+status+"|"+sha256(body))` for JSON responses; for the chat SSE stream the
    first event `meta` carries `proof: HMAC(K,"sse|"+n)` and the panel discards the stream if absent/wrong.
    The panel verifies every proof before using any response.
A4. Pairing (`/v1/pair`): the code itself never travels in clear: request carries `codeId` (first 2 chars, public) and
    `mac=HMAC(code, "pair|"+extensionId+"|"+nc)`; response returns T plus `proof=HMAC(code,"pair-ok|"+nc+"|"+sha256(T))`,
    verified by the extension. Document residual: an impostor listening at pairing time can attempt an offline guess
    of the 40-bit code from one captured MAC; mitigations: code length 10 (50 bits) and 10-minute expiry. Wrong-code
    attempts count per codeId (F-11), not against every pending code.
A5. Command endpoint (non-gateway processes): per-PROFILE command keys `command-<profile-slug>.key` in that profile's
    own home `<profile home>/sidecar-chrome/` (0600 / private ACL); the broker maps key → profile; `profile` is never read
    from the request body. Every request does the challenge in the same connection (no cross-request cache; MAC binds
    port + nonce + request body hash), and the server's response carries a proof like A3. `caller` stays self-asserted
    within the profile (documented: it can only claim that profile's own chat rights).
A6. Links: the broker keeps the authoritative link set per pairing = creator profile + link_requests the panel allowed.
    The extension's `links` frame may only REMOVE links (F-08).
A7. Pre-auth limits: per-connection pre-auth byte budget (4 KiB), fragment-count limit, max 4 unauthenticated
    connections at once, separate from the authenticated handler pool (F-10).
A8. Upstream API key (F-07): before sending API_SERVER_KEY, prove the API listener belongs to this gateway process
    (in-process check of the running API server adapter/port if Hermes exposes it; else psutil connection-owner PID
    when available). If it can't be proven, chat is unavailable with a clear reason; never send the key.
A9. State files fail closed (F-13): if private permissions can't be established/verified (POSIX mode/owner check,
    no symlinks via O_NOFOLLOW/lstat on the state dir chain under the Hermes root; Windows ACL apply+readback),
    refuse to write secrets and report why.

## B. Browser policy (SC2-02, F-03, SC2-03, F-02, F-05, SC2-05, F-04, SC2-06, F-18, SC2-07, F-09, F-14, F-16, F-17, F-19, F-23)

B1. Clipboard: `chrome.clipboard.pasteText` without an explicit string `text` IS a clipboard read: always-ask, never
    grant-covered, cron fast-fails before any clipboard or DOM access. Clipboard write is always-ask for cron.
B2. Sensitive submits are evaluated independently of destination (SC2-03): password/payment/OTP pages' submits ask
    even when the destination is same-origin or granted. Same decision at preflight and at dispatch.
B3. Read→write data-flow guard (F-02): commands carry `session` (opaque per Hermes session/conversation, set by the
    plugin; never from tool args). The extension tracks per session the origins read by content-reading tools
    (dom/accessibility snapshot, find, selection get, screenshot, evaluate). A later write (navigate, tabs.create with
    url, type/typeIntoField/keypress/paste, click whose destination is another origin, uploadFile) targeting an origin
    not in {read origins} ∪ {origin of the current tab when the session started} asks in Risky and Everything modes;
    for cron: allowed only if the destination is granted, else needs_approval. Entries expire with the session (24 h cap).
B4. Cron sandbox (F-05, F-14): for caller=cron, EVERY tool that reads or acts on page content or navigates (including
    screenshots and DOM reads) is allowed only on tabs whose current origin is granted for that profile; otherwise
    needs_approval. Grants therefore define where a cron may operate at all.
B5. Downloads for cron (SC2-05, F-04): denied (needs_approval) unless the local "May use my tabs" permission is on.
B6. Workspace identity across browser restarts (SC2-06, F-18): workspace state is bound to a per-browser-session
    marker in chrome.storage.session; on a new browser session the stored window/tab/group ids are discarded and a
    clean workspace is created on demand.
B7. Revocation (SC2-07): a policy generation counter increments on unlink, grant removal, mode change, Pause; any
    authorization issued under an older generation is rejected at dispatch.
B8. Storage protection (F-09): raise `minimum_chrome_version` to 140; if `setAccessLevel(TRUSTED_CONTEXTS)` fails,
    fail closed (no broker connection) and show the reason in the panel.
B9. Grant input (F-16): reject wildcards on public suffixes (ship a small built-in list of common multi-label public
    suffixes + any single-label TLD) and reject plain-http grants except localhost/127.0.0.1.
B10. Notifications (F-17): per-profile rate limit (≤3 per 10 min, then one summary); show punycode hostnames; the
    decision log keeps the last 200 entries plus a separate counter of dropped entries shown in the panel.
B11. Evaluate switch (F-19) goes through the trusted local-control port like other policy changes; link prompts keep
    focus off Allow on re-render (F-23); screenshot capture is serialized per window with an active-tab postcheck
    (suspected race); tab context in chat sends title marked as untrusted page data (F-02 last bullet).
B12. Errors shown to the model never list pairing labels (F-15).

## C. Docs and hygiene (F-20, F-21, F-22, SC2 publication items)
Update CONTRACT*.md, safety.md, privacy.md (permissions table incl. tabGroups; root state paths), architecture.md
(protocol 3), README limits: "reads are not prompted in Risky", "grants are where a cron may operate", pairing-time
residual risk, Chrome ≥140. Remove local absolute paths and personal names from public docs. Explicit allowlist in the
extension packager.

## Encoding rules for protocol 3 (S1 plugin and S2 extension must match byte-for-byte)
- Nonces (nc, ns, n): 32 random bytes, base64url without padding. Pairing id: 16 random bytes, base64url no padding.
- HMAC-SHA256 outputs and sha256 digests: lowercase hex. Message strings are UTF-8, fields joined exactly as written with "|".
- `port` = decimal broker port as a string. `ts` = integer epoch milliseconds as a decimal string.
- K = HMAC-SHA256(key=T as UTF-8 bytes, msg="sidecar-chrome/k1"), used as raw 32 bytes (not hex) for later HMAC keys.
- For A4 the HMAC key is the normalized code "XXXXX-XXXXX" (10 chars + dash, uppercase) as UTF-8.
- method uppercase; path without query; query = raw query string ('' if none); body hash = sha256 of raw body bytes ('' body hashes too).
- Constant-time comparison on both sides. Error responses carry a proof too when the request was authenticated; the
  panel treats any response without a valid proof as "not your broker".
- Command frames gain `"session":"<opaque id>"` (plugin-derived; 'cron-<job>' style ids allowed, never tool args).

## Integration amendments (coordinator, after merging round 1)
These supersede the matching lines above.
- B3 (stricter rule, accepted): a write to a destination that is not granted for the profile asks (cron: needs_approval)
  whenever the session holds content read from ANY origin other than that destination, even if the destination was read
  too. The "origin of the current tab when the session started" exception is dropped. Write destinations come from the
  extension's own content preflight (`flowTargets`: the frame's origin plus every link/form destination); a click counts
  only where it leads to another origin, typing/paste/upload count for the page's own origin and any form target.
- B11 / F-21: `chrome.evaluate` is not available in v1. It is removed from the plugin's tool list (35 tools) and the
  extension's validator and dispatcher, the panel has no evaluate switch, and the content script still refuses to run
  agent code in its isolated world. A later version may add it back only through `chrome.scripting.executeScript`
  with `world: 'MAIN'` and a fresh decision.
- B1/B9 wording: clipboard write and paste-from-clipboard (paste without explicit `text`) are never grant-covered for
  any caller; plain-`http://` grants are allowed only for the loopback hosts `localhost`, `127.0.0.1` and `[::1]`.
- A3 revocation: after `/sidecar-chrome unpair` (or a re-pair that replaces a label) the broker keeps that pairing's K
  for 30 days (at most 32 entries) only to sign a `401 revoked` answer, so the panel says "pair again" instead of
  "This isn't your Hermes broker". A revoked K never authenticates a request or a socket.
- Wire details fixed by the cross-implementation test: the pair response names the pairing `pairingId` (the panel
  also accepts `pairing`); `ready` carries `protocol`, `plugin`, `profile`, `label` and `links` (the broker's link set);
  every command frame carries `session` (a fresh `u-<hex>` when the caller has none).
