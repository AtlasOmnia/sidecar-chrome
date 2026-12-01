# Sidecar for Chrome — security round 3 decisions (coordinator, 2026-11-24)

Inputs: round-3 reviews `REREVIEW3-dev-critic.md` (R3-01…R3-07, claims C-1…C-6) and `REREVIEW3-dev-critic2.md`
(RR3-01…RR3-03, release list) in the private review handoff folder, on snapshot ed7b2e3. Both: PASS_WITH_FIXES.
These amend R1/R2 decisions. Every fix gets a failing-first test with zero-side-effect assertions.

## E. Extension policy
E1 (R3-01). Any call that can change the page (draw overlays, scroll, focus) is a write to that document's origin
    whatever its arguments: chrome.findElement / waitForSelector with visual feedback on by default count as read+write;
    only an explicit `visual:false` makes them read-only. Audit every tool for default-on side effects the same way
    and encode it in tool-classes.mjs with a test that each tool's default arguments match its class.
E2 (RR3-01, R3-05). tabs.activate, tabs.create(active), windows.focus and any action that changes which tab is
    visible are writes to the origin of the tab that becomes visible AND of the tab that stops being visible in that
    window (both pages can observe visibilitychange/focus). Docs keep the one-line limit statement for channels the guard
    cannot see (e.g. timing of reads).

## P. Pairing — protocol 3.2 (R3-02)
No secret on the wire; port and pairing id bound in.
- PK unchanged: PBKDF2-HMAC-SHA256(code, salt="sidecar-chrome/pair|"+extensionId+"|"+nc, 600000, 32).
- Request `{extensionId, nc, mac = hex HMAC(PK, "pair|"+extensionId+"|"+nc+"|"+port)}` (+ label?, chromeProfile?).
- Response `{pairing, profile, label, ns, proof = hex HMAC(PK, "pair-ok|"+nc+"|"+ns+"|"+port+"|"+pairing)}`. No token.
- Both sides: `T = hex HMAC(PK, "pair-key|"+nc+"|"+ns+"|"+port+"|"+pairing)`; `K = HMAC-SHA256(key=T utf8, "sidecar-chrome/k1")`
  as before. Broker stores K only. `port` = decimal port the client connected to / the broker listens on.
- Vectors: new section `pair32` (keep pair31 marked legacy). Panel refuses responses that contain a `token`.
- A request forwarded to a broker on a different port fails the MAC. Docs: the residual is an offline guess against a
  PBKDF2-600000 MAC over a 60-bit code, by a listener present at pairing time.

## B. Broker/plugin
B1 (R3-03). The old-location migration reads/deletes nothing unless the old folder and each file pass the same privacy
    checks as the current location; otherwise ignore it (log a fixed line). Never delete in an unverified folder.
B2 (R3-04). Pair rate limiting: a request that fails the allowlist/shape checks never consumes a token; the panel shows
    a distinct "Too many attempts — wait a moment" for 429, not "wrong code".
B3 (R3-06). Windows root id = hash of the canonical final path of the Hermes root folder (GetFinalPathNameByHandleW)
    plus its volume serial and file id, so aliases (8.3 names, junctions, case) map to one id and different folders never
    collide.
B4 (R3-07 / R2-13). Replay cache partitioned per pairing (bounded per pairing) so one pairing cannot flush another's.
B5 (RR3-02). Profile slug mapping must be injective (e.g. readable slug + "-" + 8 hex of sha256(profile name)) for
    command-key and screenshot directories; test with names that differ only in case/punctuation.
    Superseded by R4 K1: 8 hex digits were not injective (two names collided); now the full sha256 + a name record.

## D. Docs and release binding (C-1…C-6, RR3-03, release list)
D1. Fix every listed claim; one statement per fact, all docs consistent (Windows secret location, Windows live test
    status, pairing residual, guard limits).
D2. Release binding: `scripts/release_manifest.py` writes `release/MANIFEST.json` with the commit, the plugin file list +
    sha256, the extension zip sha256, and the receipt ids that tested those exact hashes; the catalog `sha` stays TODO
    until the maintainer says "publish" (then it is the published commit). Signing/attestation remains a declared open item.
