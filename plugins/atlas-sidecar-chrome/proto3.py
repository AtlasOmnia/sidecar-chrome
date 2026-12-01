# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Protocol 3 primitives (docs/SECURITY-DECISIONS-R1.md, "Encoding rules for protocol 3"; codes, PBKDF2 and
chat-body encryption: docs/SECURITY-DECISIONS-R2.md P1/P2/T2; pairing with no secret on the wire: protocol 3.2
of docs/SECURITY-DECISIONS-R3.md P, now protocol 3.3 of docs/SECURITY-DECISIONS-R4.md K2).

Pure functions only: every MAC/proof the broker, the CLI command client and the extension compute.
docs/protocol3-vectors.json holds fixed inputs -> expected outputs; tests/test_security_r1.py and
tests/test_security_r2.py check this module against it, and the extension tests check their WebCrypto
code against the same file.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets

PROTOCOL = 3
K_LABEL = b"sidecar-chrome/k1"
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")  # 32 bytes, base64url, no padding
PAIRING_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")  # 16 bytes, base64url, no padding
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
# Protocol 3.1 (R2 P1): 12 symbols (60 bits) shown XXXX-XXXX-XXXX; nothing public derives from the code.
CODE_RE = re.compile(r"^[{0}]{{4}}-[{0}]{{4}}-[{0}]{{4}}$".format(CODE_ALPHABET))
PAIR_ITERATIONS = 600000
PAIR_SALT_PREFIX = "sidecar-chrome/pair|"
CHAT_ENC_LABEL = b"sidecar-chrome/chat-enc"
CHAT_IV_RE = re.compile(r"^[A-Za-z0-9_-]{16}$")   # 12 bytes, base64url, no padding
# Protocol 3 (legacy, round 1): 10 symbols XXXXX-XXXXX with a public 2-symbol codeId. Vectors only.
LEGACY_CODE_RE = re.compile(r"^[%s]{5}-[%s]{5}$" % (CODE_ALPHABET, CODE_ALPHABET))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text) -> bytes | None:
    """Strict base64url without padding; None for anything else."""
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, binascii.Error):
        return None
    return raw if b64url(raw) == text else None


def new_nonce() -> str:
    return b64url(secrets.token_bytes(32))


def new_pairing_id() -> str:
    return b64url(secrets.token_bytes(16))


def valid_nonce(value) -> bool:
    return isinstance(value, str) and bool(NONCE_RE.fullmatch(value))


def valid_pairing_id(value) -> bool:
    return isinstance(value, str) and bool(PAIRING_ID_RE.fullmatch(value))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, msg: str) -> str:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def equal(a, b) -> bool:
    """Constant-time comparison of two text values; non-strings never match."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def derive_k(token: str) -> bytes:
    """K = HMAC-SHA256(key=T as UTF-8, msg="sidecar-chrome/k1"), raw 32 bytes."""
    return hmac.new(token.encode("utf-8"), K_LABEL, hashlib.sha256).digest()


# --- A2: WebSocket handshake -------------------------------------------------------------------

def ws_server_proof(k: bytes, nc: str, ns: str, port) -> str:
    return hmac_hex(k, "srv|%s|%s|%s" % (nc, ns, port))


def ws_client_proof(k: bytes, nc: str, ns: str, port) -> str:
    return hmac_hex(k, "cli|%s|%s|%s" % (ns, nc, port))


# --- A3: panel HTTP requests -------------------------------------------------------------------

def request_mac(k: bytes, method: str, path: str, query: str, ts, n: str, body: bytes, port) -> str:
    msg = "|".join([method.upper(), path, query, str(ts), n, sha256_hex(body), str(port)])
    return hmac_hex(k, msg)


def authorization_header(pairing_id: str, ts, n: str, mac: str) -> str:
    return "Sidecar id=%s, ts=%s, n=%s, mac=%s" % (pairing_id, ts, n, mac)


_AUTH_RE = re.compile(
    r"^Sidecar id=([A-Za-z0-9_-]{22}), ts=(0|[1-9][0-9]{0,15}), n=([A-Za-z0-9_-]{43}), mac=([0-9a-f]{64})$"
)


def parse_authorization(value):
    """-> (pairing_id, ts:int, n, mac) or None. Exact format only."""
    if not isinstance(value, str):
        return None
    m = _AUTH_RE.fullmatch(value)
    if not m:
        return None
    return m.group(1), int(m.group(2)), m.group(3), m.group(4)


def response_proof(k: bytes, n: str, status: int, body: bytes) -> str:
    return hmac_hex(k, "resp|%s|%d|%s" % (n, int(status), sha256_hex(body)))


def sse_proof(k: bytes, n: str) -> str:
    return hmac_hex(k, "sse|%s" % n)


# --- P1/P2: pairing, protocol 3.1 ------------------------------------------------------------------

def normalize_code(code) -> str | None:
    """"XXXX-XXXX-XXXX": drop whitespace and '-', uppercase, 12 alphabet symbols, '-' after 4 and 8."""
    if not isinstance(code, str):
        return None
    raw = "".join(code.split()).replace("-", "").upper()
    if len(raw) != 12 or any(c not in CODE_ALPHABET for c in raw):
        return None
    return raw[:4] + "-" + raw[4:8] + "-" + raw[8:]


def pair_salt(extension_id: str, nc: str) -> bytes:
    return (PAIR_SALT_PREFIX + extension_id + "|" + nc).encode("utf-8")


def pair_key(code: str, extension_id: str, nc: str, iterations: int = PAIR_ITERATIONS) -> bytes:
    """PK = PBKDF2-HMAC-SHA256(normalized code, "sidecar-chrome/pair|"+extensionId+"|"+nc, 600000, 32)."""
    return hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), pair_salt(extension_id, nc), iterations, 32)


# --- K2: pairing, protocol 3.3 (docs/SECURITY-DECISIONS-R4.md K2) -----------------------------------
# No secret on the wire: the broker answers with its own nonce ns and a proof; both sides derive the
# pairing token T (and from it K) from PK, so a program that relays the exchange learns nothing usable.
# The port (decimal, the one the client connected to / the broker listens on) and the pairing id are
# bound into every value, so a request forwarded to a broker on another port fails the MAC. 3.3 adds the
# request's label and chromeProfile to the MAC and the answer's profile and label to the proof, as
# sha256 hex of their UTF-8 text (an absent value is hashed as ""), so neither can be rewritten in transit.

def sha256_text(value) -> str:
    """sha256hex of a text's UTF-8 bytes; None counts as ""."""
    return sha256_hex((value or '').encode('utf-8'))


def pair_mac(pk: bytes, extension_id: str, nc: str, port, label, chrome_profile) -> str:
    """Request MAC (3.3): hex HMAC(PK, "pair|"+extensionId+"|"+nc+"|"+port+"|"+sha256hex(label)+"|"+sha256hex(chromeProfile))."""
    return hmac_hex(pk, "pair|%s|%s|%s|%s|%s" % (extension_id, nc, port, sha256_text(label), sha256_text(chrome_profile)))


def pair_proof(pk: bytes, nc: str, ns: str, port, pairing_id: str, profile, label) -> str:
    """Response proof (3.3): hex HMAC(PK, "pair-ok|"+nc+"|"+ns+"|"+port+"|"+pairing+"|"+sha256hex(profile)+"|"+sha256hex(label))
    over the profile and label the answer carries."""
    return hmac_hex(pk, "pair-ok|%s|%s|%s|%s|%s|%s" % (nc, ns, port, pairing_id, sha256_text(profile), sha256_text(label)))


def pair_token(pk: bytes, nc: str, ns: str, port, pairing_id: str) -> str:
    """T (3.2 and 3.3) = hex HMAC(PK, "pair-key|"+nc+"|"+ns+"|"+port+"|"+pairing); K = derive_k(T). Never sent."""
    return hmac_hex(pk, "pair-key|%s|%s|%s|%s" % (nc, ns, port, pairing_id))


# Protocol 3.2 (R3 P, superseded by 3.3): label/chromeProfile not in the MAC, profile/label not in the
# proof. The broker recognises such a request only to refuse it with "update your extension".

def pair32_mac(pk: bytes, extension_id: str, nc: str, port) -> str:
    return hmac_hex(pk, "pair|%s|%s|%s" % (extension_id, nc, port))


def pair32_proof(pk: bytes, nc: str, ns: str, port, pairing_id: str) -> str:
    return hmac_hex(pk, "pair-ok|%s|%s|%s|%s" % (nc, ns, port, pairing_id))


# Protocol 3.1 (R2 P2, superseded by 3.2 and 3.3): no port in the MAC and the token sent in clear. The broker
# recognises such a request only to refuse it with "update your extension"; vectors stay checkable.

def pair31_mac(pk: bytes, extension_id: str, nc: str) -> str:
    return hmac_hex(pk, "pair|%s|%s" % (extension_id, nc))


def pair31_proof(pk: bytes, nc: str, token: str) -> str:
    return hmac_hex(pk, "pair-ok|%s|%s" % (nc, sha256_hex(token.encode("utf-8"))))


# Legacy protocol-3 (round 1) pairing: HMAC keyed by the bare 10-symbol code plus a public codeId.
# Kept only so the legacy vectors stay checkable; the broker no longer accepts it.

def legacy_pair_mac(code: str, extension_id: str, nc: str) -> str:
    return hmac_hex(code.encode("utf-8"), "pair|%s|%s" % (extension_id, nc))


def legacy_pair_proof(code: str, nc: str, token: str) -> str:
    return hmac_hex(code.encode("utf-8"), "pair-ok|%s|%s" % (nc, sha256_hex(token.encode("utf-8"))))


# --- T2: /v1/chat body encryption -----------------------------------------------------------------

def chat_key(k: bytes) -> bytes:
    """AES-256-GCM key = HMAC-SHA256(K, "sidecar-chrome/chat-enc"), raw 32 bytes."""
    return hmac.new(k, CHAT_ENC_LABEL, hashlib.sha256).digest()


def chat_aad(ts, n: str) -> bytes:
    return ("POST|/v1/chat|%s|%s" % (ts, n)).encode("utf-8")


def chat_encrypt(k: bytes, ts, n: str, plaintext: bytes, iv: bytes) -> bytes:
    """The wire body {"v":1,"iv":...,"ct":...} (ct = ciphertext || 16-byte tag, base64url, no padding)."""
    from .aes_gcm import AesGcm
    data = AesGcm(chat_key(k)).encrypt(iv, plaintext, chat_aad(ts, n))
    return ('{"v":1,"iv":"%s","ct":"%s"}' % (b64url(iv), b64url(data))).encode("ascii")


def chat_decrypt(k: bytes, ts, n: str, wire) -> bytes | None:
    """Plaintext of a /v1/chat wire body, or None (not the exact wire shape, or authentication failed)."""
    import json
    from .aes_gcm import AesGcm, InvalidTag
    try:
        value = json.loads(wire)
    except (ValueError, TypeError):
        return None
    if (not isinstance(value, dict) or set(value) != {"v", "iv", "ct"} or value["v"] != 1
            or isinstance(value["v"], bool) or not isinstance(value["iv"], str) or not CHAT_IV_RE.fullmatch(value["iv"])):
        return None
    iv, data = b64url_decode(value["iv"]), b64url_decode(value["ct"])
    if iv is None or len(iv) != 12 or data is None or len(data) < AesGcm.TAG:
        return None
    try:
        return AesGcm(chat_key(k)).decrypt(iv, data, chat_aad(ts, n))
    except InvalidTag:
        return None


# --- A5: command endpoint (plugin CLI -> broker; same connection) --------------------------------

_CMD_AUTH_RE = re.compile(
    r"^Sidecar-Command kid=([A-Za-z0-9][A-Za-z0-9_.-]{0,63}), nc=([A-Za-z0-9_-]{43}), ns=([A-Za-z0-9_-]{43}), "
    r"mac=([0-9a-f]{64})$"
)


def command_authorization(kid: str, nc: str, ns: str, mac: str) -> str:
    return "Sidecar-Command kid=%s, nc=%s, ns=%s, mac=%s" % (kid, nc, ns, mac)


def parse_command_authorization(value):
    """-> (kid, nc, ns, mac) or None. Exact format only."""
    if not isinstance(value, str):
        return None
    m = _CMD_AUTH_RE.fullmatch(value)
    return (m.group(1), m.group(2), m.group(3), m.group(4)) if m else None


def cmd_challenge_proof(key: bytes, nc: str, ns: str, port) -> str:
    return hmac_hex(key, "cmd-srv|%s|%s|%s" % (nc, ns, port))


def cmd_request_mac(key: bytes, nc: str, ns: str, port, body: bytes) -> str:
    return hmac_hex(key, "cmd|%s|%s|%s|%s" % (ns, nc, port, sha256_hex(body)))


def cmd_response_proof(key: bytes, nc: str, status: int, body: bytes) -> str:
    return hmac_hex(key, "cmd-resp|%s|%d|%s" % (nc, int(status), sha256_hex(body)))
