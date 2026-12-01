# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""AES-GCM (NIST SP 800-38D) in pure Python, for the /v1/chat body (SECURITY-DECISIONS-R2 T2).

Why pure Python: the ``cryptography`` package is declared by Hermes only for Python >= 3.14 while
Hermes supports 3.11+, so it is not a core dependency on every supported Python. The plugin needs
only decryption of short chat bodies with 12-byte IVs and 16-byte tags (what WebCrypto produces).

AES: FIPS-197 with 32-bit T-tables, encryption direction only (GCM runs AES in counter mode).
GHASH: 128-bit field elements as Python ints (block bytes big-endian), multiplication by H through
16 per-byte tables of 256 entries built once per key. Tag comparison is constant time; on a tag
mismatch no plaintext is produced. Checked against the NIST/McGrew-Viega GCM test cases in
tests/test_security_r2.py.
"""
from __future__ import annotations

import hmac

__all__ = ['AesGcm', 'InvalidTag']


class InvalidTag(Exception):
    """Authentication failed: wrong key, IV, AAD, ciphertext or tag."""


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) if a & 0x100 else a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_sbox():
    sbox = [0] * 256
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if _gmul(x, y) == 1:
                inv[x] = y
                break
    for x in range(256):
        b = inv[x]
        s = b
        for _ in range(4):
            b = ((b << 1) | (b >> 7)) & 0xFF
            s ^= b
        sbox[x] = s ^ 0x63
    return sbox


_SBOX = _build_sbox()
assert _SBOX[0x00] == 0x63 and _SBOX[0x53] == 0xED  # FIPS-197 figure 7


def _build_tables():
    te0, te1, te2, te3 = [], [], [], []
    for x in range(256):
        s = _SBOX[x]
        s2, s3 = _gmul(s, 2), _gmul(s, 3)
        w = (s2 << 24) | (s << 16) | (s << 8) | s3
        te0.append(w)
        te1.append(((w >> 8) | (w << 24)) & 0xFFFFFFFF)
        te2.append(((w >> 16) | (w << 16)) & 0xFFFFFFFF)
        te3.append(((w >> 24) | (w << 8)) & 0xFFFFFFFF)
    return te0, te1, te2, te3


_TE0, _TE1, _TE2, _TE3 = _build_tables()


def _expand_key(key):
    nk = len(key) // 4
    if len(key) not in (16, 24, 32):
        raise ValueError('AES key must be 16, 24 or 32 bytes')
    rounds = nk + 6
    words = [int.from_bytes(key[4 * i:4 * i + 4], 'big') for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = words[i - 1]
        if i % nk == 0:
            t = ((t << 8) | (t >> 24)) & 0xFFFFFFFF
            t = (_SBOX[t >> 24] << 24) | (_SBOX[(t >> 16) & 0xFF] << 16) | (_SBOX[(t >> 8) & 0xFF] << 8) | _SBOX[t & 0xFF]
            t ^= rcon << 24
            rcon = _xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = (_SBOX[t >> 24] << 24) | (_SBOX[(t >> 16) & 0xFF] << 16) | (_SBOX[(t >> 8) & 0xFF] << 8) | _SBOX[t & 0xFF]
        words.append(words[i - nk] ^ t)
    return words, rounds


class _Aes:
    def __init__(self, key):
        self.w, self.rounds = _expand_key(bytes(key))

    def encrypt_block(self, block):
        w = self.w
        s0 = int.from_bytes(block[0:4], 'big') ^ w[0]
        s1 = int.from_bytes(block[4:8], 'big') ^ w[1]
        s2 = int.from_bytes(block[8:12], 'big') ^ w[2]
        s3 = int.from_bytes(block[12:16], 'big') ^ w[3]
        te0, te1, te2, te3 = _TE0, _TE1, _TE2, _TE3
        k = 4
        for _ in range(self.rounds - 1):
            t0 = te0[s0 >> 24] ^ te1[(s1 >> 16) & 255] ^ te2[(s2 >> 8) & 255] ^ te3[s3 & 255] ^ w[k]
            t1 = te0[s1 >> 24] ^ te1[(s2 >> 16) & 255] ^ te2[(s3 >> 8) & 255] ^ te3[s0 & 255] ^ w[k + 1]
            t2 = te0[s2 >> 24] ^ te1[(s3 >> 16) & 255] ^ te2[(s0 >> 8) & 255] ^ te3[s1 & 255] ^ w[k + 2]
            t3 = te0[s3 >> 24] ^ te1[(s0 >> 16) & 255] ^ te2[(s1 >> 8) & 255] ^ te3[s2 & 255] ^ w[k + 3]
            s0, s1, s2, s3 = t0, t1, t2, t3
            k += 4
        sb = _SBOX
        out = bytearray(16)
        for i, (a, b, c, d) in enumerate(((s0, s1, s2, s3), (s1, s2, s3, s0), (s2, s3, s0, s1), (s3, s0, s1, s2))):
            v = ((sb[a >> 24] << 24) | (sb[(b >> 16) & 255] << 16) | (sb[(c >> 8) & 255] << 8) | sb[d & 255]) ^ w[k + i]
            out[4 * i:4 * i + 4] = v.to_bytes(4, 'big')
        return bytes(out)


_R = 0xE1 << 120


class _Ghash:
    """Multiplication by a fixed H in GF(2^128), GCM bit order, via per-byte tables."""

    def __init__(self, h):
        v = int.from_bytes(h, 'big')
        powers = []
        for _ in range(128):
            powers.append(v)
            v = (v >> 1) ^ _R if v & 1 else v >> 1
        self.tables = []
        for p in range(16):
            basis = powers[8 * p:8 * p + 8]   # basis[j] = H * x^(8p+j); j = 0 is the byte's top bit
            table = [0] * 256
            for b in range(1, 256):
                low = b & -b
                table[b] = table[b ^ low] ^ basis[7 - (low.bit_length() - 1)]
            self.tables.append(table)

    def mul(self, x):
        r = 0
        tables = self.tables
        for p in range(16):
            r ^= tables[p][(x >> (120 - 8 * p)) & 0xFF]
        return r

    def digest(self, aad, ciphertext):
        y = 0
        for data in (aad, ciphertext):
            for i in range(0, len(data), 16):
                block = data[i:i + 16]
                y = self.mul(y ^ int.from_bytes(block.ljust(16, b'\0'), 'big'))
        lengths = ((len(aad) * 8) << 64) | (len(ciphertext) * 8)
        return self.mul(y ^ lengths)


class AesGcm:
    """AES-GCM with a 12-byte IV and a 16-byte tag appended to the ciphertext (WebCrypto layout)."""

    TAG = 16

    def __init__(self, key):
        self._aes = _Aes(key)
        self._ghash = _Ghash(self._aes.encrypt_block(b'\0' * 16))

    def _ctr(self, iv, data):
        out = bytearray(len(data))
        counter = (int.from_bytes(iv, 'big') << 32) | 1   # J0; the first block uses inc32(J0)
        enc = self._aes.encrypt_block
        for i in range(0, len(data), 16):
            counter = (counter & ~0xFFFFFFFF) | ((counter + 1) & 0xFFFFFFFF)
            stream = enc(counter.to_bytes(16, 'big'))
            chunk = data[i:i + 16]
            out[i:i + len(chunk)] = (int.from_bytes(chunk, 'big') ^ int.from_bytes(stream[:len(chunk)], 'big')).to_bytes(len(chunk), 'big')
        return bytes(out)

    def _tag(self, iv, aad, ciphertext):
        j0 = iv + b'\0\0\0\x01'
        s = self._ghash.digest(aad, ciphertext)
        return (s ^ int.from_bytes(self._aes.encrypt_block(j0), 'big')).to_bytes(16, 'big')

    def encrypt(self, iv, plaintext, aad=b''):
        iv, plaintext, aad = bytes(iv), bytes(plaintext), bytes(aad)
        if len(iv) != 12:
            raise ValueError('IV must be 12 bytes')
        ciphertext = self._ctr(iv, plaintext)
        return ciphertext + self._tag(iv, aad, ciphertext)

    def decrypt(self, iv, data, aad=b''):
        iv, data, aad = bytes(iv), bytes(data), bytes(aad)
        if len(iv) != 12 or len(data) < self.TAG:
            raise InvalidTag()
        ciphertext, tag = data[:-self.TAG], data[-self.TAG:]
        if not hmac.compare_digest(self._tag(iv, aad, ciphertext), tag):
            raise InvalidTag()
        return self._ctr(iv, ciphertext)
