# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Broker pairings in the Hermes root state dir, and fail-closed private state files.

Protocol 3 (docs/SECURITY-DECISIONS-R1.md A1/A6/A9) with the protocol 3.3 pairing of
docs/SECURITY-DECISIONS-R4.md K2 (3.2 of R3 P plus label/chromeProfile in the request MAC, profile/label in
the proof and a seen-nc list per pending code; codes and PBKDF2 as in R2 P1/P2; every pending code is voided
when a broker starts): a pairing stores its public pairing id
and K = HMAC-SHA256(T, "sidecar-chrome/k1") (never T, never a hash of T; T is derived on both sides and
never sent); a pending pair code (12 symbols,
at most one per profile, 10 minutes) is kept IN CLEAR in the private state file because the broker
needs it to derive the PBKDF2-stretched pairing key; nothing public is derived from it (no codeId).
Protocol-1/2 pairings (token hash only) cannot be used with protocol 3: they are kept as
``legacy`` entries that only report "re-pair needed" until the user pairs again.

Private state (A9) fails closed. POSIX: every directory from the Hermes root down to the state
directory is checked with lstat (no symbolic links, owned by this user, not writable by others;
the state directory itself 0700), files are created with O_NOFOLLOW|O_EXCL, set 0600 and verified
with fstat before any secret byte is written, and checked again after the atomic replace; macOS
volumes that ignore ownership (or FAT/exFAT) are refused. Windows (no subprocesses, no pywin32;
R2 F1, I3): every directory from the anchor (the Hermes root, or for the I3 per-user location
%LOCALAPPDATA%, see location.py) down to the state directory must be owned by this user
(or Administrators) and its DACL may let nobody but the user, SYSTEM and Administrators add, write,
delete or change permissions (inherit-only ACEs aside); below the shared ``Atlas Omnia\\Sidecar for
Chrome`` folders every state directory is exactly private; a missing directory is created with the
private descriptor (CreateDirectoryW + SECURITY_ATTRIBUTES); the state directory then gets the
protected DACL (user, SYSTEM, Administrators; owner = user), applied AND read back. Secret files are
created with the private descriptor AT CREATION (CreateFileW, CREATE_NEW, no sharing) and read back
before any byte is written; nothing is tightened after the fact. When privacy cannot be established
the write is refused with ``StateNotPrivate(reason)`` and nothing secret is written.
"""
from __future__ import annotations

from contextlib import contextmanager
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import sys
import threading
import time

from . import proto3

ALPHABET = proto3.CODE_ALPHABET
EXTENSION_RE = re.compile(r'^[a-p]{32}$')
LABEL_RE = re.compile(r'^[^\x00-\x1f\x7f]{1,40}$')
CHROME_PROFILE_RE = re.compile(r'^[^\x00-\x1f\x7f]{0,320}$')   # R4 K2: optional, bound into the pair MAC
PROFILE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
_K_RE = re.compile(r'^[0-9a-f]{64}$')
_LOCAL_LOCK = threading.RLock()
_WINDOWS = os.name == 'nt'
_SID_RE = re.compile(r'^S-1-[0-9]+(?:-[0-9]+)+$')
CODE_SECONDS = 600
REVOKED_SECONDS = 30 * 24 * 3600   # how long an unpaired/replaced pairing's K may sign "pair again" answers
MAX_REVOKED = 32
MAX_SEEN_NC = 1024   # R4 K2: per pending code; a full list accepts no new request (make a new code)
PROFILE_RECORD = 'profile-name'   # R4 K1: private record of the exact profile name in each profile folder
PROFILE_DIR_REFUSED = ('Sidecar for Chrome refused a profile folder whose profile-name record is missing or names '
                       'another profile; nothing in it was read or written.')
log = logging.getLogger(__name__)
_DUMMY_CODE = 'AAAA-AAAA-AAAA'   # constant-work derivation when no code is live (never accepted)

PAIRING_STATE_REFUSED = 'Sidecar for Chrome refused unreadable or invalid pairing.json; state unchanged.'


class PairingStateUnreadable(ValueError):
    def __init__(self):
        super().__init__('pairing.json is unreadable or invalid; browser control is off and the file was not replaced. Run /sidecar-chrome doctor; recover a private backup or remove the damaged file and pair again.')


def parse_pairing_state(text):
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError('pairing state is not an object')
    return value


O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
O_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)
O_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
O_BINARY = getattr(os, 'O_BINARY', 0)   # Windows: no CRLF translation / Ctrl-Z EOF on raw os.read/os.write
_MNT_IGNORE_OWNERSHIP = 0x00200000
_NO_PERMISSION_FS = frozenset({'msdos', 'exfat', 'vfat', 'fat32'})


class PairProtocolOutdated(Exception):
    """A protocol-3.1 or 3.2 pairing request made with a live code: the extension must be updated. No
    pairing was stored and the code stays pending (its nc is recorded as seen)."""


class StateNotPrivate(Exception):
    """Private permissions could not be established or verified; nothing secret was written."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


class ProfileDirMismatch(StateNotPrivate):
    """R4 K1: a profile folder whose private ``profile-name`` record is missing, unreadable or names another
    profile. Nothing in it was read or written."""

    def __init__(self, reason='the profile folder belongs to another profile name'):
        super().__init__(reason)


# --- Windows ACLs -------------------------------------------------------------------------------

def private_sddl(user_sid, directory):
    """Owner = the user; protected DACL for the user plus SYSTEM and Administrators; inheritable on directories."""
    if not isinstance(user_sid, str) or not _SID_RE.fullmatch(user_sid):
        raise ValueError('invalid user SID')
    flags = 'OICI' if directory else ''
    return f'O:{user_sid}D:P' + ''.join(f'(A;{flags};FA;;;{sid})' for sid in (user_sid, 'SY', 'BA'))


_ACE_RE = re.compile(r'\(([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*)\)')
_SDDL_RE = re.compile(r'^O:(?P<owner>[^:()]+?)(?:G:[^:()]+?)?D:(?P<flags>[A-Z]*)(?P<aces>(?:\([^()]*\))*)(?:S:.*)?$')


def acl_is_private(sddl, user_sid, directory):
    """True when a read-back SDDL is exactly: owner = user, protected DACL, the three expected ACEs."""
    if not isinstance(sddl, str) or not isinstance(user_sid, str):
        return False
    match = _SDDL_RE.fullmatch(sddl)
    if not match or match.group('owner') != user_sid or 'P' not in match.group('flags'):
        return False
    aces = _ACE_RE.findall(match.group('aces'))
    if len(aces) != 3 or ''.join('(' + ';'.join(a) + ')' for a in aces) != match.group('aces'):
        return False
    found = set()
    for kind, flags, rights, obj, inherited, sid in aces:
        flags = flags.replace('ID', '')
        rights = 'FA' if rights.upper() in ('FA', '0X1F01FF') else rights
        found.add((kind, flags, rights, obj, inherited, sid))
    expected = {('A', 'OICI' if directory else '', 'FA', '', '', sid) for sid in (user_sid, 'SY', 'BA')}
    return found == expected


_TIGHTEN_SIDS = frozenset({'SY', 'BA', 'OW'})


def acl_tightenable(sddl, user_sid):
    """True when an existing file's ACL exposes it to nobody but the user, SYSTEM and Administrators
    (e.g. an older Sidecar's OWNER RIGHTS ACL, or ACEs inherited from the private state dir), so it may
    be normalized to the private ACL. Anything granting another principal, or owned by someone other
    than the user/Administrators, is refused instead of silently repaired (A9, POSIX parity)."""
    if not isinstance(sddl, str) or not isinstance(user_sid, str):
        return False
    match = _SDDL_RE.fullmatch(sddl)
    if not match or match.group('owner') not in (user_sid, 'BA'):
        return False
    aces = _ACE_RE.findall(match.group('aces'))
    if not aces or ''.join('(' + ';'.join(a) + ')' for a in aces) != match.group('aces'):
        return False
    return all(kind == 'A' and (sid == user_sid or sid in _TIGHTEN_SIDS) for kind, _f, _r, _o, _i, sid in aces)


_TRUSTED_SIDS = frozenset({'SY', 'BA', 'S-1-5-18', 'S-1-5-32-544'})
_ADMIN_OWNERS = frozenset({'BA', 'S-1-5-32-544'})
# SDDL access-right tokens (generic, standard, file/directory-specific as their bit values).
_RIGHT_TOKENS = {'GA': 0x10000000, 'GX': 0x20000000, 'GW': 0x40000000, 'GR': 0x80000000,
                 'FA': 0x1F01FF, 'FR': 0x120089, 'FW': 0x120116, 'FX': 0x1200A0,
                 'SD': 0x10000, 'RC': 0x20000, 'WD': 0x40000, 'WO': 0x80000,
                 'CC': 0x1, 'DC': 0x2, 'LC': 0x4, 'SW': 0x8, 'RP': 0x10, 'WP': 0x20, 'DT': 0x40, 'LO': 0x80, 'CR': 0x100}
# Rights that let another principal add, replace, delete or re-permission entries of a directory:
# GENERIC_ALL/WRITE, WRITE_DAC, WRITE_OWNER, DELETE, ADD_FILE, ADD_SUBDIRECTORY, WRITE_EA,
# DELETE_CHILD, WRITE_ATTRIBUTES.
_DIR_WRITE = 0x10000000 | 0x40000000 | 0x40000 | 0x80000 | 0x10000 | 0x2 | 0x4 | 0x10 | 0x40 | 0x100


def _rights_mask(text):
    """Access mask of an SDDL rights field; None when it cannot be parsed (treated as everything)."""
    if re.fullmatch(r'0[xX][0-9A-Fa-f]{1,8}', text or ''):
        return int(text, 16)
    if not text or len(text) % 2:
        return None
    mask = 0
    for index in range(0, len(text), 2):
        token = _RIGHT_TOKENS.get(text[index:index + 2].upper())
        if token is None:
            return None
        mask |= token
    return mask


def directory_acl_problem(sddl, user_sid):
    """None when a directory's owner + DACL (SDDL read-back) is safe for the Sidecar state chain, else a
    short reason: owner must be the user or Administrators; no ACE that applies to this directory may
    give another principal add/write/delete/permission rights (R2 F1). Unparseable means unsafe."""
    if not isinstance(sddl, str) or not isinstance(user_sid, str):
        return 'its permissions could not be read'
    match = _SDDL_RE.fullmatch(sddl)
    if not match:
        return 'its permissions could not be read'
    if match.group('owner') != user_sid and match.group('owner') not in _ADMIN_OWNERS:
        return 'it is not owned by this user'
    aces = _ACE_RE.findall(match.group('aces'))
    if ''.join('(' + ';'.join(a) + ')' for a in aces) != match.group('aces'):
        return 'its permissions could not be read'
    for kind, flags, rights, _obj, _inherited, sid in aces:
        if kind.upper() in ('D', 'OD', 'XD'):
            continue   # deny entries only take rights away
        if 'IO' in [flags[i:i + 2].upper() for i in range(0, len(flags), 2)]:
            continue   # inherit-only: grants nothing on this directory (Sidecar's own children are protected)
        if sid == user_sid or sid in _TRUSTED_SIDS or sid == 'OW':
            continue   # OWNER RIGHTS = the owner, already checked to be the user or Administrators
        mask = _rights_mask(rights)
        if mask is None or mask & _DIR_WRITE:
            return 'other users can add or change entries in it'
    return None


class _WindowsSecurity:
    """advapi32/kernel32 through ctypes. DLLs are injectable so the call sequence is testable off Windows."""

    SE_FILE_OBJECT = 1
    OWNER_SECURITY_INFORMATION = 0x1
    DACL_SECURITY_INFORMATION = 0x4
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    SDDL_REVISION_1 = 1
    TOKEN_QUERY = 0x8
    TOKEN_USER = 1
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    CREATE_NEW = 1
    FILE_ATTRIBUTE_NORMAL = 0x80
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    ERROR_ALREADY_EXISTS = 183

    def __init__(self, advapi32=None, kernel32=None):
        import ctypes
        from ctypes import wintypes
        self.ctypes = ctypes
        advapi32 = advapi32 if advapi32 is not None else ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32 = kernel32 if kernel32 is not None else ctypes.WinDLL('kernel32', use_last_error=True)
        pvoid = ctypes.c_void_p

        def bind(dll, name, argtypes, restype, optional=False):
            function = getattr(dll, name, None) if optional else getattr(dll, name)
            if function is None:
                return None
            function.argtypes, function.restype = argtypes, restype
            return function

        self.convert = bind(advapi32, 'ConvertStringSecurityDescriptorToSecurityDescriptorW',
                            [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(pvoid), ctypes.POINTER(wintypes.ULONG)], wintypes.BOOL)
        self.get_owner = bind(advapi32, 'GetSecurityDescriptorOwner',
                              [pvoid, ctypes.POINTER(pvoid), ctypes.POINTER(wintypes.BOOL)], wintypes.BOOL)
        self.get_dacl = bind(advapi32, 'GetSecurityDescriptorDacl',
                             [pvoid, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(pvoid), ctypes.POINTER(wintypes.BOOL)], wintypes.BOOL)
        self.set_named = bind(advapi32, 'SetNamedSecurityInfoW',
                              [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, pvoid, pvoid, pvoid, pvoid], wintypes.DWORD)
        self.get_named = bind(advapi32, 'GetNamedSecurityInfoW',
                              [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(pvoid), ctypes.POINTER(pvoid),
                               ctypes.POINTER(pvoid), ctypes.POINTER(pvoid), ctypes.POINTER(pvoid)], wintypes.DWORD, optional=True)
        self.to_string = bind(advapi32, 'ConvertSecurityDescriptorToStringSecurityDescriptorW',
                              [pvoid, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.ULONG)],
                              wintypes.BOOL, optional=True)
        self.open_token = bind(advapi32, 'OpenProcessToken',
                               [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)], wintypes.BOOL)
        self.token_info = bind(advapi32, 'GetTokenInformation',
                               [wintypes.HANDLE, ctypes.c_int, pvoid, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)], wintypes.BOOL)
        self.sid_string = bind(advapi32, 'ConvertSidToStringSidW', [pvoid, ctypes.POINTER(wintypes.LPWSTR)], wintypes.BOOL)
        self.current_process = bind(kernel32, 'GetCurrentProcess', [], wintypes.HANDLE)
        self.close_handle = bind(kernel32, 'CloseHandle', [wintypes.HANDLE], wintypes.BOOL)
        self.local_free = bind(kernel32, 'LocalFree', [pvoid], pvoid)

        class SecurityAttributes(ctypes.Structure):
            _fields_ = [('nLength', wintypes.DWORD), ('lpSecurityDescriptor', pvoid), ('bInheritHandle', wintypes.BOOL)]
        self.SecurityAttributes = SecurityAttributes
        self.create_file_w = bind(kernel32, 'CreateFileW',
                                  [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SecurityAttributes),
                                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE], wintypes.HANDLE, optional=True)
        self.create_directory_w = bind(kernel32, 'CreateDirectoryW',
                                       [wintypes.LPCWSTR, ctypes.POINTER(SecurityAttributes)], wintypes.BOOL, optional=True)
        self.wintypes = wintypes
        self.sid = self._user_sid()

    def _user_sid(self):
        ctypes, wintypes = self.ctypes, self.wintypes
        token = wintypes.HANDLE()
        if not self.open_token(self.current_process(), self.TOKEN_QUERY, ctypes.byref(token)):
            raise OSError('process token unavailable')
        try:
            needed = wintypes.DWORD()
            self.token_info(token, self.TOKEN_USER, None, 0, ctypes.byref(needed))
            buffer = ctypes.create_string_buffer(max(needed.value, 64))
            if not self.token_info(token, self.TOKEN_USER, buffer, len(buffer), ctypes.byref(needed)):
                raise OSError('process user unavailable')
            # TOKEN_USER starts with SID_AND_ATTRIBUTES { PSID Sid; DWORD Attributes; }.
            sid = ctypes.c_void_p.from_buffer(buffer).value
            text = wintypes.LPWSTR()
            if not sid or not self.sid_string(sid, ctypes.byref(text)):
                raise OSError('process SID unreadable')
            try:
                value = text.value
            finally:
                self.local_free(ctypes.cast(text, ctypes.c_void_p))
        finally:
            self.close_handle(token)
        if not isinstance(value, str) or not _SID_RE.fullmatch(value):
            raise OSError('process SID unreadable')
        return value

    def apply(self, path, sddl):
        """True when Windows accepted the protected DACL for ``path``."""
        ctypes, wintypes = self.ctypes, self.wintypes
        descriptor = ctypes.c_void_p()
        if not self.convert(sddl, self.SDDL_REVISION_1, ctypes.byref(descriptor), None):
            return False
        try:
            present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
            owner, owner_defaulted = ctypes.c_void_p(), wintypes.BOOL()
            if not self.get_dacl(descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) \
                    or not present.value or not dacl.value:
                return False
            if not self.get_owner(descriptor, ctypes.byref(owner), ctypes.byref(owner_defaulted)) or not owner.value:
                return False
            protected = self.DACL_SECURITY_INFORMATION | self.PROTECTED_DACL_SECURITY_INFORMATION
            # 0x80000005: owner + protected DACL. The token user may always be named owner.
            status = self.set_named(str(path), self.SE_FILE_OBJECT, protected | self.OWNER_SECURITY_INFORMATION,
                                    owner, None, dacl, None)
            if status != 0:
                # Never leave the file without the private DACL because the owner change was refused
                # (the read-back then decides whether the result is private enough).
                status = self.set_named(str(path), self.SE_FILE_OBJECT, protected, None, None, dacl, None)
            return status == 0
        finally:
            self.local_free(descriptor)

    def _attributes(self, sddl):
        """(SECURITY_ATTRIBUTES, descriptor pointer to LocalFree) for ``sddl``; raises OSError."""
        ctypes = self.ctypes
        descriptor = ctypes.c_void_p()
        if not self.convert(sddl, self.SDDL_REVISION_1, ctypes.byref(descriptor), None) or not descriptor.value:
            raise OSError('security descriptor rejected')
        attributes = self.SecurityAttributes()
        attributes.nLength = ctypes.sizeof(self.SecurityAttributes)
        attributes.lpSecurityDescriptor = descriptor.value
        attributes.bInheritHandle = 0
        return attributes, descriptor

    def create_directory(self, path, sddl):
        """Create ``path`` with ``sddl`` as its descriptor from the start. True: created; False: it existed."""
        if self.create_directory_w is None:
            raise OSError('CreateDirectoryW unavailable')
        attributes, descriptor = self._attributes(sddl)
        try:
            if self.create_directory_w(str(path), self.ctypes.byref(attributes)):
                return True
            if self.ctypes.get_last_error() == self.ERROR_ALREADY_EXISTS:
                return False
            raise OSError('CreateDirectoryW failed')
        finally:
            self.local_free(descriptor)

    def create_file(self, path, sddl):
        """A NEW file (CREATE_NEW: never an existing file or link) whose descriptor is ``sddl`` from the
        start, opened without sharing; returns a writable binary fd. Raises OSError."""
        if self.create_file_w is None:
            raise OSError('CreateFileW unavailable')
        ctypes = self.ctypes
        attributes, descriptor = self._attributes(sddl)
        try:
            handle = self.create_file_w(str(path), self.GENERIC_READ | self.GENERIC_WRITE, 0, ctypes.byref(attributes),
                                        self.CREATE_NEW, self.FILE_ATTRIBUTE_NORMAL | self.FILE_FLAG_OPEN_REPARSE_POINT, None)
        finally:
            self.local_free(descriptor)
        if handle in (None, 0, ctypes.c_void_p(-1).value):
            raise OSError('CreateFileW failed')
        try:
            import msvcrt
            return msvcrt.open_osfhandle(handle, os.O_RDWR | O_BINARY)
        except BaseException:
            self.close_handle(handle)
            raise

    def read(self, path):
        """The owner + DACL of ``path`` as an SDDL string, or None when it cannot be read."""
        if self.get_named is None or self.to_string is None:
            return None
        ctypes, wintypes = self.ctypes, self.wintypes
        info = self.OWNER_SECURITY_INFORMATION | self.DACL_SECURITY_INFORMATION
        owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
        if self.get_named(str(path), self.SE_FILE_OBJECT, info, ctypes.byref(owner), None, ctypes.byref(dacl), None,
                          ctypes.byref(descriptor)) != 0 or not descriptor.value:
            return None
        try:
            text = wintypes.LPWSTR()
            if not self.to_string(descriptor, self.SDDL_REVISION_1, info, ctypes.byref(text), None):
                return None
            try:
                return text.value
            finally:
                self.local_free(ctypes.cast(text, ctypes.c_void_p))
        finally:
            self.local_free(descriptor)


_security = None


def _windows_security():
    global _security
    if _security is None:
        _security = _WindowsSecurity()
    return _security


def _windows_private(path, directory, factory=None):
    """Apply the private ACL and read it back. True only when the read-back is exactly private."""
    try:
        security = (factory or _windows_security)()
        if not security.apply(path, private_sddl(security.sid, directory)):
            return False
        return acl_is_private(security.read(path), security.sid, directory)
    except Exception:  # ctypes.ArgumentError, OSError, missing DLL/function: not private
        return False


def _windows_created_private(path, factory=None):
    """Read-back of a file created with the private descriptor: True only when exactly private."""
    try:
        security = (factory or _windows_security)()
        return acl_is_private(security.read(path), security.sid, False)
    except Exception:
        return False


def _windows_create_private(path, factory=None):
    """R2 F1: create ``path`` with the private descriptor at creation; an fd, or StateNotPrivate."""
    try:
        security = (factory or _windows_security)()
        return security.create_file(path, private_sddl(security.sid, False))
    except FileExistsError:
        raise
    except Exception:
        raise StateNotPrivate('Windows did not create a Sidecar state file with a private ACL') from None


def _windows_existing_private(path, factory=None):
    """An existing state file: accept a private ACL, normalize a not-exposed one, refuse the rest."""
    try:
        security = (factory or _windows_security)()
        sddl = security.read(path)
        if acl_is_private(sddl, security.sid, False):
            return True
        if not acl_tightenable(sddl, security.sid):
            return False
    except Exception:
        return False
    return _windows_private(path, False, factory)


def _windows_regular(path, fd=None):
    """No symbolic link / junction / other reparse point as a state file (os.open follows them on Windows)."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or getattr(st, 'st_file_attributes', 0) & 0x400:
        raise StateNotPrivate('a Sidecar state file is a link or reparse point')
    if not stat.S_ISREG(st.st_mode):
        raise StateNotPrivate('a Sidecar state file is not a regular file')
    if fd is not None and not os.path.samestat(st, os.fstat(fd)):
        raise StateNotPrivate('a Sidecar state file changed while it was opened')


def private_permissions(path):
    """Restrict ``path`` to this user and verify it. Raises StateNotPrivate when that fails."""
    path = Path(path)
    if _WINDOWS:
        if not _windows_private(path, path.is_dir()):
            raise StateNotPrivate('Windows did not accept or confirm a private ACL for the Sidecar state files')
        return True
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise StateNotPrivate('the Sidecar state path contains a symbolic link')
    directory = stat.S_ISDIR(st.st_mode)
    fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (O_DIRECTORY if directory else 0))
    try:
        os.fchmod(fd, 0o700 if directory else 0o600)
        _check_private_stat(os.fstat(fd), directory=directory)
    finally:
        os.close(fd)
    return True


# --- POSIX checks ------------------------------------------------------------------------------

def _euid():
    return os.geteuid() if hasattr(os, 'geteuid') else None


def _check_private_stat(st, directory):
    if stat.S_ISLNK(st.st_mode):
        raise StateNotPrivate('the Sidecar state path contains a symbolic link')
    if directory and not stat.S_ISDIR(st.st_mode):
        raise StateNotPrivate('the Sidecar state directory is not a directory')
    if not directory and not stat.S_ISREG(st.st_mode):
        raise StateNotPrivate('a Sidecar state file is not a regular file')
    if st.st_uid != _euid():
        raise StateNotPrivate('the Sidecar state files are not owned by this user')
    if st.st_mode & 0o077:
        raise StateNotPrivate('the Sidecar state files are readable or writable by other users')


def _mount_info(path):
    """(flags, filesystem type) on macOS via statfs(2); None elsewhere."""
    if sys.platform != 'darwin':
        return None
    import ctypes
    import ctypes.util
    libc = ctypes.CDLL(ctypes.util.find_library('c') or 'libc.dylib', use_errno=True)
    try:
        function = libc['statfs$INODE64']   # x86_64 with 64-bit inodes; arm64 has only the plain name
    except AttributeError:
        function = libc.statfs
    function.argtypes, function.restype = [ctypes.c_char_p, ctypes.c_void_p], ctypes.c_int
    buffer = ctypes.create_string_buffer(4096)
    if function(os.fsencode(str(path)), buffer) != 0:
        raise OSError(ctypes.get_errno(), 'statfs failed')
    # struct statfs (64-bit inode layout): f_flags at offset 64, f_fstypename[16] at 72.
    flags = struct.unpack_from('=I', buffer.raw, 64)[0]
    fstype = buffer.raw[72:88].split(b'\0', 1)[0].decode('ascii', 'replace')
    return flags, fstype


def _check_volume(path):
    try:
        info = _mount_info(path)
    except OSError:
        raise StateNotPrivate('the volume of the Hermes home could not be checked') from None
    if info is None:
        return
    flags, fstype = info
    if flags & _MNT_IGNORE_OWNERSHIP:
        raise StateNotPrivate('the Hermes home is on a volume that ignores file ownership')
    if fstype.lower() in _NO_PERMISSION_FS:
        raise StateNotPrivate('the Hermes home is on a volume without file permissions')


def _check_root(root):
    try:
        st = os.stat(root)
    except OSError:
        raise StateNotPrivate('the Hermes home could not be read') from None
    if not stat.S_ISDIR(st.st_mode):
        raise StateNotPrivate('the Hermes home is not a directory')
    if st.st_uid != _euid():
        raise StateNotPrivate('the Hermes home is not owned by this user')
    if st.st_mode & 0o022:
        raise StateNotPrivate('the Hermes home is writable by other users')


def secure_dir(path, root, create=True, tighten=True):
    """Make sure ``path`` (under ``root``) is a private directory; returns it, or None when it does
    not exist and ``create`` is False. Raises StateNotPrivate. ``tighten=False`` only checks (R3 B1): a
    folder that is not already private is refused instead of being made private."""
    path, root = Path(path), Path(root)
    try:
        parts = path.relative_to(root).parts
    except ValueError:
        raise StateNotPrivate('the Sidecar state directory is outside the Hermes home') from None
    if not parts or '..' in parts:
        raise StateNotPrivate('the Sidecar state directory is not below the Hermes home')
    if _WINDOWS:
        return _secure_dir_windows(path, root, parts, create, tighten)
    _check_root(root)
    _check_volume(root)
    current = root
    for index, part in enumerate(parts):
        current = current / part
        last = index == len(parts) - 1
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            if not create:
                return None
            try:
                os.mkdir(current, 0o700)
            except FileExistsError:
                pass
            st = os.lstat(current)
        if stat.S_ISLNK(st.st_mode):
            raise StateNotPrivate('the Sidecar state path contains a symbolic link')
        if not stat.S_ISDIR(st.st_mode):
            raise StateNotPrivate('the Sidecar state path contains something that is not a directory')
        if st.st_uid != _euid():
            raise StateNotPrivate('a Sidecar state directory is not owned by this user')
        if last:
            if st.st_mode & 0o077 and not tighten:
                raise StateNotPrivate('the Sidecar state files are readable or writable by other users')
            if st.st_mode & 0o077:
                fd = os.open(current, os.O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)
                try:
                    os.fchmod(fd, 0o700)
                    _check_private_stat(os.fstat(fd), directory=True)
                finally:
                    os.close(fd)
            _check_private_stat(os.lstat(current), directory=True)
        elif st.st_mode & 0o022:
            raise StateNotPrivate('a directory above the Sidecar state is writable by other users')
    return path


def _windows_check_dir(security, directory, what):
    """R2 F1: owner and DACL of one directory in the chain (Hermes root included)."""
    try:
        sddl = security.read(directory)
    except Exception:
        sddl = None
    problem = directory_acl_problem(sddl, security.sid)
    if problem:
        raise StateNotPrivate(what + ': ' + problem)


# I3: on Windows the state lives in %LOCALAPPDATA%\Atlas Omnia\Sidecar for Chrome\<root id>\ (location.py).
# The first two folders may be shared with other Atlas Omnia programs: like %LOCALAPPDATA% itself they
# only must not let another principal add or change entries. Every folder below them is Sidecar state:
# nothing beyond the user, SYSTEM and Administrators (a read-only extra entry is removed, write refused).
WINDOWS_SHARED_PARTS = ('Atlas Omnia', 'Sidecar for Chrome')


def windows_shared_prefix(parts):
    """How many leading ``parts`` (relative to the anchor) are the shared Atlas Omnia folders: 2 or 0."""
    parts = tuple(parts)
    shared = len(WINDOWS_SHARED_PARTS)
    if len(parts) > shared and tuple(p.lower() for p in parts[:shared]) == tuple(p.lower() for p in WINDOWS_SHARED_PARTS):
        return shared
    return 0


def _secure_dir_windows(path, root, parts, create, tighten=True):
    try:
        security = _windows_security()
    except Exception:
        raise StateNotPrivate('Windows security functions are unavailable') from None
    shared = windows_shared_prefix(parts)
    home = 'your local application data folder' if shared else 'the Hermes home'
    try:
        st = os.stat(root)
    except OSError:
        raise StateNotPrivate(home + ' could not be read') from None
    if not stat.S_ISDIR(st.st_mode):
        raise StateNotPrivate(home + ' is not a directory')
    _windows_check_dir(security, root, home + ' is not private')
    current = root
    for index, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            if not create:
                return None
            try:   # private from the start, never adopted from an inherited ACL
                security.create_directory(current, private_sddl(security.sid, True))
            except Exception:
                raise StateNotPrivate('Windows did not create a Sidecar state directory with a private ACL') from None
            st = os.lstat(current)
        if stat.S_ISLNK(st.st_mode) or getattr(st, 'st_file_attributes', 0) & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            raise StateNotPrivate('the Sidecar state path contains a link or reparse point')
        if not stat.S_ISDIR(st.st_mode):
            raise StateNotPrivate('the Sidecar state path contains something that is not a directory')
        # A directory another account created (or can write to) is refused, not silently adopted.
        if index < shared:
            _windows_check_dir(security, current, 'an Atlas Omnia folder above the Sidecar state is not private')
            continue
        _windows_check_dir(security, current, 'a Sidecar state directory is not private')
        if shared and index < len(parts) - 1:
            # I3: every Sidecar state folder itself is private (the last one is made private below).
            try:
                exact = acl_is_private(security.read(current), security.sid, True)
            except Exception:
                exact = False
            if not exact and (not tighten or not _windows_private(current, True)):
                raise StateNotPrivate('Windows did not accept or confirm a private ACL for a Sidecar state directory')
    if not tighten:
        try:
            exact = acl_is_private(security.read(path), security.sid, True)
        except Exception:
            exact = False
        if not exact:
            raise StateNotPrivate('a Sidecar state directory is not private')
        return path
    private_permissions(path)
    return path


def _verify_file(path, fd=None, existing=False):
    if _WINDOWS:
        _windows_regular(path, fd)
        if existing:
            if not _windows_existing_private(path):
                raise StateNotPrivate('a Sidecar state file is readable by other users or not owned by this user')
            return
        # Created with the private descriptor (R2 F1): verify only; never tighten after the fact.
        if not _windows_created_private(path):
            raise StateNotPrivate('Windows did not confirm a private ACL for a new Sidecar state file')
        return
    _check_private_stat(os.fstat(fd) if fd is not None else os.lstat(path), directory=False)


def _replace(source, target, attempts=20, pause=0.05):
    """os.replace. On Windows a target held open without FILE_SHARE_DELETE (an antivirus scan, an indexer)
    makes the rename fail with ERROR_ACCESS_DENIED for a moment: retry for up to about a second."""
    for attempt in range(attempts if _WINDOWS else 1):
        try:
            return os.replace(source, target)
        except PermissionError:
            if not _WINDOWS or attempt == attempts - 1:
                raise
            time.sleep(pause)


def write_private(path, data, root):
    """Atomically replace ``path`` with ``data`` (text or bytes) only after its privacy was verified."""
    path = Path(path)
    secure_dir(path.parent, root)
    temporary = path.parent / ('.' + path.name + '.' + secrets.token_hex(8) + '.tmp')
    if _WINDOWS:
        fd = _windows_create_private(temporary)   # R2 F1: private descriptor at creation
    else:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_BINARY, 0o600)
    try:
        try:
            if not _WINDOWS:
                os.fchmod(fd, 0o600)
            _verify_file(temporary, fd)
            raw = data if isinstance(data, bytes) else data.encode('utf-8')
            view = memoryview(raw)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        _replace(temporary, path)
        _verify_file(path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def read_private(path, root):
    """Text of a private state file; None when it (or its directory) does not exist."""
    path = Path(path)
    if secure_dir(path.parent, root, create=False) is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_BINARY)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if O_NOFOLLOW and getattr(exc, 'errno', None) in (40, 62):  # ELOOP (Linux 40, macOS 62)
            raise StateNotPrivate('a Sidecar state file is a symbolic link') from None
        raise
    try:
        if _WINDOWS:
            _verify_file(path, fd, existing=True)
        else:
            _verify_file(path, fd)
        chunks = []
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            chunks.append(part)
            if sum(map(len, chunks)) > 4 * 1024 * 1024:
                raise ValueError('state file too large')
        return b''.join(chunks).decode('utf-8')
    finally:
        os.close(fd)


def remove_file(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


# --- values ------------------------------------------------------------------------------------

def valid_label(value):
    return isinstance(value, str) and not any(0xD800 <= ord(c) <= 0xDFFF for c in value) and bool(LABEL_RE.fullmatch(value)) and value == value.strip()


def valid_profile(value):
    return isinstance(value, str) and bool(PROFILE_RE.fullmatch(value))


def valid_chrome_profile(value):
    """R4 K2: the optional ``chromeProfile`` of a pair request (the panel sends the trimmed Chrome profile
    email, at most 320 characters)."""
    return isinstance(value, str) and not any(0xD800 <= ord(c) <= 0xDFFF for c in value) and bool(CHROME_PROFILE_RE.fullmatch(value))


def _seen(value):
    """A pending code's seen-nc list from storage: valid nonces only, no duplicates, at most MAX_SEEN_NC."""
    out = []
    for nc in value if isinstance(value, list) else ():
        if proto3.valid_nonce(nc) and nc not in out:
            out.append(nc)
    return out[:MAX_SEEN_NC]


def _number(value, default=0):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else default


def _normalize(value, legacy_profile='default'):
    """Current (protocol 3) state from any stored version.

    Protocol-1/2 pairings (``tokenHash``) and pending codes stored as hashes cannot work with protocol
    3: the pairings become ``legacy`` entries (shown as "re-pair needed", never authenticated) and the
    hashed codes are dropped.
    """
    state = {'version': 3, 'pairings': [], 'legacy': [], 'pending': {}, 'revoked': []}
    if not isinstance(value, dict):
        return state
    raw = value.get('pairings')
    if not isinstance(raw, list) and isinstance(value.get('tokenHash'), str):
        raw = [{'label': 'Chrome', 'tokenHash': value.get('tokenHash'), 'extensionId': value.get('extensionId'),
                'createdAt': value.get('createdAt'), 'profile': legacy_profile}]
    labels = set()
    ids = set()
    for entry in raw if isinstance(raw, list) else []:
        if not isinstance(entry, dict):
            continue
        label, extension_id = entry.get('label'), entry.get('extensionId')
        profile = entry.get('profile') if valid_profile(entry.get('profile')) else legacy_profile
        if not (valid_label(label) and label not in labels and isinstance(extension_id, str)
                and EXTENSION_RE.fullmatch(extension_id)):
            continue
        k, pairing_id = entry.get('k'), entry.get('id')
        if isinstance(k, str) and _K_RE.fullmatch(k) and proto3.valid_pairing_id(pairing_id) and pairing_id not in ids:
            links = entry.get('links')
            links = sorted({p for p in links if valid_profile(p)}) if isinstance(links, list) else [profile]
            labels.add(label)
            ids.add(pairing_id)
            state['pairings'].append({'id': pairing_id, 'label': label, 'k': k, 'extensionId': extension_id,
                                      'createdAt': _number(entry.get('createdAt')), 'profile': profile,
                                      'links': links})
        elif isinstance(entry.get('tokenHash'), str) or entry.get('legacy') is True:
            labels.add(label)
            state['legacy'].append({'label': label, 'extensionId': extension_id,
                                    'createdAt': _number(entry.get('createdAt')), 'profile': profile})
    for entry in value.get('legacy') if isinstance(value.get('legacy'), list) else []:
        if (isinstance(entry, dict) and valid_label(entry.get('label')) and entry['label'] not in labels
                and isinstance(entry.get('extensionId'), str) and EXTENSION_RE.fullmatch(entry['extensionId'])):
            labels.add(entry['label'])
            state['legacy'].append({'label': entry['label'], 'extensionId': entry['extensionId'],
                                    'createdAt': _number(entry.get('createdAt')),
                                    'profile': entry.get('profile') if valid_profile(entry.get('profile')) else legacy_profile})
    for entry in value.get('revoked') if isinstance(value.get('revoked'), list) else []:
        if (isinstance(entry, dict) and proto3.valid_pairing_id(entry.get('id')) and entry['id'] not in ids
                and isinstance(entry.get('k'), str) and _K_RE.fullmatch(entry['k'])
                and isinstance(entry.get('extensionId'), str) and EXTENSION_RE.fullmatch(entry['extensionId'])):
            ids.add(entry['id'])
            state['revoked'].append({'id': entry['id'], 'k': entry['k'], 'extensionId': entry['extensionId'],
                                     'revokedAt': _number(entry.get('revokedAt'))})
    state['revoked'] = state['revoked'][-MAX_REVOKED:]
    pending = value.get('pending')
    for profile, code in (pending.items() if isinstance(pending, dict) else ()):
        if (valid_profile(profile) and isinstance(code, dict) and isinstance(code.get('code'), str)
                and proto3.CODE_RE.fullmatch(code['code'])):
            # Round-1 10-symbol codes no longer match CODE_RE and are dropped (they cannot pair any more).
            state['pending'][profile] = {'code': code['code'], 'expiresAt': _number(code.get('expiresAt')),
                                         'label': code.get('label') if valid_label(code.get('label')) else None,
                                         'seen': _seen(code.get('seen'))}
    return state


def _public(entry):
    return {k: entry[k] for k in ('id', 'label', 'extensionId', 'createdAt', 'profile')} | {'links': list(entry['links'])}


def verify_private_file(path):
    """R3 B1: check, without changing anything, that ``path`` is a regular file (no link, no reparse
    point) that only this user can read: POSIX owner = this user and mode 0600 or tighter; Windows an
    exactly private ACL. Returns the lstat result; raises StateNotPrivate (or OSError)."""
    st = os.lstat(path)
    if _WINDOWS:
        _windows_regular(path)
        if not _windows_created_private(path):
            raise StateNotPrivate('a Sidecar state file is readable by other users or not owned by this user')
        return st
    _check_private_stat(st, directory=False)
    return st


def _load_legacy(path, verified):
    """A profile-local protocol-1 file that passed ``verify_private_file`` (its lstat is ``verified``): only
    its non-secret fields are used. Opened without following links and only if it is still that file."""
    try:
        fd = os.open(path, os.O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_BINARY)
    except OSError:
        return {}
    try:
        if not os.path.samestat(os.fstat(fd), verified):
            return {}
        with os.fdopen(os.dup(fd), 'rb') as stream:
            return json.loads(stream.read(1024 * 1024).decode('utf-8'))
    except (OSError, ValueError):
        return {}
    finally:
        os.close(fd)


LEGACY_IGNORED = 'Sidecar for Chrome ignored an old profile pairing folder that is not private; pair again.'


class PairingStore:
    """pairing.json (version 3)::

        {"version": 3,
         "pairings": [{id, label, k, extensionId, createdAt, profile, links}],
         "legacy":   [{label, extensionId, createdAt, profile}],          # re-pair needed
         "pending":  {<profile>: {code, expiresAt, label, seen}},            # one per profile, 10 minutes; seen = nc list (K2)
         "revoked":  [{id, k, extensionId, revokedAt}]}                     # unpaired/replaced, 30 days

    ``profile`` is the Hermes profile whose pair code created the pairing. ``links`` is the
    broker-authoritative link set (A6): the creator plus profiles whose broker-issued link request
    the panel allowed; the extension's ``links`` frame can only remove from it. ``revoked`` keeps the K of
    an unpaired or replaced pairing for 30 days ONLY so the broker can sign its "pair again" answer: a
    browser whose pairing was revoked then hears "pair again" instead of "this isn't your broker". A
    revoked K never authenticates anything.
    """

    def __init__(self, state_dir, clock=time.time, root=None):
        self.directory = Path(state_dir)
        self.root = Path(root) if root is not None else self.directory.parent
        self.clock = clock
        self.path = self.directory / 'pairing.json'

    @contextmanager
    def locked(self):
        with _LOCAL_LOCK:
            secure_dir(self.directory, self.root)
            path = self.directory / '.pairing.lock'
            if _WINDOWS and os.path.lexists(path):
                _windows_regular(path)   # O_NOFOLLOW is 0 here: refuse a link before os.open could follow (or create) its target
            fd = os.open(path, os.O_RDWR | os.O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_BINARY, 0o600)
            with os.fdopen(fd, 'r+b') as stream:
                if _WINDOWS or not hasattr(os, 'fchmod'):
                    if _WINDOWS:
                        _windows_regular(path, stream.fileno())
                    private_permissions(path)
                else:
                    os.fchmod(stream.fileno(), 0o600)
                    _check_private_stat(os.fstat(stream.fileno()), directory=False)
                if os.fstat(stream.fileno()).st_size == 0:
                    stream.write(b'0')
                    stream.flush()
                stream.seek(0)
                if os.name == 'nt':   # the OS lock follows the real platform (``_WINDOWS`` is the ACL switch)
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    stream.seek(0)
                    if os.name == 'nt':
                        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

    def _load(self, path):
        # Only a missing file counts as empty. Never overwrite damaged or unreadable state.
        try:
            text = read_private(path, self.root)
            return {} if text is None else parse_pairing_state(text)
        except StateNotPrivate:
            raise
        except (OSError, ValueError):
            log.warning(PAIRING_STATE_REFUSED)  # fixed, no content or exception text
            raise PairingStateUnreadable() from None

    def _read(self):
        return _normalize(self._load(self.path))

    def _write(self, value):
        write_private(self.path, json.dumps(value, separators=(',', ':')), self.root)

    def _exists(self):
        try:
            return self.path.exists()
        except OSError:
            return False

    # -- codes ----------------------------------------------------------------------------------
    def create_code(self, profile, label=None):
        """A one-time 12-symbol code ``XXXX-XXXX-XXXX`` (60 bits); it replaces this profile's earlier code."""
        if not valid_profile(profile) or (label is not None and not valid_label(label)):
            raise ValueError('invalid profile or label')
        with self.locked():
            value = self._read()
            now = self.clock()
            value['pending'] = {p: c for p, c in value['pending'].items() if c['expiresAt'] > now and p != profile}
            raw = ''.join(secrets.choice(ALPHABET) for _ in range(12))
            code = raw[:4] + '-' + raw[4:8] + '-' + raw[8:]
            value['pending'][profile] = {'code': code, 'expiresAt': now + CODE_SECONDS, 'label': label, 'seen': []}
            self._write(value)
        return code

    def void_pending(self):
        """Coordinator decision (R4 follow-up): drop every pending code; the broker calls this when it starts.

        A code issued before a broker start can never pair afterwards: a request captured while the broker was
        down (by a program that held its port) has nothing to pair with, and the user runs /sidecar-chrome pair
        again. Returns how many codes were dropped; writes nothing when there were none."""
        if not self._exists():
            return 0
        with self.locked():
            value = self._read()
            count = len(value['pending'])
            if count:
                value['pending'] = {}
                self._write(value)
        return count

    def pending_profiles(self):
        """Profiles with a live pending code (tests and status; never the codes)."""
        if not self._exists():
            return []
        with self.locked():
            now = self.clock()
            return sorted(p for p, c in self._read()['pending'].items() if c['expiresAt'] > now)

    def pair(self, extension_id, nc, mac, label=None, chrome_profile=None, *, port):
        """Protocol-3.3 pairing (docs/SECURITY-DECISIONS-R4.md K2). Returns
        ``{"pairing", "profile", "label", "ns", "proof"}`` (no token) or None; raises PairProtocolOutdated for a
        protocol-3.1 or 3.2 request made with a live code.

        The request names no code: every live pending code (at most one per profile) is tried with
        ``PK = PBKDF2-HMAC-SHA256(code, "sidecar-chrome/pair|"+extensionId+"|"+nc, 600000)`` and
        ``mac = HMAC(PK, "pair|"+extensionId+"|"+nc+"|"+port+"|"+sha256hex(label)+"|"+sha256hex(chromeProfile))``
        where ``port`` is the port this broker listens on (a request forwarded from another port fails) and
        an absent label/chromeProfile is hashed as "". The broker answers with its nonce ``ns`` and
        ``proof = HMAC(PK, "pair-ok|"+nc+"|"+ns+"|"+port+"|"+pairing+"|"+sha256hex(profile)+"|"+sha256hex(label))``
        over the profile and label it answers with; both sides derive
        ``T = HMAC(PK, "pair-key|"+nc+"|"+ns+"|"+port+"|"+pairing)`` and K from T; only K is stored and T is
        never sent.

        Single use (K2): before any key is derived, the request's nc is added (under the lock, persisted with
        the code) to the seen list of every live code. A code that had already seen this nc, or whose list
        is full (MAX_SEEN_NC), never pairs with this request; so a request replayed after a 401 or a 426 fails,
        and a code is consumed only by its successful pairing. A broker start voids every pending code
        (void_pending), so nothing made before a restart pairs after it. Constant work: every
        live code is derived (no early exit) and a dummy is derived when there is none or the request is
        malformed. Guessing is limited by the broker's per-origin time limit and the 10-minute expiry.
        """
        port = str(port) if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536 else None
        valid = (port is not None and isinstance(extension_id, str) and bool(EXTENSION_RE.fullmatch(extension_id))
                 and proto3.valid_nonce(nc) and isinstance(mac, str) and bool(proto3.HEX64_RE.fullmatch(mac))
                 and (label is None or valid_label(label))
                 and (chrome_profile is None or valid_chrome_profile(chrome_profile)))
        live = []
        if valid and self._exists():
            with self.locked():
                value = self._read()
                now = self.clock()
                changed = False
                for profile, pending in sorted(value['pending'].items()):
                    if pending['expiresAt'] <= now:
                        continue
                    fresh = nc not in pending['seen'] and len(pending['seen']) < MAX_SEEN_NC
                    if fresh:
                        pending['seen'].append(nc)
                        changed = True
                    live.append((profile, pending['code'], fresh))
                if changed:
                    self._write(value)
        match, outdated = None, False
        bound_label, bound_chrome = (label, chrome_profile) if valid else ('', '')   # constant work, never raises
        for profile, code, fresh in live or [(None, _DUMMY_CODE, False)]:
            pk = proto3.pair_key(code, extension_id if valid else 'a' * 32, nc if valid else 'A' * 43)
            current = proto3.equal(mac, proto3.pair_mac(pk, extension_id, nc, port, bound_label, bound_chrome))
            old = (proto3.equal(mac, proto3.pair32_mac(pk, extension_id, nc, port))
                   | proto3.equal(mac, proto3.pair31_mac(pk, extension_id, nc)))
            if profile is not None and fresh and current and match is None:
                match = (profile, code, pk)
            elif profile is not None and fresh and old:
                outdated = True
        if match is None:
            if outdated:
                raise PairProtocolOutdated()   # no pairing stored; the code stays pending
            return None
        profile, code, pk = match
        with self.locked():
            value = self._read()
            now = self.clock()
            pending = value['pending'].get(profile)
            if (not pending or pending['expiresAt'] <= now or not hmac.compare_digest(pending['code'], code)
                    or nc not in pending['seen']):
                return None   # used or replaced meanwhile
            del value['pending'][profile]
            chosen = next((x for x in (label, pending['label'], chrome_profile) if valid_label(x)), 'Chrome')
            pairing_id = proto3.new_pairing_id()
            ns = proto3.new_nonce()
            k = proto3.derive_k(proto3.pair_token(pk, nc, ns, port, pairing_id))
            self._revoke(value, [p for p in value['pairings'] if p['label'] == chosen], now)
            value['pairings'] = [p for p in value['pairings'] if p['label'] != chosen]
            value['legacy'] = [p for p in value['legacy'] if p['label'] != chosen]
            value['pairings'].append({'id': pairing_id, 'label': chosen, 'k': k.hex(),
                                      'extensionId': extension_id, 'createdAt': now, 'profile': profile,
                                      'links': [profile]})
            self._write(value)
            return {'pairing': pairing_id, 'profile': profile, 'label': chosen, 'ns': ns,
                    'proof': proto3.pair_proof(pk, nc, ns, port, pairing_id, profile, chosen)}

    # -- pairings -------------------------------------------------------------------------------
    def entries(self):
        """Usable pairings without K."""
        if not self._exists():
            return []
        with self.locked():
            return [_public(p) for p in self._read()['pairings']]

    def legacy_entries(self):
        """Protocol-1/2 pairings that need re-pairing."""
        if not self._exists():
            return []
        with self.locked():
            return [dict(p) for p in self._read()['legacy']]

    def get(self, pairing_id):
        """The pairing with this public id, including ``k`` (raw 32 bytes), or None."""
        if not proto3.valid_pairing_id(pairing_id) or not self._exists():
            return None
        with self.locked():
            for entry in self._read()['pairings']:
                if hmac.compare_digest(entry['id'], pairing_id):
                    return _public(entry) | {'k': bytes.fromhex(entry['k'])}
        return None

    @staticmethod
    def _revoke(value, entries, now):
        for entry in entries:
            value['revoked'] = [r for r in value['revoked'] if r['id'] != entry['id']]
            value['revoked'].append({'id': entry['id'], 'k': entry['k'], 'extensionId': entry['extensionId'],
                                     'revokedAt': now})
        value['revoked'] = [r for r in value['revoked'] if r['revokedAt'] > now - REVOKED_SECONDS][-MAX_REVOKED:]

    def revoked(self, pairing_id):
        """``{'k': bytes, 'extensionId'}`` of a pairing revoked within 30 days, or None. Only for signing
        the "pair again" (401 revoked) answer; it never authenticates a request or a socket."""
        if not proto3.valid_pairing_id(pairing_id) or not self._exists():
            return None
        with self.locked():
            now = self.clock()
            for entry in self._read()['revoked']:
                if hmac.compare_digest(entry['id'], pairing_id) and entry['revokedAt'] > now - REVOKED_SECONDS:
                    return {'k': bytes.fromhex(entry['k']), 'extensionId': entry['extensionId']}
        return None

    def extension_ids(self):
        """Extension ids allowed as Origin. Legacy (re-pair needed) and recently revoked ones are included so
        that extension reaches the broker and gets the clear "pair again" answer; they cannot authenticate."""
        if not self._exists():
            return set()
        with self.locked():
            value = self._read()
        now = self.clock()
        return ({p['extensionId'] for p in value['pairings']} | {p['extensionId'] for p in value['legacy']}
                | {r['extensionId'] for r in value['revoked'] if r['revokedAt'] > now - REVOKED_SECONDS})

    def paired(self):
        return bool(self.entries() or self.legacy_entries())

    def unpair(self, label):
        with self.locked():
            value = self._read()
            left = [p for p in value['pairings'] if p['label'] != label]
            legacy = [p for p in value['legacy'] if p['label'] != label]
            if len(left) == len(value['pairings']) and len(legacy) == len(value['legacy']):
                return False
            self._revoke(value, [p for p in value['pairings'] if p['label'] == label], self.clock())
            value['pairings'], value['legacy'] = left, legacy
            self._write(value)
            return True

    def links(self, label):
        for entry in self.entries():
            if entry['label'] == label:
                return set(entry['links'])
        return set()

    def add_link(self, label, profile, pairing_id=None):
        """Broker-issued link request allowed by the panel: the only way a link is added."""
        if not valid_profile(profile):
            return False
        with self.locked():
            value = self._read()
            for entry in value['pairings']:
                if entry['label'] == label and (pairing_id is None or entry['id'] == pairing_id):
                    if profile not in entry['links']:
                        entry['links'] = sorted(set(entry['links']) | {profile})
                        self._write(value)
                    return True
        return False

    def remove_links(self, label, profiles, pairing_id=None):
        """Remove ``profiles`` from the pairing's links (extension ``links`` frame or Hermes-side unlink)."""
        profiles = set(profiles)
        with self.locked():
            value = self._read()
            for entry in value['pairings']:
                if entry['label'] == label and (pairing_id is None or entry['id'] == pairing_id):
                    left = sorted(set(entry['links']) - profiles)
                    if left != entry['links']:
                        entry['links'] = left
                        self._write(value)
                    return True
        return False

    def migrate(self, legacy_dir, profile, legacy_root=None):
        """Move a profile-local protocol-1 pairing into this (root) store as a re-pair-needed entry.

        R3 B1: nothing is read or deleted unless ``legacy_dir`` passes the same privacy checks as the
        current state location, checked from ``legacy_root`` (the Hermes root; default: this store's
        anchor) down, without changing anything, and each of its files does too. Otherwise the folder is
        ignored and left exactly as found (one fixed log line). The legacy pending code and the stale
        profile-local command.key are dropped. True if one moved.
        """
        legacy_dir = Path(legacy_dir)
        legacy = legacy_dir / 'pairing.json'
        try:
            if not os.path.lexists(legacy) or legacy_dir.resolve() == self.directory.resolve():
                return False  # the root's own old format is normalized in place on read
        except OSError:
            return False
        names = ('pairing.json', 'command.key')
        try:
            if secure_dir(legacy_dir, legacy_root if legacy_root is not None else self.root,
                          create=False, tighten=False) is None:
                return False
            verified = {name: verify_private_file(legacy_dir / name) for name in names
                        if os.path.lexists(legacy_dir / name)}
        except (StateNotPrivate, OSError):
            log.warning(LEGACY_IGNORED)
            return False
        if 'pairing.json' not in verified:
            return False
        with self.locked():
            old = _normalize(_load_legacy(legacy, verified['pairing.json']), profile)
            old = old['legacy'] + [{k: p[k] for k in ('label', 'extensionId', 'createdAt', 'profile')} for p in old['pairings']]
            value = self._read()
            labels = {p['label'] for p in value['pairings']} | {p['label'] for p in value['legacy']}
            for entry in old:
                label = entry['label']
                if label in labels:
                    label = (label + ' (' + profile + ')')[:40].strip()
                if label in labels or not valid_label(label):
                    continue
                labels.add(label)
                value['legacy'].append({**entry, 'label': label, 'profile': profile})
            self._write(value)
            for name, st in verified.items():
                try:   # only the very files that were verified
                    if os.path.samestat(os.lstat(legacy_dir / name), st):
                        remove_file(legacy_dir / name)
                except OSError:
                    pass
        return bool(old)


# --- per-profile folders: the profile-name record (R4 K1) -------------------------------------------

def _create_private_exclusive(path, data, root):
    """Create ``path`` holding ``data`` only if it does not exist yet (else FileExistsError), atomically: the
    text is written privately under a temporary name and then hard-linked into place."""
    path = Path(path)
    secure_dir(path.parent, root)
    temporary = path.parent / ('.' + path.name + '.' + secrets.token_hex(8) + '.tmp')
    if _WINDOWS:
        fd = _windows_create_private(temporary)
    else:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_BINARY, 0o600)
    try:
        try:
            if not _WINDOWS:
                os.fchmod(fd, 0o600)
            _verify_file(temporary, fd)
            view = memoryview(data.encode('utf-8'))
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(temporary, path)   # FileExistsError when another process created it first
        _verify_file(path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def check_profile_dir(directory, root, profile):
    """R4 K1, before anything else in a profile folder is read: its private ``profile-name`` record must hold
    exactly ``profile``. Missing, unreadable, not private, a link, or another name (case included): one fixed
    log line and ProfileDirMismatch; nothing else in the folder is opened. May tighten directory permissions while checking."""
    try:
        text = read_private(Path(directory) / PROFILE_RECORD, root)
    except (StateNotPrivate, OSError, ValueError):
        text = None
    if text is None or not hmac.compare_digest(text.encode('utf-8'), profile.encode('utf-8')):
        log.warning(PROFILE_DIR_REFUSED)
        raise ProfileDirMismatch()


def claim_profile_dir(directory, root, profile):
    """R4 K1, before anything is written in a profile folder: create its private ``profile-name`` record
    holding exactly ``profile`` when there is none (exclusively, so two names cannot both claim one folder),
    otherwise check it like ``check_profile_dir``."""
    if not valid_profile(profile):
        raise ValueError('invalid profile')
    directory = Path(directory)
    secure_dir(directory, root)
    if not os.path.lexists(directory / PROFILE_RECORD):
        try:
            _create_private_exclusive(directory / PROFILE_RECORD, profile, root)
            return
        except FileExistsError:
            pass
    check_profile_dir(directory, root, profile)


# --- per-profile command keys (A5) --------------------------------------------------------------

def command_key_path(profile_state_dir, profile):
    return Path(profile_state_dir) / ('command-' + profile + '.key')


def write_command_key(profile_state_dir, root, profile, port):
    """Create a fresh command key for ``profile`` (its own folder) and return it. R4 K1: only in a folder
    whose profile-name record is this profile (created on first use); otherwise ProfileDirMismatch and
    nothing is written."""
    if not valid_profile(profile):
        raise ValueError('invalid profile')
    claim_profile_dir(profile_state_dir, root, profile)
    key = secrets.token_urlsafe(32)
    write_private(command_key_path(profile_state_dir, profile),
                  json.dumps({'key': key, 'port': int(port), 'profile': profile}, separators=(',', ':')), root)
    return key


def read_command_key(profile_state_dir, root, profile):
    """``(key, port)`` from this profile's command key file, or ``(None, None)``. R4 K1: the key file is
    opened only after the folder's profile-name record showed it is this profile's folder."""
    if not valid_profile(profile):
        return None, None
    path = command_key_path(profile_state_dir, profile)
    try:
        if not os.path.lexists(path) and not os.path.lexists(Path(profile_state_dir) / PROFILE_RECORD):
            return None, None   # nothing there (yet, or any more): not running
        check_profile_dir(profile_state_dir, root, profile)
    except (StateNotPrivate, OSError):
        return None, None
    try:
        text = read_private(path, root)
        value = json.loads(text) if text else None
    except (ValueError, StateNotPrivate, OSError):
        return None, None
    if (not isinstance(value, dict) or value.get('profile') != profile or not isinstance(value.get('key'), str)
            or len(value['key']) < 32 or isinstance(value.get('port'), bool) or not isinstance(value.get('port'), int)
            or not 1 <= value['port'] <= 65535):
        return None, None
    return value['key'], value['port']


def drop_command_key(profile_state_dir, root, profile, key):
    """Remove the profile's key file if it still holds ``key`` (a newer broker's key is left alone)."""
    current, _ = read_command_key(profile_state_dir, root, profile)
    if key and current and hmac.compare_digest(current.encode(), key.encode()):
        remove_file(command_key_path(profile_state_dir, profile))
