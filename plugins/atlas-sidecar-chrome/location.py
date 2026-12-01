# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Where Sidecar keeps its secret state, a read-only check of that place (doctor), and the Windows move.

macOS / Linux: unchanged. ``pairing.json`` in ``<Hermes root>/sidecar-chrome/``, each profile's
command key and screenshots in ``<profile home>/sidecar-chrome/``; the privacy checks start at the
Hermes root.

Windows (I3): other programs often widen the ACL of the Hermes home (for example a sandbox group with
Modify), and R2 F1 then refuses to keep secrets there. Sidecar's state therefore lives in a dedicated
per-user folder that only it writes::

    %LOCALAPPDATA%\\Atlas Omnia\\Sidecar for Chrome\\<root id>\\pairing.json
    %LOCALAPPDATA%\\Atlas Omnia\\Sidecar for Chrome\\<root id>\\profiles\\<profile slug>\\command-<profile>.key
    %LOCALAPPDATA%\\Atlas Omnia\\Sidecar for Chrome\\<root id>\\profiles\\<profile slug>\\screenshots\\

``<root id>`` (R3 B3) = the first 16 hex digits of SHA-256 over the Hermes root FOLDER's identity: its
canonical final path (GetFinalPathNameByHandleW, lower-cased, without the extended-length prefix), its
volume serial number and its file id (GetFileInformationByHandle). Every spelling of one folder (case,
8.3 short names, junctions, ``subst`` drives, extended-length paths) gives one id; distinct folders
are separated subject to the truncated hash's collision limit. ``<profile slug>`` (R4 K1) = a readable
form of the profile name plus ``-`` and the full 64-hex SHA-256 of the exact name, separating names
subject to SHA-256 collision resistance, also where the file system ignores case; each profile folder holds a private ``profile-name`` record with the exact name and
is refused (nothing read or written) when the record is missing or names another profile.
The privacy checks start at %LOCALAPPDATA% (the anchor): it and the two Atlas Omnia
folders must not let another principal add or change entries (reading is acceptable); the folders
from ``<root id>`` down and every secret file allow nobody but the user, SYSTEM and Administrators.
Missing folders are created with the private descriptor at creation (pairing.secure_dir).

Everything here except ``adopt_old_state`` and ``adopt_old_profile_dir`` only reads: ``inspect`` /
``doctor_report`` never create, open for writing, re-permission or delete anything.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import logging
import ntpath
import os
from pathlib import Path
import posixpath
import re
import stat

from . import pairing as _pairing
from .pairing import (StateNotPrivate, WINDOWS_SHARED_PARTS, acl_is_private, acl_tightenable,
                      directory_acl_problem, windows_shared_prefix)

log = logging.getLogger(__name__)
STATE_NAME = 'sidecar-chrome'
_SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
_RESERVED = frozenset({'con', 'prn', 'aux', 'nul'} | {f'com{i}' for i in range(10)} | {f'lpt{i}' for i in range(10)})
_FOLDERID_LOCAL_APPDATA = '{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}'
_SCREENSHOT_NAME = re.compile(r'^[0-9a-f]{32}\.png$')   # the names __init__._screenshot gives
OLD_PROFILE_IGNORED = 'Sidecar for Chrome ignored an old profile folder that is not private.'
OLD_PROFILE_AMBIGUOUS = ('Sidecar for Chrome ignored an old profile folder that may belong to another profile name; '
                         'it was left as found.')
OLD_STATE_KEPT = ('Sidecar for Chrome did not use its old pairing file in the Hermes home: the per-user state folder '
                  'already has pairings. The old file stays and still holds pairing keys; delete it.')


@dataclass(frozen=True)
class StateLocation:
    """Every path Sidecar's state uses for one profile. ``anchor`` is the existing folder the privacy
    checks start at (pairing.secure_dir's ``root``): the Hermes root on POSIX, %LOCALAPPDATA% on Windows."""
    platform: str              # 'windows' | 'posix'
    hermes_root: Path
    home: Path
    profile: str
    anchor: Path
    base: Path                 # this Hermes root's Sidecar state folder
    pairing_dir: Path          # pairing.json + .pairing.lock
    key_dir: Path              # command-<profile>.key
    screenshots_dir: Path
    root_id: str | None = None
    old_pairing_dir: Path | None = None   # Windows: the pre-I3 location inside the Hermes root
    old_key_dir: Path | None = None

    @property
    def pairing_file(self):
        return self.pairing_dir / 'pairing.json'

    @property
    def key_file(self):
        return self.key_dir / ('command-' + self.profile + '.key')


_FILE_READ_ATTRIBUTES = 0x80
_FILE_SHARE_ALL = 0x7                    # read | write | delete
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000  # needed to open a directory handle; reparse points are followed
_FINAL_PATH_CHARS = 32768


def windows_folder_identity(path, kernel32=None):
    """R3 B3: ``(canonical final path, volume serial, file id)`` of an existing folder, through a handle
    opened for attributes only (nothing is changed): CreateFileW, GetFinalPathNameByHandleW (normalized,
    DOS volume name) and GetFileInformationByHandle. ``kernel32`` is injectable for tests. Raises OSError."""
    import ctypes
    from ctypes import wintypes

    class ByHandleFileInformation(ctypes.Structure):
        _fields_ = [('dwFileAttributes', wintypes.DWORD), ('ftCreationTime', wintypes.FILETIME),
                    ('ftLastAccessTime', wintypes.FILETIME), ('ftLastWriteTime', wintypes.FILETIME),
                    ('dwVolumeSerialNumber', wintypes.DWORD), ('nFileSizeHigh', wintypes.DWORD),
                    ('nFileSizeLow', wintypes.DWORD), ('nNumberOfLinks', wintypes.DWORD),
                    ('nFileIndexHigh', wintypes.DWORD), ('nFileIndexLow', wintypes.DWORD)]

    if kernel32 is None:
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
        kernel32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(ByHandleFileInformation)]
        kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateFileW(os.fspath(path), _FILE_READ_ATTRIBUTES, _FILE_SHARE_ALL, None, _OPEN_EXISTING,
                                  _FILE_FLAG_BACKUP_SEMANTICS, None)
    if handle is None or handle in (0, -1, ctypes.c_void_p(-1).value):
        raise OSError('the Hermes home could not be opened to identify it')
    try:
        buffer = ctypes.create_unicode_buffer(_FINAL_PATH_CHARS)
        size = kernel32.GetFinalPathNameByHandleW(handle, buffer, _FINAL_PATH_CHARS, 0)
        if not 0 < size < _FINAL_PATH_CHARS:
            raise OSError('the final path of the Hermes home could not be read')
        info = ByHandleFileInformation()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.pointer(info)):
            raise OSError('the file id of the Hermes home could not be read')
        return buffer.value, int(info.dwVolumeSerialNumber), (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
    finally:
        kernel32.CloseHandle(handle)


def _canonical_final_path(text):
    r"""Drop the extended-length prefix (``\\?\C:\x`` -> ``C:\x``, ``\\?\UNC\srv\share`` -> ``\\srv\share``)
    and lower-case (Windows names ignore case)."""
    if text[:8].upper() == '\\\\?\\UNC\\':
        text = '\\\\' + text[8:]
    elif text[:4] == '\\\\?\\':
        text = text[4:]
    return ntpath.normcase(text)


def root_id(hermes_root, windows=None, identify=None):
    """First 16 hex of SHA-256 over the Hermes root folder's identity (R3 B3).

    Windows: ``"win|" + canonical final path + "|" + volume serial (8 hex) + "|" + file id (16 hex)`` from
    ``windows_folder_identity`` (or ``identify``, for tests). A Windows-mode run on another OS (tests
    without ``identify``) uses the normalized path text with serial and file id 0.
    POSIX: ``"posix|" + realpath + "|" + st_dev + "|" + st_ino``. Raises OSError if the folder cannot be read.
    """
    windows = _pairing._WINDOWS if windows is None else windows
    text = os.fspath(hermes_root)
    if windows:
        if identify is None and os.name == 'nt':
            identify = windows_folder_identity
        if identify is not None:
            final, serial, file_id = identify(text)
        else:
            final, serial, file_id = ntpath.normpath(text), 0, 0
        material = 'win|%s|%08x|%016x' % (_canonical_final_path(final), serial, file_id)
    else:
        st = os.stat(text)
        material = 'posix|%s|%d|%d' % (posixpath.normpath(os.path.realpath(text)), st.st_dev, st.st_ino)
    return hashlib.sha256(material.encode('utf-8')).hexdigest()[:16]


_SLUG_READABLE = 16   # R4 K1: readable part (<= 40 by decision; 16 keeps screenshot paths well under MAX_PATH)
_OLD_SLUG_READABLE = 40


def profile_slug(profile):
    """R4 K1: a full-hash, Windows-safe folder name for ``profile``: a readable form (lower case,
    anything but ``a-z0-9_-`` as ``_``, at most 16 characters) + ``-`` + the FULL 64-hex SHA-256 of the exact
    name. Names differing only in case or punctuation, or sharing a long prefix (R4-01), get different
    folders, also where the file system ignores case; a reserved device name never stands alone. Each
    folder also holds a private ``profile-name`` record (pairing.claim_profile_dir) checked before use."""
    if not _pairing.valid_profile(profile):
        raise ValueError('invalid profile')
    cleaned = re.sub(r'[^a-z0-9_-]', '_', profile.lower())[:_SLUG_READABLE]
    return cleaned + '-' + hashlib.sha256(profile.encode('utf-8')).hexdigest()


def round3_profile_slug(profile):
    """The round-3 folder name (8 hex digits, not collision-free: R4-01). Only used to find old folders."""
    if not _pairing.valid_profile(profile):
        raise ValueError('invalid profile')
    cleaned = re.sub(r'[^a-z0-9_-]', '_', profile.lower())[:_OLD_SLUG_READABLE]
    return cleaned + '-' + hashlib.sha256(profile.encode('utf-8')).hexdigest()[:8]


def legacy_profile_slug(profile):
    """The pre-R3 slug (the name itself when already lower-case ``a-z0-9_-``, else the round-3 form; not
    injective). Only used to find a profile's old folder for ``adopt_old_profile_dir``."""
    if not _pairing.valid_profile(profile):
        raise ValueError('invalid profile')
    if _SLUG_RE.fullmatch(profile) and profile not in _RESERVED:
        return profile
    return round3_profile_slug(profile)


def _known_local_appdata():
    """SHGetKnownFolderPath(FOLDERID_LocalAppData), or None."""
    try:
        import ctypes
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [('Data1', wintypes.DWORD), ('Data2', wintypes.WORD), ('Data3', wintypes.WORD),
                        ('Data4', ctypes.c_ubyte * 8)]
        guid = GUID()
        if ctypes.oledll.ole32.CLSIDFromString(_FOLDERID_LOCAL_APPDATA, ctypes.byref(guid)) != 0:
            return None
        path = ctypes.c_wchar_p()
        if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path)) != 0:
            return None
        try:
            return path.value
        finally:
            ctypes.windll.ole32.CoTaskMemFree(path)
    except Exception:
        return None


def local_appdata(environ=None):
    """The user's %LOCALAPPDATA%: the environment value when it is an absolute path, else the known folder,
    else ``~\\AppData\\Local``."""
    environ = os.environ if environ is None else environ
    value = environ.get('LOCALAPPDATA') or ''
    if value and (ntpath.isabs(value) if os.name == 'nt' else os.path.isabs(value)):
        return Path(value)
    known = _known_local_appdata() if os.name == 'nt' else None
    return Path(known) if known else Path(os.path.expanduser('~')) / 'AppData' / 'Local'


def state_location(home, hermes_root, profile, windows=None, local_appdata_dir=None):
    """The one place that decides where Sidecar's state lives (see the module docstring)."""
    windows = _pairing._WINDOWS if windows is None else windows
    home, hermes_root = Path(home), Path(hermes_root)
    if not windows:
        key_dir = home / STATE_NAME
        return StateLocation('posix', hermes_root, home, profile, anchor=hermes_root, base=hermes_root / STATE_NAME,
                             pairing_dir=hermes_root / STATE_NAME, key_dir=key_dir,
                             screenshots_dir=key_dir / 'screenshots')
    anchor = Path(local_appdata_dir) if local_appdata_dir is not None else local_appdata()
    identity = root_id(hermes_root, True)
    base = anchor.joinpath(*WINDOWS_SHARED_PARTS, identity)
    key_dir = base / 'profiles' / profile_slug(profile)
    return StateLocation('windows', hermes_root, home, profile, anchor=anchor, base=base, pairing_dir=base,
                         key_dir=key_dir, screenshots_dir=key_dir / 'screenshots', root_id=identity,
                         old_pairing_dir=hermes_root / STATE_NAME, old_key_dir=home / STATE_NAME)


# --- read-only inspection (doctor) ------------------------------------------------------------------

@dataclass
class Check:
    name: str
    path: str
    ok: bool
    detail: str

    def as_dict(self):
        return {'check': self.name, 'path': self.path, 'ok': self.ok, 'detail': self.detail}


def _lstat(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return False


def _is_link(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & 0x400)


def _security():
    try:
        return _pairing._windows_security(), None
    except Exception:
        return None, 'Windows security functions are unavailable'


def _read_sddl(security, path):
    try:
        return security.read(path)
    except Exception:
        return None


def _windows_dirs(security, anchor, target, checks, seen, label_anchor):
    """Owner/ACL of every folder from ``anchor`` down to ``target`` (the rules of pairing.secure_dir)."""
    anchor, target = Path(anchor), Path(target)
    try:
        parts = target.relative_to(anchor).parts
    except ValueError:
        checks.append(Check('location', str(target), False, 'the state folder is not below ' + str(anchor)))
        return False
    shared = windows_shared_prefix(parts)
    if seen.get(str(anchor)) == 'bad':
        return False
    if str(anchor) not in seen:
        try:
            st = os.stat(anchor)
            problem = None if stat.S_ISDIR(st.st_mode) else 'it is not a folder'
        except OSError:
            problem = 'it does not exist or cannot be read'
        if problem is None:
            problem = directory_acl_problem(_read_sddl(security, anchor), security.sid)
        checks.append(Check(label_anchor, str(anchor), problem is None,
                            'others may read it; nobody else can add or change entries' if problem is None else problem))
        seen[str(anchor)] = 'present' if problem is None else 'bad'
        if problem is not None:
            return False
    current, ok = anchor, True
    for index, part in enumerate(parts):
        current = current / part
        if str(current) in seen:
            if seen[str(current)] == 'missing':
                return ok   # already reported; everything below is missing too
            continue
        state_dir = not shared or index >= shared
        kind = 'state folder' if state_dir else 'Atlas Omnia folder'
        st = _lstat(current)
        seen[str(current)] = 'missing' if st is None else 'present'
        if st is None:
            checks.append(Check(kind, str(current), True, 'missing: Sidecar creates it with a private ACL on first use'))
            return ok   # everything below is missing too
        if st is False:
            checks.append(Check(kind, str(current), False, 'it cannot be read'))
            return False
        if _is_link(st):
            checks.append(Check(kind, str(current), False, 'it is a link or reparse point'))
            return False
        if not stat.S_ISDIR(st.st_mode):
            checks.append(Check(kind, str(current), False, 'it is not a folder'))
            return False
        sddl = _read_sddl(security, current)
        problem = directory_acl_problem(sddl, security.sid)
        if problem is not None:
            checks.append(Check(kind, str(current), False, problem))
            ok = False
            continue
        if state_dir and not acl_is_private(sddl, security.sid, True):
            detail = 'private enough; extra read-only entries are removed on first use'
        else:
            detail = 'private' if state_dir else 'others may read it; nobody else can add or change entries'
        checks.append(Check(kind, str(current), True, detail))
    return ok


def _windows_file(security, path, checks, name):
    st = _lstat(path)
    if st is None:
        return
    if st is False or _is_link(st) or not stat.S_ISREG(st.st_mode):
        checks.append(Check(name, str(path), False, 'it is a link, reparse point or not a regular file'))
        return
    sddl = _read_sddl(security, path)
    if acl_is_private(sddl, security.sid, False):
        checks.append(Check(name, str(path), True, 'private'))
    elif acl_tightenable(sddl, security.sid):
        checks.append(Check(name, str(path), True, 'only you, SYSTEM and Administrators; normalized on next use'))
    else:
        checks.append(Check(name, str(path), False, 'readable by other users or not owned by this user'))


def _posix_dirs(anchor, target, checks, seen, label_anchor):
    anchor, target = Path(anchor), Path(target)
    euid = os.geteuid() if hasattr(os, 'geteuid') else None
    try:
        parts = target.relative_to(anchor).parts
    except ValueError:
        checks.append(Check('location', str(target), False, 'the state folder is not below ' + str(anchor)))
        return False
    if seen.get(str(anchor)) == 'bad':
        return False
    if str(anchor) not in seen:
        problem = None
        try:
            st = os.stat(anchor)
            if not stat.S_ISDIR(st.st_mode):
                problem = 'it is not a directory'
            elif st.st_uid != euid:
                problem = 'it is not owned by this user'
            elif st.st_mode & 0o022:
                problem = 'it is writable by other users'
            else:
                _pairing._check_volume(anchor)
        except StateNotPrivate as exc:
            problem = exc.reason
        except OSError:
            problem = 'it does not exist or cannot be read'
        checks.append(Check(label_anchor, str(anchor), problem is None, 'owned by you, not writable by others'
                            if problem is None else problem))
        seen[str(anchor)] = 'present' if problem is None else 'bad'
        if problem is not None:
            return False
    current = anchor
    for index, part in enumerate(parts):
        current = current / part
        if str(current) in seen:
            if seen[str(current)] == 'missing':
                return True
            continue
        last = index == len(parts) - 1
        st = _lstat(current)
        seen[str(current)] = 'missing' if st is None else 'present'
        if st is None:
            checks.append(Check('state folder', str(current), True, 'missing: created 0700 on first use'))
            return True
        problem = None
        if st is False:
            problem = 'it cannot be read'
        elif stat.S_ISLNK(st.st_mode):
            problem = 'it is a symbolic link'
        elif not stat.S_ISDIR(st.st_mode):
            problem = 'it is not a directory'
        elif st.st_uid != euid:
            problem = 'it is not owned by this user'
        elif not last and st.st_mode & 0o022:
            problem = 'it is writable by other users'
        detail = problem or ('private' if not st.st_mode & 0o077 else
                             'group/other bits are removed on first use' if last else 'not writable by others')
        checks.append(Check('state folder', str(current), problem is None, detail))
        if problem is not None:
            return False
    return True


def _posix_file(path, checks, name):
    st = _lstat(path)
    if st is None:
        return
    euid = os.geteuid() if hasattr(os, 'geteuid') else None
    if st is False or stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        checks.append(Check(name, str(path), False, 'it is a symbolic link or not a regular file'))
    elif st.st_uid != euid:
        checks.append(Check(name, str(path), False, 'it is not owned by this user'))
    elif st.st_mode & 0o077:
        checks.append(Check(name, str(path), False, 'it is readable or writable by other users'))
    else:
        checks.append(Check(name, str(path), True, 'private (0600)'))


def _old_state_problem(security, location):
    """Windows: None when the pre-I3 pairing.json (inside the Hermes root) is private and may be moved,
    else why not. Only reads."""
    old = location.old_pairing_dir / 'pairing.json'
    checks, seen = [], {}
    _windows_dirs(security, location.hermes_root, location.old_pairing_dir, checks, seen, 'Hermes root')
    _windows_file(security, old, checks, 'old pairing file')
    bad = [c for c in checks if not c.ok]
    if bad:
        return bad[0].name + ': ' + bad[0].detail
    return None


def inspect(location):
    """Read-only checks of ``location``: a list of Check. Never creates, writes, re-permissions or deletes."""
    checks, seen = [], {}
    if location.platform == 'windows':
        security, error = _security()
        if security is None:
            return [Check('windows security', '', False, error)]
        label = 'local application data folder'
        for target in (location.pairing_dir, location.key_dir, location.screenshots_dir):
            _windows_dirs(security, location.anchor, target, checks, seen, label)
        _windows_file(security, location.pairing_file, checks, 'pairing file')
        _windows_file(security, location.pairing_dir / '.pairing.lock', checks, 'pairing lock file')
        _windows_file(security, location.key_file, checks, 'command key file')
    else:
        for target in (location.pairing_dir, location.key_dir, location.screenshots_dir):
            _posix_dirs(location.anchor, target, checks, seen, 'Hermes root')
        _posix_file(location.pairing_file, checks, 'pairing file')
        _posix_file(location.pairing_dir / '.pairing.lock', checks, 'pairing lock file')
        _posix_file(location.key_file, checks, 'command key file')
    return checks


def old_state(location):
    """Windows only: ``None`` (no old state), ``'importable'`` (private; imported at the next gateway start),
    ``'kept'`` (private, but the new location already has state, so it is not used and stays) or
    ``'ignored: <reason>'``. Only reads."""
    if location.old_pairing_dir is None:
        return None
    old = location.old_pairing_dir / 'pairing.json'
    if _lstat(old) is None:
        return None
    security, error = _security()
    if security is None:
        return 'ignored: ' + error
    problem = _old_state_problem(security, location)
    if problem:
        return 'ignored: ' + problem
    return 'kept' if _lstat(location.pairing_file) is not None else 'importable'


def doctor_report(location):
    """Everything ``/sidecar-chrome doctor`` shows, as a JSON-ready dict. Only reads."""
    checks = inspect(location)
    # Only inspect contents after privacy passed. Unlike read_private, this path
    # never tightens directory permissions. No secret bytes appear in the report.
    if all(c.ok for c in checks) and _lstat(location.pairing_file) is not None:
        try:
            fd = os.open(location.pairing_file, os.O_RDONLY | _pairing.O_NOFOLLOW | _pairing.O_BINARY)
            with os.fdopen(fd, 'rb') as stream:
                data = stream.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise ValueError('too large')
            _pairing.parse_pairing_state(data.decode('utf-8'))
            checks.append(Check('pairing file contents', str(location.pairing_file), True, 'valid JSON object'))
        except (OSError, ValueError):
            _pairing.log.warning(_pairing.PAIRING_STATE_REFUSED)
            checks.append(Check('pairing file contents', str(location.pairing_file), False,
                                str(_pairing.PairingStateUnreadable())))
    # Privacy/ACL refusal can prevent even opening the pairing file (e.g. a Windows
    # FILE_READ_DATA deny). Do not read it or alter its ACL; still name the fixed
    # fail-closed recovery diagnostic instead of suggesting it is exposed.
    elif any(c.name == 'pairing file' and not c.ok for c in checks):
        _pairing.log.warning(_pairing.PAIRING_STATE_REFUSED)
        checks.append(Check('pairing file contents', str(location.pairing_file), False,
                            str(_pairing.PairingStateUnreadable())))
    report = {'platform': location.platform, 'profile': location.profile, 'hermesRoot': str(location.hermes_root),
              'rootId': location.root_id, 'anchor': str(location.anchor), 'stateFolder': str(location.base),
              'pairingFile': str(location.pairing_file), 'commandKeyFile': str(location.key_file),
              'screenshots': str(location.screenshots_dir), 'checks': [c.as_dict() for c in checks],
              'ok': bool(checks) and all(c.ok for c in checks)}
    previous = old_state(location)
    if previous is not None:
        report['oldState'] = {'path': str(location.old_pairing_dir / 'pairing.json'), 'status': previous}
    return report


def doctor_text(report):
    lines = ['Sidecar for Chrome state check (profile ' + report['profile'] + ', read-only: nothing was changed)',
             'Hermes root: ' + report['hermesRoot'],
             'Broker host: only the messaging gateway process (hermes gateway run, including multiplex mode).',
             'A Desktop/dashboard or other non-gateway holder of the broker port is a misconfiguration; '
             'the gateway never forwards calls to that holder.']
    if report['platform'] == 'windows':
        lines.append('State folder: ' + report['stateFolder'] + ' (root id ' + str(report['rootId']) + ')')
    else:
        lines.append('Pairing file: ' + report['pairingFile'])
    lines.append('Command key: ' + report['commandKeyFile'])
    for check in report['checks']:
        lines.append(('PASS ' if check['ok'] else 'FAIL ') + check['check'] + ': ' + check['path'] + ' - ' + check['detail'])
    old = report.get('oldState')
    if old:
        # R4 K3 (R3-09): say what the gateway really does with the old file; it is never silently relied on.
        if old['status'] == 'importable':
            lines.append('Old state ' + old['path'] + ': private. On its next start the gateway copies these pairings '
                         'into the state folder above and then deletes the old file.')
        elif old['status'] == 'kept':
            lines.append('Old state ' + old['path'] + ' is not used: the state folder above already has pairings. '
                         'The old file stays where it is and still holds pairing keys; delete it.')
        else:
            lines.append('Old state ' + old['path'] + ' is not used (' + old['status'][len('ignored: '):]
                         + '). It stays where it is and may still hold pairing keys: delete it. Pair again.')
    if report['ok']:
        lines.append('Result: every check passed. Sidecar can keep its keys here.')
    else:
        lines.append('Result: Sidecar will not store keys here until the failed checks pass. It never changes '
                     'permissions of folders it does not own: if another program or an administrator gave other '
                     'accounts write access there, ask them; if a Sidecar state folder itself is affected, delete it '
                     '(it holds only Sidecar keys) and pair again.')
    return '\n'.join(lines)


# --- Windows move from the Hermes root (I3) -----------------------------------------------------------

def _read_old(path):
    """Text of a verified, regular old pairing.json (no link), read without changing anything."""
    _pairing._windows_regular(path)
    fd = os.open(path, os.O_RDONLY | _pairing.O_BINARY)
    try:
        _pairing._windows_regular(path, fd)
        chunks, size = [], 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            chunks.append(part)
            size += len(part)
            if size > 4 * 1024 * 1024:
                raise ValueError('state file too large')
        return b''.join(chunks).decode('utf-8')
    finally:
        os.close(fd)


def adopt_old_state(location, store):
    """Windows, gateway start: import a PRIVATE pre-I3 ``<Hermes root>\\sidecar-chrome\\pairing.json`` into the
    new location once (pairings keep working, nobody pairs again), then delete the old file. An old file
    that is not private is ignored (its keys may have been readable by others: pair again) and left where
    it is. If the new location already holds state, the old file is not used and stays (it still holds
    keys: a fixed log line says to delete it). Returns 'none' | 'imported' | 'kept' | 'ignored'."""
    if location.platform != 'windows' or location.old_pairing_dir is None:
        return 'none'
    old = location.old_pairing_dir / 'pairing.json'
    if _lstat(old) is None:
        return 'none'
    status = old_state(location)
    if status not in ('importable', 'kept'):
        log.warning('Sidecar for Chrome ignored its old state in the Hermes home (%s); pair again.', status[9:])
        return 'ignored'
    with store.locked():
        if store._exists():
            log.warning(OLD_STATE_KEPT)
            return 'kept'
        try:
            value = json.loads(_read_old(old))
        except (OSError, ValueError, StateNotPrivate):
            log.warning('Sidecar for Chrome could not read its old state in the Hermes home; pair again.')
            return 'ignored'
        store._write(_pairing._normalize(value))
    for name in ('pairing.json', '.pairing.lock'):
        try:
            _pairing.remove_file(location.old_pairing_dir / name)
        except OSError:
            pass
    log.info('Sidecar for Chrome imported its pairings into the per-user state folder and deleted the old file.')
    return 'imported'


# --- Windows move from old profile folders (R3 B5 / R4 K1, under the B1 rules) ---------------------------

_KEY_FILE = re.compile(r'^command-(.+)\.key$')


def _read_old_record(path):
    """The text of an old folder's private ``profile-name`` record, read without changing anything."""
    verified = _pairing.verify_private_file(path)
    fd = os.open(path, os.O_RDONLY | _pairing.O_NOFOLLOW | _pairing.O_CLOEXEC | _pairing.O_BINARY)
    try:
        if not os.path.samestat(os.fstat(fd), verified):
            raise StateNotPrivate('a Sidecar state file changed while it was checked')
        return os.read(fd, 1024).decode('utf-8')
    finally:
        os.close(fd)


def adopt_old_profile_dir(location):
    """Windows, gateway start: the profile's old folders ``profiles\\<pre-R3 slug>`` and
    ``profiles\\<round-3 slug>`` (neither was collision-free, R4-01) are emptied into the new
    ``profiles\\<slug>`` once: their Sidecar screenshots move, the stale ``command-<profile>.key`` is deleted,
    the emptied folders are removed. R3 B1: nothing is touched unless the old folder, its screenshots folder
    and every file acted on pass the privacy checks first (checked without changing anything). R4 K1: and
    only when the name derivable from the old folder (its ``profile-name`` record and the names of its
    ``command-<name>.key`` files) is exactly this profile; a folder with no derivable name, another name or
    several names is ambiguous. Otherwise everything is left as found and one fixed line is logged. Only
    files Sidecar names are acted on. Returns 'none' | 'moved' | 'ignored'."""
    if location.platform != 'windows':
        return 'none'
    results = []
    for name in dict.fromkeys((legacy_profile_slug(location.profile), round3_profile_slug(location.profile))):
        old = location.base / 'profiles' / name
        if old != location.key_dir and _lstat(old) is not None:
            results.append(_adopt_profile_dir(location, old))
    if 'ignored' in results:
        return 'ignored'
    return 'moved' if 'moved' in results else 'none'


def _adopt_profile_dir(location, old):
    profile = location.profile
    key = old / ('command-' + profile + '.key')
    shots_dir = old / 'screenshots'
    try:
        if _pairing.secure_dir(old, location.anchor, create=False, tighten=False) is None:
            return 'none'
        names = {m.group(1) for m in (_KEY_FILE.fullmatch(e.name) for e in os.scandir(old)) if m}
        if os.path.lexists(old / _pairing.PROFILE_RECORD):
            names.add(_read_old_record(old / _pairing.PROFILE_RECORD))
        stale = _pairing.verify_private_file(key) if os.path.lexists(key) else None
        shots = []
        if os.path.lexists(shots_dir):
            _pairing.secure_dir(shots_dir, location.anchor, create=False, tighten=False)
            for entry in sorted(os.scandir(shots_dir), key=lambda e: e.name):
                if _SCREENSHOT_NAME.fullmatch(entry.name):
                    shots.append((Path(entry.path), _pairing.verify_private_file(entry.path)))
    except (StateNotPrivate, OSError, ValueError):
        log.warning(OLD_PROFILE_IGNORED)
        return 'ignored'
    if names != {profile}:   # exact, case included: names differing only in case are other profiles
        log.warning(OLD_PROFILE_AMBIGUOUS)
        return 'ignored'
    if shots:
        try:   # the new folder must be (or become) this profile's own before anything lands in it
            _pairing.claim_profile_dir(location.key_dir, location.anchor, profile)
            _pairing.secure_dir(location.screenshots_dir, location.anchor)
        except (StateNotPrivate, OSError):
            return 'ignored'
        for path, st in shots:
            try:
                if os.path.samestat(os.lstat(path), st) and _lstat(location.screenshots_dir / path.name) is None:
                    os.replace(path, location.screenshots_dir / path.name)
            except OSError:
                pass
    try:
        if stale is not None and os.path.samestat(os.lstat(key), stale):
            _pairing.remove_file(key)
    except OSError:
        pass
    for folder in (shots_dir, old):
        try:
            os.rmdir(folder)   # only when empty: anything Sidecar did not name stays
        except OSError:
            pass
    return 'moved'
