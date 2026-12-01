# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Uploads from a profile's approved folders (0.2.0, docs/safety.md "Unattended uploads").

``chrome_upload_file`` may name a ``filePath`` instead of carrying file bytes. The broker (this
module, inside the Hermes gateway) resolves it; the model, the page and the extension never choose
which file is read. A file is accepted only when:

- the path is absolute, has no ``..`` component, and lies inside one of the profile's ``upload_dirs``
  (plugin setting, absolute folders; the folder's own path is trusted as configured);
- every component below that folder is opened without following symbolic links (POSIX: ``openat``
  with ``O_NOFOLLOW`` from the folder's descriptor, so a component swapped for a link mid-walk is
  refused too), and the file is a regular file with one link (no hard link into another folder);
- it is at most ``MAX_UPLOAD_BYTES`` and both its name and its first bytes say it is an allowed
  image (PNG, JPEG, WebP, GIF) or video (MP4, MOV).

The result names the file only (never the folder) and carries the bytes base64-encoded for the
extension. Refusals carry one fixed reason code, never path text.
"""
from __future__ import annotations

import base64
import errno
import hashlib
import ntpath
import os
import posixpath
import stat
import unicodedata

# The whole command frame to Chrome is at most 16 MiB (ws.py / broker-client.js); base64 adds a third.
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_UPLOAD_DIRS = 16
TYPES = {'.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp',
         '.gif': 'image/gif', '.mp4': 'video/mp4', '.mov': 'video/quicktime', '.pdf': 'application/pdf'}
MIME_TYPES = frozenset(TYPES.values())
REASONS = {
    'no_upload_dirs': 'this Hermes profile has no upload_dirs setting',
    'invalid_path': 'filePath must be an absolute path without ".." components',
    'outside_upload_dirs': "the file is not inside one of this profile's upload_dirs",
    'symlink': 'a symbolic link (or junction) is on the way to the file',
    'not_regular': 'it is not a regular file (a folder, device, FIFO or socket), or it has several hard links',
    'too_large': 'the file is larger than 10 MiB',
    'type_not_allowed': 'only PNG, JPEG, WebP, GIF, MP4, MOV and PDF files are allowed, and the bytes must match the name',
    'unreadable': 'the file could not be read',
    'invalid_name': 'the file name has control, bidirectional or invisible formatting characters',
}
_WINDOWS = os.name == 'nt'


class UploadRefused(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason if reason in REASONS else 'unreadable'


def _pathmod(windows):
    return ntpath if windows else posixpath


def _is_root(path, windows):
    mod = _pathmod(windows)
    drive, rest = mod.splitdrive(path)
    return rest in ('', '/', '\\')


def _norm(path, windows):
    mod = _pathmod(windows)
    return mod.normcase(mod.normpath(path)) if windows else mod.normpath(path)


def _contains(folder, path, windows):
    """True when ``path`` is ``folder`` or lies below it (lexically)."""
    mod = _pathmod(windows)
    folder, path = _norm(folder, windows), _norm(path, windows)
    try:
        return mod.commonpath([folder, path]) == folder
    except ValueError:
        return False


def _spellings(path, windows):
    """The configured spelling and, on this platform, the resolved one (links followed)."""
    out = [path]
    if windows == _WINDOWS:
        try:
            real = os.path.realpath(path)
            if real not in out:
                out.append(real)
        except (OSError, ValueError):
            pass
    return out


def check_upload_dirs(value, windows=None, protected=()):
    """``{'dirs': (...), 'refused': {entry: reason}}`` for the ``upload_dirs`` setting.

    Accepted: absolute folders, normalized, de-duplicated. Refused (R27, review F2): a filesystem or drive
    root, and any folder that is or holds one of ``protected`` (the user's home, the Hermes home and the
    Hermes root), also when reached through a link. A model that can edit the plugin config must not be
    able to turn "approved folders" into the whole home folder or Sidecar's own key files.
    """
    windows = _WINDOWS if windows is None else windows
    mod = _pathmod(windows)
    dirs, refused = [], {}
    if not isinstance(value, (list, tuple)):
        return {'dirs': (), 'refused': {} if value in (None, '') else {'(not a list)': 'not_a_list'}}
    guarded = [p for raw in protected if raw for p in _spellings(mod.normpath(os.fspath(raw)), windows)]
    for index, item in enumerate(value):
        label = item if isinstance(item, str) else f'(entry {index + 1})'
        if index >= MAX_UPLOAD_DIRS:
            refused[label] = 'too_many'
            continue
        if not isinstance(item, str) or not item or '\x00' in item or len(item) > 4096 or not mod.isabs(item):
            refused[label] = 'not_absolute'
            continue
        path = mod.normpath(item)
        if _is_root(path, windows):
            refused[label] = 'root'
            continue
        if any(_contains(spelling, target, windows) for spelling in _spellings(path, windows) for target in guarded):
            refused[label] = 'protected'
            continue
        if path not in dirs:
            dirs.append(path)
    return {'dirs': tuple(dirs), 'refused': refused}


def upload_dirs(value, windows=None, protected=()):
    """The valid entries of the ``upload_dirs`` setting (see check_upload_dirs)."""
    return check_upload_dirs(value, windows, protected)['dirs']


def invalid_upload_dirs(value, windows=None, protected=()):
    """How many configured entries ``upload_dirs`` ignores (for doctor)."""
    if not isinstance(value, (list, tuple)):
        return 0 if value in (None, '') else 1
    return len(value) - len(upload_dirs(value, windows, protected))


def folder_digest(dirs):
    """SHA-256 naming this folder SET (order-free). The extension stores it with "Unattended uploads"; a
    different set announced by the broker turns that switch off (R27, review F2)."""
    text = '\n'.join(sorted(dict.fromkeys(dirs)))
    return hashlib.sha256(('sidecar-chrome/upload-dirs/v1\n' + text).encode('utf-8')).hexdigest()


def valid_name(name):
    """No C0/C1 controls, DEL, line/paragraph separators or format characters (bidi overrides, zero-width
    marks): a name such as ``report<U+202E>gnp.mov`` shows reversed in the decision log and on the page."""
    return bool(name) and not any(unicodedata.category(ch) in ('Cc', 'Cf', 'Zl', 'Zp') for ch in name)


def _parts(path, windows):
    return [p for p in (path.replace('\\', '/') if windows else path).split('/') if p and p != '.']


def _under(path, folder, windows):
    """Components of ``path`` below ``folder`` (lexically), or None."""
    mod = _pathmod(windows)
    norm = (lambda p: mod.normcase(p)) if windows else (lambda p: p)
    try:
        if norm(mod.commonpath([path, folder])) != norm(folder):
            return None
    except ValueError:
        return None
    rest = _parts(mod.relpath(path, folder), windows)
    return rest or None


def sniff(head):
    """The MIME type the first bytes show, or None."""
    if head.startswith(b'%PDF-'):
        return 'application/pdf'
    if head.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png'
    if head.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'
    if head[:6] in (b'GIF87a', b'GIF89a'):
        return 'image/gif'
    if head[:4] == b'RIFF' and head[8:12] == b'WEBP':
        return 'image/webp'
    if head[4:8] == b'ftyp':
        return 'video/quicktime' if head[8:12] == b'qt  ' else 'video/mp4'
    return None


def _matches(declared, sniffed):
    if declared == sniffed:
        return True
    # MP4 and QuickTime share the ISO base media container; a .mov with an mp4 brand (or the
    # reverse) is the same kind of file.
    return {declared, sniffed} <= {'video/mp4', 'video/quicktime'}


def _open_posix(folder, parts):
    flags_dir = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(folder, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_CLOEXEC', 0))
    except OSError:
        raise UploadRefused('outside_upload_dirs') from None
    try:
        for name in parts[:-1]:
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                raise UploadRefused('unreadable') from None
            if stat.S_ISLNK(st.st_mode):
                raise UploadRefused('symlink')
            if not stat.S_ISDIR(st.st_mode):
                raise UploadRefused('not_regular')
            try:
                nxt = os.open(name, flags_dir, dir_fd=fd)
            except OSError as exc:
                raise UploadRefused('symlink' if exc.errno in (errno.ELOOP, errno.ENOTDIR) else 'unreadable') from None
            os.close(fd)
            fd = nxt
        last = parts[-1]
        try:
            st = os.stat(last, dir_fd=fd, follow_symlinks=False)
        except OSError:
            raise UploadRefused('unreadable') from None
        if stat.S_ISLNK(st.st_mode):
            raise UploadRefused('symlink')
        if not stat.S_ISREG(st.st_mode):
            raise UploadRefused('not_regular')   # never opened: a FIFO or device is not touched
        try:
            # O_NONBLOCK: a FIFO swapped in after the check above cannot block the broker.
            return os.open(last, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0)
                           | getattr(os, 'O_NOCTTY', 0) | getattr(os, 'O_CLOEXEC', 0), dir_fd=fd)
        except OSError as exc:
            raise UploadRefused('symlink' if exc.errno == errno.ELOOP else 'unreadable') from None
    finally:
        os.close(fd)


def _reparse(st):
    return bool(getattr(st, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))


def _open_windows(folder, parts):
    """No openat on Windows: refuse links and junctions component by component, then check that the
    opened file is the one inspected (volume serial and file index)."""
    current = folder
    for index, name in enumerate(parts):
        current = os.path.join(current, name)
        try:
            st = os.lstat(current)
        except OSError:
            raise UploadRefused('unreadable') from None
        if stat.S_ISLNK(st.st_mode) or _reparse(st):
            raise UploadRefused('symlink')
        last = index == len(parts) - 1
        if not last and not stat.S_ISDIR(st.st_mode):
            raise UploadRefused('not_regular')
        if last and not stat.S_ISREG(st.st_mode):
            raise UploadRefused('not_regular')
    try:
        fd = os.open(current, os.O_RDONLY | getattr(os, 'O_BINARY', 0))
    except OSError:
        raise UploadRefused('unreadable') from None
    opened = os.fstat(fd)
    if (opened.st_ino, opened.st_dev) != (st.st_ino, st.st_dev):
        os.close(fd)
        raise UploadRefused('symlink')
    return fd


def resolve(file_path, dirs, max_bytes=MAX_UPLOAD_BYTES, windows=None):
    """``{'name', 'size', 'type', 'sha256', 'base64'}`` for an allowed file, else UploadRefused."""
    windows = _WINDOWS if windows is None else windows
    mod = _pathmod(windows)
    if (not isinstance(file_path, str) or not file_path or len(file_path) > 4096 or '\x00' in file_path
            or not mod.isabs(file_path) or '..' in _parts(file_path, windows)):
        raise UploadRefused('invalid_path')
    if not dirs:
        raise UploadRefused('no_upload_dirs')
    path = mod.normpath(file_path)
    found = None
    for folder in dirs:
        for spelling in dict.fromkeys((folder, os.path.realpath(folder))):
            parts = _under(path, spelling, windows)
            if parts:
                found = (spelling, parts)
                break
        if found:
            break
    if not found:
        raise UploadRefused('outside_upload_dirs')
    folder, parts = found
    name = parts[-1]
    if not valid_name(name):
        raise UploadRefused('invalid_name')
    declared = TYPES.get(mod.splitext(name)[1].lower())
    if declared is None:
        raise UploadRefused('type_not_allowed')
    fd = _open_windows(folder, parts) if windows else _open_posix(folder, parts)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise UploadRefused('not_regular')
        if st.st_size > max_bytes:
            raise UploadRefused('too_large')
        chunks, total = [], 0
        while total <= max_bytes:
            try:
                chunk = os.read(fd, min(1024 * 1024, max_bytes + 1 - total))
            except BlockingIOError:
                raise UploadRefused('not_regular') from None
            except OSError:
                raise UploadRefused('unreadable') from None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    data = b''.join(chunks)
    if len(data) > max_bytes:
        raise UploadRefused('too_large')
    sniffed = sniff(data[:16])
    if sniffed is None or not _matches(declared, sniffed):
        raise UploadRefused('type_not_allowed')
    return {'name': name, 'size': len(data), 'type': declared, 'sha256': hashlib.sha256(data).hexdigest(),
            'base64': base64.b64encode(data).decode('ascii')}
