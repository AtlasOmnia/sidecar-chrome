# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""One broker per process, shared by every Hermes profile that loads this plugin.

A multiplexed Hermes gateway imports a directory plugin once per profile, under a different module
name each time (``hermes_plugins.<slug>`` for the first profile, ``...__home_<digest>`` for the
others), and calls ``register(ctx)`` with a per-profile ``ctx``. Module globals are therefore NOT
shared; the hub lives on a stable ``sys.modules`` entry instead. The first profile to attach starts
the broker, later profiles attach to it, and the broker closes when the last profile detaches.
Different plugin copies talk to the hub only through this duck-typed surface, versioned by ``api``.
"""
from __future__ import annotations
import logging
from pathlib import Path
import sys
import threading
import types

from .broker import Broker
from .pairing import PairingStore, StateNotPrivate

HUB_API = 8   # 3: attach(..., extension_ids) and extension_ids() (R2 P3); 4: I3 Windows state location;
              # 5: attach(..., legacy_root) (R3 B1) and protocol-3.2 pairing;
              # 6: protocol-3.3 pairing with seen-nc lists and profile-name records (R4 K1/K2);
              # 7: attach(..., upload_dirs) and upload_dirs(profile) (0.2.0 approved-folder uploads)
              # 8: attach(..., model_routes) and model_routes(profile) (0.4.0 localModelOnly grants)
HOLDER = 'atlas_sidecar_chrome_hub'
log = logging.getLogger(__name__)


def _holder():
    holder = sys.modules.get(HOLDER)
    if holder is None:
        holder = sys.modules.setdefault(HOLDER, types.ModuleType(HOLDER))
    holder.__dict__.setdefault('lock', threading.RLock())
    holder.__dict__.setdefault('hub', None)
    return holder


def current():
    """The live hub of this process, if any (tests and status)."""
    return _holder().hub


class Attachment:
    def __init__(self, profile, chat=None, key_dir=None, extension_ids=(), upload_dirs=(), model_routes=None):
        self.profile, self.chat, self.key_dir = profile, chat, key_dir
        self.model_routes = model_routes if callable(model_routes) else None   # 0.4.0: locality.ProfileRoutes.current
        self.extension_ids = tuple(extension_ids or ())   # this profile's extra_extension_ids setting
        self.upload_dirs = tuple(upload_dirs or ())       # this profile's upload_dirs setting (validated)
        self.key_error = None   # why this profile has no command key (non-gateway tool calls fail)


class Hub:
    api = HUB_API

    def __init__(self, state_dir, port, root=None):
        self.state_dir = Path(state_dir)
        self.port = port
        self.store = PairingStore(self.state_dir, root=root)
        self.broker = None
        self.error = None      # why the broker is not running (state not private, port busy), no paths
        self.closed = False
        self._lock = threading.RLock()
        self._attachments = []

    def attach(self, profile, chat=None, legacy_dir=None, key_dir=None, extension_ids=(), legacy_root=None,
               upload_dirs=(), model_routes=None):
        """``key_dir``: the profile's own ``<home>/sidecar-chrome`` for its command key (A5).
        ``extension_ids``: the profile's ``extra_extension_ids`` setting (R2 P3). ``legacy_root``: the folder
        the privacy checks of ``legacy_dir`` start at (the Hermes root; R3 B1)."""
        with self._lock:
            if self.closed:
                raise RuntimeError('Sidecar hub is closed')
            if legacy_dir is not None:
                try:
                    if self.store.migrate(legacy_dir, profile, legacy_root):
                        log.info('Sidecar for Chrome found a protocol-1 pairing; it must be paired again.')
                except (OSError, StateNotPrivate) as exc:
                    log.warning('Sidecar for Chrome could not migrate a profile pairing (%s).', type(exc).__name__)
            attachment = Attachment(profile, chat, key_dir, extension_ids, upload_dirs, model_routes)
            self._attachments.append(attachment)
            if self.broker is None:
                self._start()
            elif key_dir is not None:
                self._key(attachment)
            return attachment

    def _key(self, attachment):
        try:
            self.broker.add_profile_key(attachment.profile, attachment.key_dir)
            attachment.key_error = None
        except StateNotPrivate as exc:
            attachment.key_error = exc.reason
            log.warning('Sidecar for Chrome wrote no command key for a profile: %s.', exc.reason)
        except (OSError, ValueError) as exc:
            attachment.key_error = type(exc).__name__
            log.warning('Sidecar for Chrome wrote no command key for a profile (%s).', type(exc).__name__)

    def _start(self):
        broker = Broker(self.store, port=self.port, hub=self)
        try:
            broker.start()
        except StateNotPrivate as exc:
            # A9: no broker (and no secrets written) while the state cannot be made private.
            self.error = 'Sidecar state is not private: ' + exc.reason
            log.warning('Sidecar for Chrome broker not started: %s.', exc.reason)
            broker.close()
            return
        except OSError as exc:
            # Tools stay registered and report "not running"; a later attach retries.
            self.error = 'The broker port 127.0.0.1:%s is not available.' % self.port
            log.warning('Sidecar for Chrome broker not started on 127.0.0.1:%s (%s)', self.port, type(exc).__name__)
            broker.close()
            return
        self.broker = broker
        self.error = None
        for attachment in self._attachments:
            if attachment.key_dir is not None:
                self._key(attachment)
        log.info('Sidecar for Chrome broker listening on 127.0.0.1:%s', broker.port)

    def detach(self, attachment):
        """Remove one profile's attachment; True when it was the last (the broker is then closed)."""
        with self._lock:
            if attachment in self._attachments:
                self._attachments.remove(attachment)
            last = not self._attachments
            broker = None
            if self.broker is not None and not any(a.profile == attachment.profile for a in self._attachments):
                self.broker.remove_profile_key(attachment.profile)
            if last:
                broker, self.broker = self.broker, None
                self.closed = True
        try:
            if attachment.chat is not None:
                # Runs keep ownership until confirmed settled; never silently abandon admitted work.
                attachment.chat.close()
        finally:
            if broker:
                broker.close()
        return last

    def profiles(self):
        with self._lock:
            return sorted({a.profile for a in self._attachments})

    def extension_ids(self):
        """Extra extension ids allowed to pair: the union of the attached profiles' settings."""
        with self._lock:
            return {i for a in self._attachments for i in a.extension_ids}

    def upload_dirs(self, profile):
        """The approved upload folders of ``profile`` (its newest attachment), else ()."""
        with self._lock:
            for attachment in reversed(self._attachments):
                if attachment.profile == profile:
                    return attachment.upload_dirs
        return ()

    def model_routes(self, profile):
        """0.4.0: the resolved model routes of ``profile`` (its newest attachment), read now; unknown without one."""
        with self._lock:
            routes = next((a.model_routes for a in reversed(self._attachments) if a.profile == profile), None)
        try:
            return routes() if routes is not None else {'complete': False, 'routes': []}
        except Exception:   # noqa: BLE001 - unknown routes: localModelOnly grants refuse
            return {'complete': False, 'routes': []}

    def chat(self, profile):
        with self._lock:
            for attachment in reversed(self._attachments):
                if attachment.profile == profile and attachment.chat is not None:
                    return attachment.chat
        return None


def attach(state_dir, port, profile, chat=None, legacy_dir=None, key_dir=None, root=None, extension_ids=(),
           legacy_root=None, upload_dirs=(), model_routes=None):
    """Attach ``profile`` to the process hub, creating it (and its broker) first if needed.

    Returns ``(hub, attachment)``, or ``(None, None)`` when an incompatible plugin copy owns the hub.
    """
    holder = _holder()
    with holder.lock:
        hub = holder.hub
        if hub is None or hub.closed:
            hub = holder.__dict__['hub'] = Hub(state_dir, port, root)
        elif getattr(hub, 'api', None) != HUB_API:
            log.warning('Sidecar for Chrome: another plugin version owns this process broker; profile not attached.')
            return None, None
        elif Path(state_dir) != hub.state_dir or port != hub.port:
            log.warning('Sidecar for Chrome: this profile uses the broker already running on 127.0.0.1:%s; '
                        'its own broker_port/state differ and are ignored.', hub.port)
        return hub, hub.attach(profile, chat, legacy_dir, key_dir, extension_ids, legacy_root, upload_dirs, model_routes)


def detach(hub, attachment):
    holder = _holder()
    with holder.lock:
        # Held through close so a new attach cannot race the closing broker for the port.
        if hub.detach(attachment) and holder.hub is hub:
            holder.__dict__['hub'] = None
