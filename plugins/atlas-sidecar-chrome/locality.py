# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""0.4.0 Mail Lane (Task 3.1): the calling profile's resolved model routes, for ``localModelOnly`` site grants.

Every route that can carry page content to a model is resolved to a concrete base URL from the profile's own
``config.yaml``: the main model, every ``auxiliary.<task>`` (the profile's own entries plus every task Hermes knows
by default, which default to ``provider: auto``), the fallback chain (``fallback_providers``, ``fallback_model``),
delegation (empty = inherits the main route; its own fallback chain), ``smart_model_routing`` when enabled, the
mixture-of-agents aggregator and references when enabled, legacy ``compression.summary_*`` and a memory provider.

The extension compares each endpoint with the grant's ``allowedModelEndpoints`` by exact URL. Nothing here guesses
whether an address "looks local": ``provider: auto``, an unknown provider, a route without a URL, a URL with user
info, query or fragment, or an unreadable config are all ``endpoint: None``, which the extension refuses
(``model_not_allowed`` naming the route key).

Honest limits (docs/safety.md "Mail lanes"): this proves the configured routes are the ones the person listed. It
does not prove where a tunnel on that port leads, environment-variable overrides are not read, and a profile that
is reconfigured is only re-checked when its config file changes (mtime/size) at the next command.
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
from pathlib import Path
from urllib.parse import urlsplit

MAX_ROUTES = 64
_KEY_RE = re.compile(r'^[A-Za-z0-9_.:\[\]-]{1,80}$')
_AUTO = {'', 'auto'}


def _default_aux_tasks():
    """The auxiliary tasks Hermes runs by default (all ``provider: auto`` unless the profile overrides them)."""
    try:
        from hermes_cli.config_defaults import DEFAULT_CONFIG
    except Exception:   # noqa: BLE001 - outside Hermes (tests): only the profile's own entries
        return ()
    aux = DEFAULT_CONFIG.get('auxiliary') if isinstance(DEFAULT_CONFIG, dict) else None
    return tuple(sorted(k for k, v in (aux or {}).items() if isinstance(v, dict) and 'provider' in v))


def _dict(value):
    return value if isinstance(value, dict) else {}


def normalize_endpoint(value):
    """``scheme://host[:port]/path`` without a trailing slash, or None (no URL, not http(s), user info/query/fragment)."""
    if not isinstance(value, str) or not value.strip() or len(value) > 300:
        return None
    text = value.strip()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username or parts.password:
        return None
    if parts.query or parts.fragment or '?' in text or '#' in text:
        return None
    host = parts.hostname.lower()
    if ':' in host:
        host = '[' + host + ']'
    netloc = host + (':' + str(port) if port is not None else '')
    return parts.scheme + '://' + netloc + parts.path.rstrip('/')


class _Resolver:
    def __init__(self, config):
        self.config = config if isinstance(config, dict) else {}
        providers = self.config.get('providers')
        self.providers = providers if isinstance(providers, dict) else {}
        self.routes = []
        self.main = None

    def provider_endpoint(self, name):
        """The base URL of a configured provider, or None (auto, unknown, or no URL)."""
        if not isinstance(name, str) or name.strip().lower() in _AUTO:
            return None
        entry = self.providers.get(name)
        if entry is None and not name.startswith('custom:'):
            entry = self.providers.get('custom:' + name)
        if not isinstance(entry, dict):
            return None
        return normalize_endpoint(entry.get('api') or entry.get('base_url') or entry.get('url'))

    def endpoint(self, spec, inherit=None):
        """A route dict ({provider, base_url}) or a provider name -> endpoint. ``inherit``: what an empty spec means."""
        if isinstance(spec, str):
            return self.provider_endpoint(spec)
        if not isinstance(spec, dict):
            return inherit
        base = spec.get('base_url')
        provider = spec.get('provider')
        if isinstance(base, str) and base.strip():
            # An explicit URL wins only when the provider is not auto (Hermes uses base_url with the provider's transport).
            if isinstance(provider, str) and provider.strip().lower() == 'auto':
                return None
            return normalize_endpoint(base)
        if provider is None or (isinstance(provider, str) and not provider.strip()):
            return inherit
        if isinstance(provider, str) and provider.strip().lower() == 'main':
            return self.main
        return self.provider_endpoint(provider)

    def add(self, key, endpoint):
        if len(self.routes) < MAX_ROUTES and _KEY_RE.fullmatch(key):
            self.routes.append({'key': key, 'endpoint': endpoint})

    def add_chain(self, prefix, chain):
        if isinstance(chain, (list, tuple)):
            for index, item in enumerate(chain):
                self.add('%s[%d]' % (prefix, index), self.endpoint(item))
        elif chain is not None and chain != []:
            self.add(prefix, self.endpoint(chain))

    def resolve(self, default_aux=()):
        model = self.config.get('model')
        if isinstance(model, str):
            self.main = None   # a bare model name: the provider comes from elsewhere (auto)
        else:
            model = model if isinstance(model, dict) else {}
            self.main = self.endpoint(model, inherit=None)
        self.add('model', self.main)
        self.add_chain('fallback_providers', self.config.get('fallback_providers'))
        if self.config.get('fallback_model') not in (None, '', {}):
            self.add('fallback_model', self.endpoint(self.config.get('fallback_model')))
        aux = _dict(self.config.get('auxiliary'))
        tasks = sorted(set(default_aux) | {k for k, v in aux.items() if isinstance(v, dict)})
        for task in tasks:
            spec = aux.get(task)
            # A task the profile does not set runs with Hermes's default (provider: auto): not allowed.
            self.add('auxiliary.' + task, self.endpoint(spec if isinstance(spec, dict) else {'provider': 'auto'}, inherit=None))
        delegation = _dict(self.config.get('delegation'))
        self.add('delegation', self.endpoint(delegation, inherit=self.main))
        self.add_chain('delegation.fallback_providers', delegation.get('fallback_providers'))
        smart = _dict(self.config.get('smart_model_routing'))
        if smart.get('enabled') is True:
            self.add('smart_model_routing.cheap_model', self.endpoint(smart.get('cheap_model'), inherit=None))
        moa = _dict(self.config.get('moa'))
        if moa.get('enabled') is True:
            self.add('moa.aggregator', self.endpoint(moa.get('aggregator'), inherit=self.main))
            self.add_chain('moa.reference_models', moa.get('reference_models'))
        compression = _dict(self.config.get('compression'))
        if any(compression.get(k) for k in ('summary_provider', 'summary_base_url', 'summary_model')):
            self.add('compression.summary', self.endpoint({'provider': compression.get('summary_provider'),
                                                          'base_url': compression.get('summary_base_url')}, inherit=self.main))
        memory_provider = _dict(self.config.get('memory')).get('provider')
        if isinstance(memory_provider, str) and memory_provider.strip():
            # An external memory provider receives conversation content; Sidecar cannot see where it goes.
            self.add('memory.provider', None)
        return self.routes


def resolve_routes(config, default_aux=None):
    """``{'complete': bool, 'routes': [{'key', 'endpoint'}]}`` for a parsed config (dict)."""
    if not isinstance(config, dict):
        return {'complete': False, 'routes': []}
    routes = _Resolver(config).resolve(_default_aux_tasks() if default_aux is None else default_aux)
    return {'complete': len(routes) < MAX_ROUTES and bool(routes), 'routes': routes}


def _load_yaml(raw):
    try:
        import yaml
    except ImportError:   # Hermes always ships PyYAML; without it nothing can be proven
        return None
    try:
        return yaml.safe_load(raw.decode('utf-8'))
    except Exception:   # noqa: BLE001 - unreadable config: unknown
        return None


class ProfileRoutes:
    """The routes of one profile home, re-read whenever its ``config.yaml`` changes (mtime or size)."""

    def __init__(self, home, default_aux=None):
        self.path = Path(home) / 'config.yaml'
        self.default_aux = default_aux
        self._lock = threading.Lock()
        self._stamp = None
        self._value = None

    def current(self):
        try:
            stat = os.stat(self.path)
            stamp = (stat.st_mtime_ns, stat.st_size)
        except OSError:
            return {'complete': False, 'routes': [], 'hash': None}
        with self._lock:
            if self._stamp == stamp and self._value is not None:
                return self._value
        try:
            raw = self.path.read_bytes()
        except OSError:
            return {'complete': False, 'routes': [], 'hash': None}
        value = resolve_routes(_load_yaml(raw), self.default_aux)
        value['hash'] = hashlib.sha256(raw).hexdigest()[:16]
        with self._lock:
            self._stamp, self._value = stamp, value
        return value


def frame_value(value):
    """What the broker puts in the command frame (``modelRoutes``): no config hash beyond 16 hex, no other fields."""
    if not isinstance(value, dict) or not isinstance(value.get('routes'), list):
        return {'complete': False, 'routes': []}
    routes = [{'key': r['key'], 'endpoint': r['endpoint'] if isinstance(r.get('endpoint'), str) else None}
              for r in value['routes'][:MAX_ROUTES] if isinstance(r, dict) and isinstance(r.get('key'), str) and _KEY_RE.fullmatch(r['key'])]
    out = {'complete': value.get('complete') is True, 'routes': routes}
    if isinstance(value.get('hash'), str) and re.fullmatch(r'[0-9a-f]{16}', value['hash']):
        out['hash'] = value['hash']
    return out
