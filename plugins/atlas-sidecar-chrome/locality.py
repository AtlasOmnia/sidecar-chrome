# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""0.4.0 Mail Lane (Task 3.1): the calling profile's resolved model routes, for ``localModelOnly`` site grants.

Every route that can carry page content to a model is resolved to a concrete base URL from the profile's own
``config.yaml``: the main model, every ``auxiliary.<task>`` (the profile's own entries plus every task Hermes knows
by default, which default to ``provider: auto``) and, 0.4.6, each task's own ``fallback_chain``, the fallback chain
(``fallback_providers``, ``fallback_model``), delegation (empty = inherits the main route; its own fallback chain),
``smart_model_routing`` when enabled, the mixture-of-agents aggregator and references when enabled, legacy
``compression.summary_*`` and a memory provider.

The extension compares each endpoint with the grant's ``allowedModelEndpoints`` by exact URL. Nothing here guesses
whether an address "looks local": ``provider: auto``, an unknown provider, a route without a URL, a URL with user
info, query or fragment, or an unreadable config are all ``endpoint: None``, which the extension refuses
(``model_not_allowed`` naming the routes). 0.4.6: such a route carries a ``reason`` (``REASONS``) for diagnostics.

0.4.6 scope (docs/safety.md "Model routes the local-model check reads"): every route stays checked because it can
receive conversation or tool output, with one exception Hermes's source proves: ``auxiliary.title_generation`` with
``enabled: false`` (the boolean) is never called, so it is listed under ``exempt`` instead of ``routes``.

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
# 0.4.6: why a route has no endpoint (diagnostics only: the extension refuses every one of them alike).
REASONS = ('auto', 'bare_model', 'no_provider', 'unknown_provider', 'no_url', 'invalid_url', 'external_memory')
REASON_TEXT = {
    'auto': 'automatic provider selection, which can fall back to other providers',
    'bare_model': 'a model name without a provider or base URL',
    'no_provider': 'no provider or base URL',
    'unknown_provider': 'a provider not listed under providers:',
    'no_url': 'a provider without a base URL',
    'invalid_url': 'a base URL that is not plain http(s) (user info, query or fragment)',
    'external_memory': 'an external memory provider (its destination is unknown)',
}
# Routes Hermes never calls, and the setting that proves it (docs/safety.md has the source evidence).
EXEMPT_TEXT = {'disabled': 'enabled: false'}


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


def endpoint_host(endpoint):
    """``host[:port]`` of a normalized endpoint (no scheme, path or anything else), or None."""
    if not isinstance(endpoint, str):
        return None
    try:
        return urlsplit(endpoint).netloc or None
    except ValueError:
        return None


class _Resolver:
    def __init__(self, config):
        self.config = config if isinstance(config, dict) else {}
        providers = self.config.get('providers')
        self.providers = providers if isinstance(providers, dict) else {}
        self.routes = []
        self.exempt = []
        self.main = (None, 'no_provider')

    def provider_route(self, name):
        """(base URL, None) of a configured provider, or (None, reason) for auto, an unknown provider or no URL."""
        if not isinstance(name, str) or name.strip().lower() in _AUTO:
            return None, 'auto'
        entry = self.providers.get(name)
        if entry is None and not name.startswith('custom:'):
            entry = self.providers.get('custom:' + name)
        if not isinstance(entry, dict):
            return None, 'unknown_provider'
        raw = entry.get('api') or entry.get('base_url') or entry.get('url')
        if not isinstance(raw, str) or not raw.strip():
            return None, 'no_url'
        endpoint = normalize_endpoint(raw)
        return (endpoint, None) if endpoint else (None, 'invalid_url')

    def provider_endpoint(self, name):
        """The base URL of a configured provider, or None (auto, unknown, or no URL)."""
        return self.provider_route(name)[0]

    def route(self, spec, inherit=(None, 'no_provider')):
        """A route dict ({provider, base_url}) or a provider name -> (endpoint, reason). ``inherit``: what an empty
        spec means, as (endpoint, reason)."""
        if isinstance(spec, str):
            return self.provider_route(spec)
        if not isinstance(spec, dict):
            return inherit
        base = spec.get('base_url')
        provider = spec.get('provider')
        if isinstance(base, str) and base.strip():
            # An explicit URL wins only when the provider is not auto (Hermes uses base_url with the provider's transport).
            if isinstance(provider, str) and provider.strip().lower() == 'auto':
                return None, 'auto'
            endpoint = normalize_endpoint(base)
            return (endpoint, None) if endpoint else (None, 'invalid_url')
        if provider is None or (isinstance(provider, str) and not provider.strip()):
            return inherit
        if isinstance(provider, str) and provider.strip().lower() == 'main':
            return self.main
        return self.provider_route(provider)

    def endpoint(self, spec, inherit=None):
        """The endpoint alone (see ``route``)."""
        return self.route(spec, (inherit, None if inherit else 'no_provider'))[0]

    def add(self, key, value):
        endpoint, reason = value
        if len(self.routes) < MAX_ROUTES and _KEY_RE.fullmatch(key):
            self.routes.append({'key': key, 'endpoint': endpoint} if endpoint
                               else {'key': key, 'endpoint': None, 'reason': reason if reason in REASONS else 'no_provider'})

    def add_chain(self, prefix, chain):
        if isinstance(chain, (list, tuple)):
            for index, item in enumerate(chain):
                self.add('%s[%d]' % (prefix, index), self.route(item))
        elif chain is not None and chain != []:
            self.add(prefix, self.route(chain))

    def resolve(self, default_aux=()):
        model = self.config.get('model')
        if isinstance(model, str):
            self.main = (None, 'bare_model')   # a bare model name: the provider comes from elsewhere (auto)
        else:
            model = model if isinstance(model, dict) else {}
            self.main = self.route(model, (None, 'no_provider'))
        self.add('model', self.main)
        self.add_chain('fallback_providers', self.config.get('fallback_providers'))
        if self.config.get('fallback_model') not in (None, '', {}):
            self.add('fallback_model', self.route(self.config.get('fallback_model')))
        aux = _dict(self.config.get('auxiliary'))
        tasks = sorted(set(default_aux) | {k for k, v in aux.items() if isinstance(v, dict)})
        for task in tasks:
            spec = aux.get(task)
            if task == 'title_generation' and isinstance(spec, dict) and spec.get('enabled') is False:
                # 0.4.6: Hermes returns before any model call when auxiliary.title_generation.enabled is false
                # (agent/title_generator.py generate_title, the only caller of this task): nothing to check.
                self.exempt.append({'key': 'auxiliary.' + task, 'why': 'disabled'})
                continue
            # A task the profile does not set runs with Hermes's default (provider: auto): not allowed.
            self.add('auxiliary.' + task, self.route(spec if isinstance(spec, dict) else {'provider': 'auto'}, (None, 'auto')))
            if isinstance(spec, dict):
                # 0.4.6: the task's own fallback chain receives the same input when the task's route fails.
                self.add_chain('auxiliary.%s.fallback_chain' % task, spec.get('fallback_chain'))
        delegation = _dict(self.config.get('delegation'))
        self.add('delegation', self.route(delegation, self.main))
        self.add_chain('delegation.fallback_providers', delegation.get('fallback_providers'))
        smart = _dict(self.config.get('smart_model_routing'))
        if smart.get('enabled') is True:
            self.add('smart_model_routing.cheap_model', self.route(smart.get('cheap_model'), (None, 'no_provider')))
        moa = _dict(self.config.get('moa'))
        if moa.get('enabled') is True:
            self.add('moa.aggregator', self.route(moa.get('aggregator'), self.main))
            self.add_chain('moa.reference_models', moa.get('reference_models'))
        compression = _dict(self.config.get('compression'))
        if any(compression.get(k) for k in ('summary_provider', 'summary_base_url', 'summary_model')):
            self.add('compression.summary', self.route({'provider': compression.get('summary_provider'),
                                                        'base_url': compression.get('summary_base_url')}, self.main))
        memory_provider = _dict(self.config.get('memory')).get('provider')
        if isinstance(memory_provider, str) and memory_provider.strip():
            # An external memory provider receives conversation content; Sidecar cannot see where it goes.
            self.add('memory.provider', (None, 'external_memory'))
        return self.routes


def resolve_routes(config, default_aux=None):
    """``{'complete': bool, 'routes': [{'key', 'endpoint'[, 'reason']}], 'exempt': [{'key', 'why'}]}`` for a parsed
    config (dict). ``reason`` (0.4.6) is present only on routes without an endpoint."""
    if not isinstance(config, dict):
        return {'complete': False, 'routes': [], 'exempt': []}
    resolver = _Resolver(config)
    routes = resolver.resolve(_default_aux_tasks() if default_aux is None else default_aux)
    return {'complete': len(routes) < MAX_ROUTES and bool(routes), 'routes': routes, 'exempt': resolver.exempt}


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
    """What the broker puts in the command frame (``modelRoutes``): no config hash beyond 16 hex, no other fields.
    0.4.6: a route without an endpoint keeps a known ``reason``."""
    if not isinstance(value, dict) or not isinstance(value.get('routes'), list):
        return {'complete': False, 'routes': []}
    routes = []
    for r in value['routes'][:MAX_ROUTES]:
        if not (isinstance(r, dict) and isinstance(r.get('key'), str) and _KEY_RE.fullmatch(r['key'])):
            continue
        if isinstance(r.get('endpoint'), str):
            routes.append({'key': r['key'], 'endpoint': r['endpoint']})
        else:
            routes.append({'key': r['key'], 'endpoint': None, **({'reason': r['reason']} if r.get('reason') in REASONS else {})})
    out = {'complete': value.get('complete') is True, 'routes': routes}
    if isinstance(value.get('hash'), str) and re.fullmatch(r'[0-9a-f]{16}', value['hash']):
        out['hash'] = value['hash']
    return out


def doctor_text(value):
    """0.4.6 doctor lines: every route a local-model-only grant checks, by name with its host (or why it has none),
    the endpoints to allow, and the routes Hermes never calls. Base URLs never carry keys (normalize_endpoint)."""
    if not isinstance(value, dict) or not value.get('complete'):
        return 'Model routes (localModelOnly grants): unknown (config.yaml unreadable); page content would be refused.'
    routes = [r for r in value.get('routes', []) if isinstance(r, dict) and isinstance(r.get('key'), str)]
    endpoints = sorted({r['endpoint'] for r in routes if r.get('endpoint')})
    lines = ['Model routes (localModelOnly grants): %d checked. Endpoints: %s' % (len(routes), ', '.join(endpoints) or 'none')]
    unresolved = [r for r in routes if not r.get('endpoint')]
    for r in routes:
        if r.get('endpoint'):
            lines.append('  %s: %s' % (r['key'], endpoint_host(r['endpoint'])))
        else:
            lines.append('  %s: no endpoint (%s); never allowed, set it in config.yaml'
                         % (r['key'], REASON_TEXT.get(r.get('reason'), 'not resolvable')))
    exempt = [e for e in value.get('exempt', []) if isinstance(e, dict) and e.get('why') in EXEMPT_TEXT]
    if exempt:
        lines.append('  Not checked (never called): ' + ', '.join('%s (%s)' % (e['key'], EXEMPT_TEXT[e['why']]) for e in exempt))
    lines.append('  ' + ('%d route(s) without an endpoint refuse page content until fixed in config.yaml.' % len(unresolved)
                         if unresolved else 'All routes resolved; a grant must list each endpoint above.'))
    return '\n'.join(lines)
