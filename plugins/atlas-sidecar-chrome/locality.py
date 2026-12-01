# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""0.4.0 Mail Lane (Task 3.1): the calling profile's resolved model routes, for ``localModelOnly`` site grants.

Every route that can carry page content to a model is resolved to a concrete base URL from the profile's own
``config.yaml``: the main model, every ``auxiliary.<task>`` (the profile's own entries, every task Hermes knows by
default, which default to ``provider: auto``, and ``side_question``) with each task's own ``fallback_chain``, the
fallback chain (``fallback_providers``, ``fallback_model``), delegation (empty = inherits the main route; its own
fallback chain; a non-default ``delegation.backend``), ``cron.model_provider``, ``smart_model_routing`` when enabled,
the mixture-of-agents preset in ``moa.active_preset`` (and the legacy ``moa.enabled``), every ``model_aliases`` /
``model.aliases`` target, ``model.openai_runtime: codex_app_server``, legacy ``compression.summary_*`` and a memory
provider.

The extension compares each endpoint with the grant's ``allowedModelEndpoints`` by exact URL. Nothing here guesses
whether an address "looks local": a route Hermes would not send to exactly one known URL is ``endpoint: None`` with a
``reason`` (``REASONS``), which the extension refuses (``model_not_allowed`` naming the routes).

0.4.6 (review): there are no exemptions. Every route is checked because every one can receive conversation or tool
output. A ``base_url`` decides the endpoint only where Hermes itself sends the call there (docs/safety.md, "How
Sidecar resolves a route", cites the Hermes source for each case): the main model with no provider (unless the URL is a
cloud host Hermes does not bypass), ``custom``, an entry under ``providers:`` (whose URL must match), the local-server
aliases ``ollama`` / ``vllm``, an auxiliary route with a literal ``api_key``, and delegation.

0.4.6 (regression fix): a built-in named or OAuth provider (``openai-codex``, ``anthropic``, ``openrouter``, ``openai``,
``deepseek``, ``xai``, ``gemini`` ...) resolves to the endpoint Hermes itself calls for it, read from Hermes's own provider
registry at runtime (``hermes_catalog``), with ``base_url`` applied only where Hermes applies it (``_Resolver.builtin``).
Providers whose endpoint depends on the account, region, key or request (``nous``, ``kimi-coding``, ``minimax-oauth``,
``bedrock``, ``vertex``, ``azure-foundry`` ...) are ``dynamic_endpoint``; virtual providers (``moa``), third-party
provider plugins and unknown names are ``unknown_provider``. Without Hermes's registry a profile that names a built-in
provider is incomplete (refused).

The list is complete (``complete: True``) only when Hermes's default auxiliary tasks were read and no route was dropped
(``MAX_ROUTES``, a key Sidecar cannot name); otherwise every page read is refused (``routes_unknown``).

Honest limits (``HONEST_LIMITS``, docs/safety.md and doctor): this proves the configured routes are the ones the person
listed. It does not read per-job cron model pins, a session's ``/model`` or ``/moa`` switch, launch flags or environment
variables, does not prove where a tunnel on that port leads, and a profile that is reconfigured is only re-checked when
its config file changes (mtime/size) at the next command.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import threading
from pathlib import Path
from urllib.parse import urlsplit

MAX_ROUTES = 64
_KEY_RE = re.compile(r'^[A-Za-z0-9_.:\[\]-]{1,80}$')
_AUTO = {'', 'auto'}
# 0.4.6: why a route has no endpoint (diagnostics only: the extension refuses every one of them alike).
REASONS = ('auto', 'bare_model', 'no_provider', 'unknown_provider', 'no_url', 'invalid_url', 'external_memory',
           'conflicting_url', 'main_not_pinned', 'unsupported', 'dynamic_endpoint')
REASON_TEXT = {
    'auto': 'automatic provider selection, which can fall back to other providers',
    'bare_model': 'a model name without a provider or base URL',
    'no_provider': 'no provider or base URL',
    'unknown_provider': ('a provider Sidecar cannot place: virtual (moa), from a provider plugin (a profile with its own '
                         'model-provider plugins can replace any built-in), or a name neither Hermes nor providers: knows'),
    'no_url': 'a provider without a base URL',
    'invalid_url': 'a base URL that is not plain http(s) (user info, query or fragment)',
    'external_memory': 'an external memory provider (its destination is unknown)',
    'conflicting_url': ('a base_url Hermes may or may not use for this provider (it differs from the providers: entry '
                        'or from the provider\'s own endpoint)'),
    'main_not_pinned': 'provider: main while the main model names no providers: entry (Hermes can fall back to cloud keys)',
    'unsupported': 'a setting Sidecar cannot resolve to one endpoint',
    'dynamic_endpoint': ('a provider whose endpoint depends on the account, region, key or request (pin the route to a '
                         'providers: entry with a fixed base_url instead)'),
}
# Why a route list is incomplete (complete: False); every page read is refused until it is fixed.
INCOMPLETE_TEXT = {
    'unreadable': 'config.yaml is unreadable',
    'hermes_defaults_unknown': "Hermes's default auxiliary tasks or provider registry could not be read",
    'too_many_routes': 'more than %d routes' % MAX_ROUTES,
    'invalid_key': 'a route name Sidecar cannot report (for example a long or unusual task, preset or alias name)',
}
# Auxiliary tasks Hermes calls that are not in DEFAULT_CONFIG (agent/side_question.py: SIDE_QUESTION_TASK).
ALWAYS_AUX = ('side_question',)
# Local-server aliases whose base_url Hermes uses on every path (agent/auxiliary_client.py _LOCAL_SERVER_ALIASES and
# hermes_cli/runtime_provider.py _config_base_url_trustworthy_for_bare_custom). llamacpp is not one: the main model
# runs Hermes's managed llama.cpp server instead (hermes_cli/runtime_provider_custom.py _resolve_named_custom_runtime).
_URL_ALIASES = frozenset({'ollama', 'vllm'})
# Virtual providers Hermes resolves before any providers: entry (hermes_cli/runtime_provider.py _resolve_requested_shortcuts).
_VIRTUAL = frozenset({'moa'})
# A main model without a provider uses its base_url except on these hosts (runtime_provider.py _LOCAL_BYPASS_CLOUD_HOSTS).
_BYPASS_CLOUD_HOSTS = ('openrouter.ai', 'anthropic.com', 'openai.com')
# What the check does not read (docs/safety.md "Honest limits"; doctor prints it).
HONEST_LIMITS = ('Not read (honest limits): per-job cron model pins (hermes cron edit --model/--provider), a session\'s '
                 '/model or /moa switch (including Hermes\'s built-in MoA preset and model aliases), launch flags '
                 '(--provider, --model, --base-url, --api-key, --ignore-user-config), environment variables '
                 '(HERMES_INFERENCE_PROVIDER, CUSTOM_BASE_URL, OPENROUTER_BASE_URL, OPENAI_BASE_URL, HERMES_CODEX_BASE_URL, '
                 '<PROVIDER>_BASE_URL, HERMES_MODEL, key_env values), '
                 'per-credential base URLs stored in Hermes\'s credential pool (auth.json), auxiliary tasks third-party Hermes '
                 'plugins register, and where a tunnel on an allowed port leads.')


def _default_aux_tasks():
    """The auxiliary tasks Hermes runs by default (all ``provider: auto`` unless the profile overrides them), or None
    when Hermes's defaults cannot be read (0.4.6 review: then the route list is incomplete and refused)."""
    try:
        from hermes_cli.config_defaults import DEFAULT_CONFIG
    except Exception:   # noqa: BLE001 - outside Hermes: unknown, never "none"
        return None
    aux = DEFAULT_CONFIG.get('auxiliary') if isinstance(DEFAULT_CONFIG, dict) else None
    if not isinstance(aux, dict):
        return None
    return tuple(sorted(k for k, v in aux.items() if isinstance(v, dict) and 'provider' in v))


def _dict(value):
    return value if isinstance(value, dict) else {}


def _text(value):
    return value.strip() if isinstance(value, str) else ''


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


def is_loopback(endpoint):
    """True for an endpoint on this computer: localhost (and *.localhost), 127.0.0.0/8 or ::1."""
    try:
        host = (urlsplit(endpoint).hostname or '').lower()
    except (ValueError, AttributeError):
        return False
    if host == 'localhost' or host.endswith('.localhost'):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _host_matches(endpoint, domain):
    host = (urlsplit(endpoint).hostname or '').lower()
    return host == domain or host.endswith('.' + domain)


# Kinds of built-in provider (``_Resolver.builtin`` applies base_url per kind, as Hermes does):
#   oauth      fixed endpoint (openai-codex, xai-oauth, qwen-oauth); a different base_url is conflicting
#   anthropic  api.anthropic.com unless Hermes's own Anthropic-URL predicate accepts the base_url
#   openrouter openrouter.ai; the main model's base_url is a mirror (not on openrouter.ai), an aux base_url is used
#   direct     ``provider: openai``: api.openai.com/v1; the main model ignores base_url, an aux route uses it
#   api_key    the registry endpoint; the main model uses its base_url, any other route's differing base_url conflicts
#   dynamic    endpoint depends on account, region, key or request: refused
KINDS = ('oauth', 'anthropic', 'openrouter', 'direct', 'api_key', 'dynamic')
_OAUTH_FIXED = ('openai-codex', 'xai-oauth', 'qwen-oauth')
# Built-in rows whose runtime URL Hermes rewrites (hermes_cli/runtime_provider.py _finalize_base_url,
# _resolve_requested_shortcuts): never a fixed endpoint.
_REWRITTEN = frozenset({'azure-foundry', 'actual', 'lmstudio', 'vertex', 'bedrock'})


class Catalog:
    """Hermes's built-in providers as ``{canonical id: (kind, endpoint or None)}`` plus aliases, and Hermes's own
    Anthropic base-URL predicates (None: unknown, then a non-default Anthropic base_url is refused)."""

    def __init__(self, providers, aliases=None, anthropic_main_ok=None, anthropic_aux_ok=None):
        self.providers = {}
        for name, value in dict(providers or {}).items():
            kind, url = value
            self.providers[str(name).strip().lower()] = (kind if kind in KINDS else 'dynamic',
                                                         normalize_endpoint(url) if url else None)
        self.aliases = {str(k).strip().lower(): str(v).strip().lower() for k, v in dict(aliases or {}).items()}
        self.anthropic_main_ok = anthropic_main_ok
        self.anthropic_aux_ok = anthropic_aux_ok

    @classmethod
    def of(cls, value):
        if value is None or isinstance(value, Catalog):
            return value
        return cls(**value)

    def canonical(self, name):
        lower = _text(name).lower()
        return lower if lower in self.providers else self.aliases.get(lower, lower)

    def lookup(self, name):
        """(kind, endpoint) of a provider id or alias, or None for a name Hermes has no built-in for."""
        return self.providers.get(self.canonical(name))

    def is_builtin_id(self, name):
        """A canonical built-in id (not an alias): a providers: entry under exactly this key may replace it."""
        spec = self.providers.get(_text(name).lower())
        return spec is not None and spec[0] != 'direct'


_CATALOG = []


def hermes_catalog():
    """Hermes's provider catalog, read from Hermes itself (cached), or None when Hermes cannot be imported.

    Sources: built-in rows ``hermes_cli.auth.PROVIDER_REGISTRY`` restricted to ``BUILTIN_PROVIDER_IDS`` (read raw, so no
    profile's plugin can rewrite them), bundled provider profiles ``providers.bundled_profiles()``, aliases
    ``hermes_cli.auth._PROVIDER_ALIASES`` and the profiles' own aliases, ``OPENROUTER_BASE_URL`` (hermes_constants),
    ``_DIRECT_API_BASE_URLS`` (hermes_cli/runtime_provider_custom.py) and the two Anthropic predicates
    (hermes_cli/runtime_provider.py ``_anthropic_base_url_override_ok``, agent/auxiliary_client.py
    ``_is_anthropic_compatible_host``). An ``api_key`` row is a fixed endpoint only when Hermes neither derives its URL
    from the key or account (``_API_KEY_BASE_URL_RESOLVERS``, a profile's own ``runtime_base_url``), nor rewrites it
    (OpenCode family, ``_REWRITTEN``, the auxiliary client's ``_to_openai_base_url``)."""
    if _CATALOG:
        return _CATALOG[0]
    try:
        value = _build_hermes_catalog()
    except Exception:   # noqa: BLE001 - outside Hermes (or a Hermes Sidecar does not know): unknown, never "none"
        value = None
    _CATALOG.append(value)
    return value


def _build_hermes_catalog():
    from hermes_cli import auth
    from hermes_cli import models as hermes_models
    from hermes_cli.runtime_provider import _anthropic_base_url_override_ok
    from hermes_cli.runtime_provider_custom import _DIRECT_API_BASE_URLS
    from hermes_constants import OPENROUTER_BASE_URL
    from agent.auxiliary_client import _is_anthropic_compatible_host
    from agent.auxiliary_openai_url import _to_openai_base_url
    import providers as hermes_providers
    from providers.base import ProviderProfile

    resolvers = getattr(auth, '_API_KEY_BASE_URL_RESOLVERS', None)
    if not isinstance(resolvers, dict):
        raise RuntimeError('Hermes provider resolvers unknown')

    def fixed_api_key(pid, url, profile):
        if not url or pid in resolvers or pid in _REWRITTEN or hermes_models.opencode_provider_family(pid) is not None:
            return False
        if profile is not None and type(profile).runtime_base_url is not ProviderProfile.runtime_base_url:
            return False
        return _to_openai_base_url(url).rstrip('/') == url.rstrip('/')

    bundled = {}
    aliases = {}
    for profile in hermes_providers.bundled_profiles():
        bundled[profile.name.lower()] = profile
        for alias in getattr(profile, 'aliases', ()) or ():
            aliases.setdefault(str(alias).lower(), profile.name.lower())

    def classify(pid, auth_type, url, profile):
        url = (url or '').strip().rstrip('/')
        if pid == 'anthropic':
            return 'anthropic', url
        if pid == 'openrouter':
            return 'openrouter', OPENROUTER_BASE_URL
        if pid in _OAUTH_FIXED and auth_type == 'oauth_external' and url:
            return 'oauth', url
        if auth_type == 'api_key' and fixed_api_key(pid, url, profile):
            return 'api_key', url
        return 'dynamic', None

    table = {}
    for pid in sorted(auth.BUILTIN_PROVIDER_IDS):
        row = dict.get(auth.PROVIDER_REGISTRY, pid)
        table[pid] = classify(pid, row.auth_type, row.inference_base_url, bundled.get(pid))
    for pid, profile in bundled.items():
        if pid not in table and pid != 'custom':
            table[pid] = classify(pid, profile.auth_type, profile.base_url, profile)
    table['openai'] = ('direct', _DIRECT_API_BASE_URLS['openai'])
    for alias, target in auth._PROVIDER_ALIASES.items():
        aliases[str(alias).lower()] = str(target).lower()   # Hermes's own table wins over profile aliases
    aliases = {k: v for k, v in aliases.items() if v in table and k not in table}
    return Catalog(table, aliases, lambda url: bool(_anthropic_base_url_override_ok(url)),
                   lambda url: bool(_is_anthropic_compatible_host(url)))


def home_has_provider_plugins(home):
    """True when a profile home installs its own model-provider plugins (``$HERMES_HOME/plugins/model-providers/<name>``
    or ``$HERMES_HOME/plugins/<name>`` with ``kind: model-provider``; providers/__init__.py _user_plugins_dir,
    _installed_plugins_dir). Such a plugin can replace a built-in provider for that profile, so built-ins are not
    trusted there. Unreadable: True."""
    if home is None:
        return False
    plugins = Path(home) / 'plugins'
    try:
        if not plugins.is_dir():
            return False
        providers_dir = plugins / 'model-providers'
        if providers_dir.is_dir() and any(not c.name.startswith(('.', '_')) for c in providers_dir.iterdir()):
            return True
        for child in plugins.iterdir():
            for name in ('plugin.yaml', 'plugin.yml'):
                manifest = child / name
                if manifest.is_file() and re.search(r'^kind:\s*["\']?model-provider', manifest.read_text('utf-8', 'replace'),
                                                    re.MULTILINE):
                    return True
    except OSError:
        return True
    return False


class _Resolver:
    def __init__(self, config, catalog=None):
        self.config = config if isinstance(config, dict) else {}
        providers = self.config.get('providers')
        self.providers = providers if isinstance(providers, dict) else {}
        self.routes = []
        self.incomplete = None
        self.main = (None, 'no_provider')
        model = self.config.get('model')
        self.main_provider = _text(model.get('provider')) if isinstance(model, dict) else ''
        self.main_base = _text(model.get('base_url')) if isinstance(model, dict) else ''
        self.catalog = catalog
        self.needs_catalog = False

    @staticmethod
    def _entry_value(found):
        """(endpoint, reason) of matching providers: entries; every URL field of every entry must agree (Hermes reads
        api, then url, then base_url: hermes_cli/runtime_provider_custom.py _entry_url)."""
        values = set()
        for item in found:
            if not isinstance(item, dict):
                return None, 'no_url'
            raws = [item.get(k) for k in ('api', 'url', 'base_url') if isinstance(item.get(k), str) and item.get(k).strip()]
            if not raws:
                return None, 'no_url'
            for raw in raws:
                endpoint = normalize_endpoint(raw)
                if endpoint is None:
                    return None, 'invalid_url'
                values.add(endpoint)
        return (values.pop(), None) if len(values) == 1 else (None, 'conflicting_url')

    def builtin_entry(self, pid):
        """The providers: entries under a built-in id's own key that declare a URL: they replace the built-in; a
        tuning-only block keeps it (hermes_cli/runtime_provider_custom.py builtin_named_entries, _select_named_custom_provider)."""
        found = [v for k, v in self.providers.items() if isinstance(k, str)
                 and k.strip().lower().replace(' ', '-') == pid and isinstance(v, dict)
                 and any(isinstance(v.get(f), str) and v.get(f).strip() for f in ('api', 'url', 'base_url'))]
        return self._entry_value(found) if found else None

    def builtin(self, name, base, kind):
        """(endpoint, reason) of a Hermes built-in provider on a route of ``kind`` ('main' = the main model; anything
        else follows the auxiliary / explicit paths). Each rule cites where Hermes takes the URL (docs/safety.md)."""
        spec = self.catalog.lookup(name) if self.catalog is not None else None
        if spec is None:
            return None, 'unknown_provider'
        cls, url = spec
        if cls == 'dynamic' or not url:
            return None, 'dynamic_endpoint'
        canon = self.catalog.canonical(name)
        b = None
        if base:
            b = normalize_endpoint(base)
            if b is None:
                return None, 'invalid_url'
        raw = _text(base).rstrip('/')
        main_same = bool(self.main_provider) and self.catalog.canonical(self.main_provider) == canon
        main_base = self.main_base.rstrip('/') if main_same else ''
        if cls == 'oauth':
            # hermes_cli/runtime_provider.py _pool_entry_mode_and_url + auth_codex.py _codex_pool_route_base_url: a pooled
            # codex credential takes model.base_url, the stored login does not; another base_url is ambiguous.
            if b is not None and b != url:
                return None, 'conflicting_url'
            if main_base and normalize_endpoint(main_base) != url:
                return None, 'conflicting_url'
            return url, None
        if cls == 'anthropic':
            if kind == 'main':
                # runtime_provider.py _anthropic_cfg_base_url: model.base_url only when _anthropic_base_url_override_ok.
                return (url, None) if b is None else self._anthropic(b, raw, url, self.catalog.anthropic_main_ok, url)
            if b is not None:
                # agent/auxiliary_client.py _try_anthropic: an explicit base_url Hermes rejects builds no client.
                return self._anthropic(b, raw, url, self.catalog.anthropic_aux_ok, None)
            if main_base:
                # _try_anthropic: the main model's base_url, under the auxiliary predicate.
                return self._anthropic(normalize_endpoint(main_base), main_base, url, self.catalog.anthropic_aux_ok, url)
            return url, None
        if cls == 'openrouter':
            if b is None or b == url:
                return url, None
            if kind == 'main' and _host_matches(b, 'openrouter.ai'):
                # runtime_provider.py _openrouter_should_use_pool: an openrouter.ai base_url is not a mirror (pool URL).
                return None, 'conflicting_url'
            return b, None   # runtime_provider_backends.py _resolve_openrouter_runtime (mirror); _try_openrouter override
        if cls == 'direct':
            # runtime_provider_custom.py expand_direct_api_alias: the main model ignores model.base_url, an aux route keeps
            # its own base_url.
            return (url, None) if kind == 'main' or b is None else (b, None)
        # api_key: runtime_provider.py _api_key_provider_runtime honours model.base_url; elsewhere a different base_url
        # may be rewritten (auxiliary_client.py _resolve_api_key_branch, _to_openai_base_url): refused.
        if b is None or b == url:
            return url, None
        return (b, None) if kind == 'main' else (None, 'conflicting_url')

    @staticmethod
    def _anthropic(endpoint, raw, default, predicate, otherwise):
        """An Anthropic base_url: Hermes's own predicate decides; without it only the default URL is certain."""
        if endpoint is None:
            return None, 'invalid_url'
        if endpoint == default:
            return default, None
        if predicate is None:
            return None, 'conflicting_url'
        try:
            accepted = bool(predicate(raw))
        except Exception:   # noqa: BLE001 - unknown: refuse
            return None, 'conflicting_url'
        if accepted:
            return endpoint, None
        return (otherwise, None) if otherwise else (None, 'conflicting_url')

    def entry(self, name):
        """(endpoint, reason) of the ``providers:`` entry a name selects, or None without one. Hermes looks the name up
        as written, lower-cased and without a ``custom:`` prefix; several matching entries must agree."""
        names = {name, name.lower()}
        for item in list(names):
            if item.startswith('custom:'):
                names.add(item[7:].strip())
            else:
                names.add('custom:' + item)
        found = [self.providers[n] for n in sorted(names) if n and n in self.providers]
        if not found:
            return None
        return self._entry_value(found)

    def named(self, provider, base=None, kind='aux'):
        """A provider name other than auto/main (and an optional base_url) -> (endpoint, reason)."""
        name = _text(provider)
        lower = name.lower()
        if not name:
            return None, 'no_provider'
        if lower in _VIRTUAL:
            return None, 'unknown_provider'
        url = None
        if _text(base):
            url = normalize_endpoint(base)
            if url is None:
                return None, 'invalid_url'
        if self.catalog is not None and self.catalog.is_builtin_id(lower):
            # A canonical built-in id: only an entry under that very key with a URL replaces it.
            entry = self.builtin_entry(lower)
            if entry is None:
                return self.builtin(lower, base, kind)
        else:
            entry = self.entry(name)
        if entry is not None:
            if entry[0] is not None and url is not None and url != entry[0]:
                return None, 'conflicting_url'
            return entry
        if lower == 'custom' or lower in _URL_ALIASES:
            return (url, None) if url else (None, 'no_url')
        if lower.startswith('custom:'):
            return None, 'unknown_provider'   # custom:<name> without a providers: entry
        if self.catalog is None:
            self.needs_catalog = True          # a built-in name Sidecar cannot place without Hermes's registry
            return None, 'unknown_provider'
        if self.catalog.lookup(lower) is not None:
            return self.builtin(lower, base, kind)   # an alias (codex, claude, google, grok ...) or provider: openai
        return None, 'unknown_provider'

    def provider_route(self, name):
        """(base URL, None) of a provider name, or (None, reason)."""
        if not isinstance(name, str) or name.strip().lower() in _AUTO:
            return None, 'auto'
        if name.strip().lower() == 'main':
            return self.main_alias(None)
        return self.named(name)

    def provider_endpoint(self, name):
        return self.provider_route(name)[0]

    def main_alias(self, base):
        """``provider: main`` on an auxiliary route: Hermes swaps in the main model's provider name and keeps the
        task's own base_url (agent/auxiliary_client.py _normalize_aux_provider). With no named main provider it becomes
        bare ``custom`` and can fall through to cloud keys: refused."""
        if self.main_provider.lower() in ('', 'auto', 'main', 'custom'):
            return None, 'main_not_pinned'
        return self.named(self.main_provider, base)

    def route(self, spec, inherit=(None, 'no_provider'), kind='aux'):
        """A route dict ({provider, base_url, api_key}) or a provider name -> (endpoint, reason). ``inherit``: what an
        empty spec means. ``kind``: 'main' (the main model), 'delegation' or 'aux' (every other route)."""
        if isinstance(spec, str):
            return self.provider_route(spec)
        if not isinstance(spec, dict):
            return inherit
        provider = spec.get('provider')
        if provider is not None and not isinstance(provider, str):
            return None, 'unknown_provider'
        lower = _text(provider).lower()
        base = _text(spec.get('base_url'))
        if lower == 'auto':
            return None, 'auto'
        if lower == 'main':
            return self.main_alias(base or None)
        if lower:
            return self.named(provider, base or None, kind)
        if not base:
            return inherit
        url = normalize_endpoint(base)
        if url is None:
            return None, 'invalid_url'
        if kind == 'main':
            # No provider: Hermes routes a non-cloud base_url through the OpenAI-compatible resolver; on a cloud host it
            # resolves the provider automatically (runtime_provider.py _local_endpoint_bypass).
            return (None, 'auto') if any(_host_matches(url, h) for h in _BYPASS_CLOUD_HOSTS) else (url, None)
        if kind == 'delegation':
            return url, None   # tools/delegate_tool_config.py: base_url with no provider is a direct endpoint
        # An auxiliary route needs a key with a bare base_url, else Hermes uses auto (auxiliary_client.py
        # _resolve_task_provider_model); a key from key_env or ${VAR} is not visible here.
        key = spec.get('api_key')
        if isinstance(key, str) and key.strip() and '${' not in key:
            return url, None
        return None, 'auto'

    def endpoint(self, spec, inherit=None):
        """The endpoint alone (see ``route``)."""
        return self.route(spec, (inherit, None if inherit else 'no_provider'))[0]

    def add(self, key, value):
        endpoint, reason = value
        if len(self.routes) >= MAX_ROUTES:
            self.incomplete = self.incomplete or 'too_many_routes'
            return
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            self.incomplete = self.incomplete or 'invalid_key'
            return
        self.routes.append({'key': key, 'endpoint': endpoint} if endpoint
                           else {'key': key, 'endpoint': None, 'reason': reason if reason in REASONS else 'no_provider'})

    def add_chain(self, prefix, chain):
        if isinstance(chain, (list, tuple)):
            for index, item in enumerate(chain):
                self.add('%s[%d]' % (prefix, index), self.route(item))
        elif chain is not None and chain != []:
            self.add(prefix, self.route(chain))

    def add_moa_preset(self, prefix, preset):
        """One MoA preset as Hermes reads it (hermes_cli/moa_config.py _normalize_preset): a slot needs a provider and a
        model, else Hermes uses its default slots (cloud providers)."""
        preset = _dict(preset)
        def slot(item):
            return isinstance(item, dict) and _text(item.get('provider')) and _text(item.get('model'))
        aggregator = preset.get('aggregator')
        self.add(prefix + 'aggregator', self.route(aggregator) if slot(aggregator) else (None, 'unknown_provider'))
        refs = preset.get('reference_models')
        refs = [refs] if isinstance(refs, dict) else refs if isinstance(refs, list) else []
        valid = [item for item in refs if slot(item)]
        if not valid:
            self.add(prefix + 'reference_models', (None, 'unknown_provider'))
        for index, item in enumerate(valid):
            self.add('%sreference_models[%d]' % (prefix, index), self.route(item))

    def resolve(self, default_aux=()):
        model = self.config.get('model')
        if isinstance(model, str):
            self.main = (None, 'bare_model')   # a bare model name: the provider comes from elsewhere (auto)
            model = {}
        else:
            model = model if isinstance(model, dict) else {}
            self.main = self.route(model, (None, 'no_provider'), kind='main')
        self.add('model', self.main)
        if _text(model.get('openai_runtime')).lower() == 'codex_app_server':
            # runtime_provider.py _maybe_apply_codex_app_server_runtime: the turn goes to a codex app-server with its own login.
            self.add('model.openai_runtime', (None, 'unsupported'))
        self.add_chain('fallback_providers', self.config.get('fallback_providers'))
        if self.config.get('fallback_model') not in (None, '', {}):
            self.add('fallback_model', self.route(self.config.get('fallback_model')))
        aux = _dict(self.config.get('auxiliary'))
        tasks = sorted(set(default_aux) | set(ALWAYS_AUX) | {k for k, v in aux.items() if isinstance(v, dict)})
        for task in tasks:
            spec = aux.get(task)
            # A task the profile does not set runs with Hermes's default (provider: auto): not allowed. No task is ever
            # skipped (0.4.6 review: title_generation also serves llm.oneshot, which never reads enabled).
            self.add('auxiliary.' + task, self.route(spec if isinstance(spec, dict) else {'provider': 'auto'}, (None, 'auto')))
            if isinstance(spec, dict):
                # The task's own fallback chain receives the same input when the task's route fails.
                self.add_chain('auxiliary.%s.fallback_chain' % task, spec.get('fallback_chain'))
        delegation = _dict(self.config.get('delegation'))
        self.add('delegation', self.route(delegation, self.main, kind='delegation'))
        self.add_chain('delegation.fallback_providers', delegation.get('fallback_providers'))
        backend = _text(delegation.get('backend')).lower()
        if backend not in ('', 'default'):
            self.add('delegation.backend', (None, 'unsupported'))   # another delegation provider routes each task
        if _dict(delegation.get('backends')):
            self.add('delegation.backends', (None, 'unsupported'))
        cron = _dict(self.config.get('cron'))
        cron_provider = _text(cron.get('model_provider'))
        if cron_provider:
            # cron/scheduler.py _resolve_job_runtime: cron.model_provider is the requested provider of every unpinned job.
            if cron_provider.lower() in _AUTO:
                value = (None, 'auto')
            elif cron_provider.lower() == self.main_provider.lower():
                value = self.main
            else:
                value = self.named(cron_provider)
            self.add('cron.model_provider', value)
        smart = _dict(self.config.get('smart_model_routing'))
        if smart.get('enabled') is True:
            self.add('smart_model_routing.cheap_model', self.route(smart.get('cheap_model'), (None, 'no_provider')))
        moa = _dict(self.config.get('moa'))
        presets = moa.get('presets') if isinstance(moa.get('presets'), dict) and moa.get('presets') else None
        if presets is None and moa.get('enabled') is True:
            self.add_moa_preset('moa.', moa)   # legacy flat MoA config
        active = _text(moa.get('active_preset'))
        if active:
            if presets is not None and active in presets:
                self.add_moa_preset('moa.presets.%s.' % active, presets[active])
            else:
                self.add('moa.active_preset', (None, 'unsupported'))   # Hermes's built-in preset or one Sidecar cannot see
        aliases = self.config.get('model_aliases')
        for name, target in sorted(_dict(aliases).items(), key=lambda item: str(item[0])):
            if isinstance(target, dict) and _text(target.get('model')):
                # hermes_cli/model_switch.py _load_direct_aliases: provider defaults to custom.
                spec = dict(target, provider=target.get('provider') or 'custom')
                self.add('model_aliases.%s' % name, self.route(spec, (None, 'no_provider'), kind='delegation'))
        for name, target in sorted(_dict(model.get('aliases')).items(), key=lambda item: str(item[0])):
            if isinstance(target, str) and target.strip():
                prefix = target.split('/', 1)[0] if '/' in target else None
                self.add('model.aliases.%s' % name, self.named(prefix) if prefix else self.main)
        compression = _dict(self.config.get('compression'))
        if any(compression.get(k) for k in ('summary_provider', 'summary_base_url', 'summary_model')):
            self.add('compression.summary', self.route({'provider': compression.get('summary_provider'),
                                                        'base_url': compression.get('summary_base_url')}, self.main))
        memory_provider = _dict(self.config.get('memory')).get('provider')
        if isinstance(memory_provider, str) and memory_provider.strip():
            # An external memory provider receives conversation content; Sidecar cannot see where it goes.
            self.add('memory.provider', (None, 'external_memory'))
        return self.routes


_FROM_HERMES = object()


def resolve_routes(config, default_aux=None, providers=_FROM_HERMES, home=None):
    """``{'complete': bool, 'routes': [{'key', 'endpoint'[, 'reason']}][, 'incomplete': why]}`` for a parsed config
    (dict). ``reason`` is present only on routes without an endpoint. ``default_aux=None`` reads Hermes's defaults;
    when they cannot be read the list is incomplete (refused). ``providers``: Hermes's provider catalog (default: read
    from Hermes; a ``Catalog``, its keyword dict, or None for none). ``home``: the profile home, whose own
    model-provider plugins make every built-in untrusted (``home_has_provider_plugins``)."""
    if not isinstance(config, dict):
        return {'complete': False, 'routes': [], 'incomplete': 'unreadable'}
    catalog = Catalog.of(hermes_catalog() if providers is _FROM_HERMES else providers)
    if catalog is not None and home_has_provider_plugins(home):
        catalog = Catalog({})
    resolver = _Resolver(config, catalog)
    tasks = _default_aux_tasks() if default_aux is None else default_aux
    if tasks is None:
        resolver.incomplete = 'hermes_defaults_unknown'
        tasks = ()
    routes = resolver.resolve(tasks)
    if resolver.needs_catalog:
        resolver.incomplete = resolver.incomplete or 'hermes_defaults_unknown'
    value = {'complete': resolver.incomplete is None and bool(routes), 'routes': routes}
    if resolver.incomplete:
        value['incomplete'] = resolver.incomplete
    return value


def _load_yaml(raw):
    try:
        import yaml
    except ImportError:   # Hermes always ships PyYAML; without it nothing can be proven
        return None
    try:
        return yaml.safe_load(raw.decode('utf-8'))
    except Exception:   # noqa: BLE001 - unreadable config: unknown
        return None


def _dir_stamp(path):
    """A directory's mtime (a plugin added or removed changes it), or None."""
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


class ProfileRoutes:
    """The routes of one profile home, re-read whenever its ``config.yaml`` changes (mtime or size)."""

    def __init__(self, home, default_aux=None):
        self.home = Path(home)
        self.path = self.home / 'config.yaml'
        self.default_aux = default_aux
        self._lock = threading.Lock()
        self._stamp = None
        self._value = None

    def current(self):
        try:
            stat = os.stat(self.path)
            stamp = (stat.st_mtime_ns, stat.st_size, _dir_stamp(self.home / 'plugins'),
                     _dir_stamp(self.home / 'plugins' / 'model-providers'))
        except OSError:
            return {'complete': False, 'routes': [], 'hash': None, 'incomplete': 'unreadable'}
        with self._lock:
            if self._stamp == stamp and self._value is not None:
                return self._value
        try:
            raw = self.path.read_bytes()
        except OSError:
            return {'complete': False, 'routes': [], 'hash': None, 'incomplete': 'unreadable'}
        value = resolve_routes(_load_yaml(raw), self.default_aux, home=self.home)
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
    """0.4.6 doctor lines: every route a local-model-only grant checks, by name with its host (or why it has none), the
    endpoints to allow, why the list is incomplete, and what the check does not read. Base URLs never carry keys
    (normalize_endpoint). There are no exempt routes."""
    if not isinstance(value, dict):
        value = {'complete': False, 'routes': [], 'incomplete': 'unreadable'}
    routes = [r for r in value.get('routes', []) if isinstance(r, dict) and isinstance(r.get('key'), str)]
    endpoints = sorted({r['endpoint'] for r in routes if r.get('endpoint')})
    lines = []
    if not value.get('complete'):
        why = INCOMPLETE_TEXT.get(value.get('incomplete'), INCOMPLETE_TEXT['unreadable'])
        lines.append('Model routes (localModelOnly grants): incomplete (%s); page content is refused until this is fixed.' % why)
        if not routes:
            lines.append('  ' + HONEST_LIMITS)
            return '\n'.join(lines)
    lines.append('Model routes (localModelOnly grants): %d checked, none exempt. Endpoints: %s'
                 % (len(routes), ', '.join(endpoints) or 'none'))
    unresolved = [r for r in routes if not r.get('endpoint')]
    for r in routes:
        if r.get('endpoint'):
            lines.append('  %s: %s (%s)' % (r['key'], endpoint_host(r['endpoint']),
                                            'this computer' if is_loopback(r['endpoint']) else 'another host'))
        else:
            lines.append('  %s: no endpoint (%s); never allowed, set it in config.yaml'
                         % (r['key'], REASON_TEXT.get(r.get('reason'), 'not resolvable')))
    lines.append('  ' + ('%d route(s) without an endpoint refuse page content until fixed in config.yaml.' % len(unresolved)
                         if unresolved else 'All routes resolved; a grant must list each endpoint above.'))
    lines.append('  ' + HONEST_LIMITS)
    return '\n'.join(lines)
