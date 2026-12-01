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
Sidecar resolves a route", cites the Hermes source for each case): ``custom``, an entry under ``providers:`` (whose URL must match), the local-server
aliases ``ollama`` / ``vllm``, an auxiliary route with a literal ``api_key``, and delegation.

0.4.6 (re-review): Sidecar accepts a route only when it is certain where Hermes sends it, and refuses everything
ambiguous with a reason (docs/safety.md, "How Sidecar resolves a route"). A built-in provider is accepted only under its
canonical registry id, read from Hermes's own registry at runtime (``hermes_catalog``); an alias is ``provider_alias``.
Custom entries are looked up the way Hermes looks them up (``providers:`` by key and display ``name:``, the legacy
``custom_providers:`` list, ``custom:`` forms): one that matches a built-in name other than the exact-key override Hermes
honours on that route is ``conflicting_provider``; a disabled one is ``disabled_provider``; entries that disagree are
``conflicting_url``. Providers whose endpoint depends on the account, region, key or request (``nous``, ``kimi-coding``,
``minimax-oauth``, ``bedrock``, ``vertex``, ``azure-foundry`` ...) are ``dynamic_endpoint``; virtual providers (``moa``),
third-party provider plugins and unknown names are ``unknown_provider``. Without Hermes's registry only ``custom``,
``ollama`` and ``vllm`` with a ``base_url`` resolve; any other name makes the list incomplete (refused).
These rules were traced in Hermes ``TRACED_HERMES_VERSIONS`` and are checked against Hermes's own resolvers by
tests/test_r37_differential.py; doctor warns when the running Hermes is another version.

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
           'conflicting_url', 'main_not_pinned', 'unsupported', 'dynamic_endpoint', 'provider_alias',
           'conflicting_provider', 'disabled_provider', 'vision_fallback')
REASON_TEXT = {
    'auto': 'automatic provider selection, which can fall back to other providers',
    'bare_model': 'a model name without a provider or base URL',
    'no_provider': ('no provider (set model.provider: custom for a base_url: without a provider Hermes can fall back to '
                    'cloud providers it discovers)'),
    'unknown_provider': ('a provider Sidecar cannot place: virtual (moa), from a provider plugin (a profile with its own '
                         'model-provider plugins can replace any built-in), or a name neither Hermes nor providers: knows'),
    'no_url': 'a provider without a base URL',
    'invalid_url': 'a base URL that is not plain http(s) (user info, query or fragment)',
    'external_memory': 'an external memory provider (its destination is unknown)',
    'conflicting_url': ('a base_url Hermes may or may not use for this provider, or custom entries for this name that '
                        'disagree (set one base_url, or remove the base_url that differs from the provider\'s own endpoint)'),
    'main_not_pinned': 'provider: main while the main model names no providers: entry (Hermes can fall back to cloud keys)',
    'unsupported': 'a setting Sidecar cannot resolve to one endpoint',
    'dynamic_endpoint': ('a provider whose endpoint depends on the account, region, key or request (pin the route to a '
                         'providers: entry with a fixed base_url instead)'),
    'provider_alias': 'a provider alias Hermes may route elsewhere (use the canonical provider name)',
    'conflicting_provider': ('a custom entry (providers: key or name:, or custom_providers:) that matches a built-in '
                             'provider name, which Hermes uses on some paths and not on others (rename the entry or pin '
                             'the route to custom:<entry>)'),
    'disabled_provider': 'a providers: entry for this name has enabled: false (remove it or enable it)',
    'vision_fallback': ('a vision route without its own base_url: when that provider has no credentials Hermes falls back '
                        'to other vision backends (OpenRouter, Nous Portal, DeepInfra); give auxiliary.vision provider: '
                        'custom with a base_url'),
}
# Hermes versions whose provider resolution these rules were traced in (and the differential test ran against).
TRACED_HERMES_VERSIONS = ('0.23.5',)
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
    """True for an endpoint on this computer: localhost, 127.0.0.0/8 or ::1 (re-review N8: not *.localhost)."""
    try:
        host = (urlsplit(endpoint).hostname or '').lower()
    except (ValueError, AttributeError):
        return False
    if host == 'localhost':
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

    def __init__(self, providers, aliases=None, anthropic_main_ok=None, anthropic_aux_ok=None, other_names=()):
        self.providers = {}
        for name, value in dict(providers or {}).items():
            kind, url = value
            self.providers[str(name).strip().lower()] = (kind if kind in KINDS else 'dynamic',
                                                         normalize_endpoint(url) if url else None)
        self.aliases = {str(k).strip().lower(): str(v).strip().lower() for k, v in dict(aliases or {}).items()}
        # Other names Hermes maps to a provider (local-server aliases such as ``local`` or ``llamacpp`` -> custom).
        self.other_names = frozenset(str(n).strip().lower() for n in other_names or ()) - set(self.providers)
        self.anthropic_main_ok = anthropic_main_ok
        self.anthropic_aux_ok = anthropic_aux_ok

    def is_hermes_name(self, name):
        """Any name Hermes resolves as a provider (id, alias or other mapped name)."""
        return name in self.providers or name in self.aliases or name in self.other_names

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
    other = {k for k, v in aliases.items() if v not in table or k in table}
    aliases = {k: v for k, v in aliases.items() if v in table and k not in table}
    return Catalog(table, aliases, lambda url: bool(_anthropic_base_url_override_ok(url)),
                   lambda url: bool(_is_anthropic_compatible_host(url)), other_names=other)


def hermes_version():
    """The running Hermes's version (``hermes_cli.__version__``), or None."""
    try:
        import hermes_cli
        value = getattr(hermes_cli, '__version__', None)
    except Exception:   # noqa: BLE001
        return None
    return str(value).strip().lstrip('v') if value else None


def hermes_version_warning(version):
    """A doctor warning when the running Hermes is not a version these rules were traced in, else None."""
    if not version:
        return ('Warning: the running Hermes version could not be read; Sidecar\'s model-route rules were traced in '
                'Hermes %s.' % ', '.join(TRACED_HERMES_VERSIONS))
    if str(version).strip().lstrip('v') in TRACED_HERMES_VERSIONS:
        return None
    return ('Warning: this is Hermes %s; Sidecar\'s model-route rules were traced in Hermes %s. Provider resolution may '
            'differ; check the endpoints above.' % (version, ', '.join(TRACED_HERMES_VERSIONS)))


def _manifests(home):
    """Every ``$HERMES_HOME/plugins/<name>/plugin.yaml|yml`` path."""
    plugins = Path(home) / 'plugins'
    if not plugins.is_dir():
        return []
    return sorted(child / name for child in plugins.iterdir() for name in ('plugin.yaml', 'plugin.yml')
                  if (child / name).is_file())


def _declares_model_provider(manifest):
    """``kind: model-provider`` in a plugin manifest, parsed as YAML (providers/__init__.py _manifest_field). A manifest
    that cannot be read or parsed as a mapping counts as a provider plugin (re-review N6)."""
    try:
        import yaml
        data = yaml.safe_load(manifest.read_bytes().decode('utf-8-sig'))
    except Exception:   # noqa: BLE001 - unreadable, not UTF-8, not YAML, or no PyYAML: assume the worst
        return True
    if not isinstance(data, dict):
        return True
    kind = data.get('kind')
    return kind is not None and str(kind).strip() == 'model-provider'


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
        return any(_declares_model_provider(manifest) for manifest in _manifests(home))
    except OSError:
        return True


# Provider ids with a dedicated branch on Hermes's auxiliary path, which never consults a providers: entry for them
# (agent/auxiliary_client.py _EXPLICIT_PROVIDER_BRANCHES, resolve_provider_client).
_EXPLICIT_AUX_BRANCH = frozenset({'openrouter', 'nous', 'openai-codex', 'xai-oauth'})
_FALSE_WORDS = frozenset({'false', '0', 'no', 'off'})
_TRUE_WORDS = frozenset({'true', '1', 'yes', 'on'})


def _norm_name(value):
    """A provider name as Hermes compares it (runtime_provider_custom.py _normalize_custom_provider_name)."""
    return value.strip().lower().replace(' ', '-') if isinstance(value, str) else ''


def _entry_idents(display, key=''):
    """Every name a custom entry answers to (hermes_cli/providers.py custom_provider_aliases, custom_provider_slug)."""
    out = set()
    for value in (display, key):
        raw = str(value or '').strip().lower()
        if not raw:
            continue
        normalized = raw.replace(' ', '-')
        out.update({raw, normalized, normalized if normalized.startswith('custom:') else 'custom:' + normalized})
        if normalized.startswith('custom:'):
            suffix = normalized.split(':', 1)[1]
            if suffix:
                out.update({suffix, 'custom:' + normalized})
    return out


def _enabled(entry):
    """Hermes's is_provider_enabled, except that any value other than a clear yes counts as disabled."""
    if not isinstance(entry, dict):
        return True
    for key, flag in entry.items():
        if not (isinstance(key, str) and key.strip().lower() == 'enabled'):
            continue
        if isinstance(flag, bool):
            if not flag:
                return False
        elif isinstance(flag, str):
            if flag.strip().lower() not in _TRUE_WORDS:
                return False
        elif not flag:
            return False
    return True


def _entry_url(entry):
    """(endpoint, reason) of one custom entry: api, url and base_url must agree (runtime_provider_custom.py _entry_url)."""
    if not isinstance(entry, dict):
        return None, 'no_url'
    values = set()
    for field in ('api', 'url', 'base_url'):
        raw = entry.get(field)
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            continue
        endpoint = normalize_endpoint(raw) if isinstance(raw, str) else None
        if endpoint is None:
            return None, 'invalid_url'
        values.add(endpoint)
    if not values:
        return None, 'no_url'
    return (values.pop(), None) if len(values) == 1 else (None, 'conflicting_url')


def _has_url(entry):
    return isinstance(entry, dict) and any(entry.get(f) not in (None, '') for f in ('api', 'url', 'base_url'))


class _Hinted(tuple):
    """(None, 'provider_alias') carrying the canonical id for doctor ("use the canonical name ...")."""

    def __new__(cls, endpoint, reason, canonical):
        value = super().__new__(cls, (endpoint, reason))
        value.canonical = canonical
        return value


class _Resolver:
    def __init__(self, config, catalog=None):
        self.config = config if isinstance(config, dict) else {}
        providers = self.config.get('providers')
        self.providers = providers if isinstance(providers, dict) else {}
        legacy = self.config.get('custom_providers')
        self.legacy = legacy if isinstance(legacy, list) else []
        self.legacy_malformed = legacy is not None and not isinstance(legacy, list)
        self.routes = []
        self.incomplete = None
        self.main = (None, 'no_provider')
        model = self.config.get('model')
        self.main_provider = _text(model.get('provider')) if isinstance(model, dict) else ''
        self.main_base = _text(model.get('base_url')) if isinstance(model, dict) else ''
        self.catalog = catalog
        self.needs_catalog = False

    def matches(self, name):
        """Every custom entry Hermes could select for ``name``: ``providers:`` by key or display ``name:``, the legacy
        ``custom_providers:`` list by ``name:`` / ``provider_key`` (runtime_provider_custom.py _match_new_style_provider,
        _match_legacy_custom_provider). Disabled and URL-less entries included. Items: (source, key, entry)."""
        found = []
        for key, entry in self.providers.items():
            display = entry.get('name') if isinstance(entry, dict) else None
            if name in _entry_idents(str(display or '') or str(key), str(key)):
                found.append(('providers', key, entry))
        for entry in self.legacy:
            if isinstance(entry, dict) and name in _entry_idents(entry.get('name'), entry.get('provider_key')):
                found.append(('custom_providers', None, entry))
        return found

    @staticmethod
    def agree(found):
        """(endpoint, reason) of custom entries that must all name one URL."""
        values = set()
        for _source, _key, entry in found:
            endpoint, reason = _entry_url(entry)
            if endpoint is None:
                return None, reason
            values.add(endpoint)
        return (values.pop(), None) if len(values) == 1 else (None, 'conflicting_url')

    def named(self, provider, base=None, kind='aux'):
        """A provider name other than auto/main (and an optional base_url) -> (endpoint, reason). ``kind``: 'main' (the
        main model), 'aux' (an auxiliary task) or 'other' (fallbacks, cron, delegation, MoA, aliases and the rest, whose
        handling of a built-in's base_url Sidecar does not rely on)."""
        if not isinstance(provider, str) or not provider.strip():
            return None, 'no_provider'
        name = _norm_name(provider)
        if name in _VIRTUAL:
            return None, 'unknown_provider'
        url = None
        if _text(base):
            url = normalize_endpoint(base)
            if url is None:
                return None, 'invalid_url'
        if self.legacy_malformed:
            return None, 'unsupported'   # Hermes skips a non-list custom_providers on some paths only
        found = self.matches(name)
        if any(not _enabled(entry) for _s, _k, entry in found):
            return None, 'disabled_provider'
        catalog = self.catalog
        if name in ('custom',) or name in _URL_ALIASES:
            if found:
                return None, 'conflicting_provider'
            return (url, None) if url else (None, 'no_url')
        if catalog is not None and name in catalog.providers:
            if provider != name:
                return _Hinted(None, 'provider_alias', name)      # the canonical id, spelled differently
            return self.builtin(name, url, base, kind, found)
        if catalog is not None and (name in catalog.aliases or name in catalog.other_names):
            if found:
                return None, 'conflicting_provider'
            target = catalog.aliases.get(name)
            return _Hinted(None, 'provider_alias', target) if target else (None, 'unknown_provider')
        if name.startswith('custom:'):
            suffix = name.split(':', 1)[1].strip()
            if not suffix:
                return None, 'no_url'
            if catalog is None:
                self.needs_catalog = True          # whether the suffix is a Hermes name is unknown
                return None, 'unknown_provider'
            if catalog.is_hermes_name(suffix):
                # Hermes's auxiliary path strips custom: and resolves the name (_normalize_aux_provider): custom:local
                # becomes the generic custom provider, custom:openrouter the built-in.
                return None, 'conflicting_provider'
        elif catalog is None:
            self.needs_catalog = True              # a bare name could be a built-in Sidecar cannot see
            return None, 'unknown_provider'
        if not found:
            return None, 'unknown_provider'
        value = self.agree(found)
        if value[0] is not None and url is not None and url != value[0]:
            return None, 'conflicting_url'
        return value

    def builtin(self, name, url, base, kind, found):
        """(endpoint, reason) of a Hermes built-in named by its canonical id. Only an entry under exactly that key may
        replace it, and only where Hermes honours it: the main model (runtime_provider_custom.py builtin_named_entries)
        and an auxiliary task outside the explicit branches. Each rule cites Hermes in docs/safety.md."""
        cls, reg = self.catalog.providers[name]
        exact = [item for item in found if item[0] == 'providers' and item[1] == name]
        if len(exact) != len(found):
            return None, 'conflicting_provider'
        replacing = [item for item in exact if _has_url(item[2])]
        if replacing:
            if cls == 'direct' or kind == 'other' or (kind == 'aux' and name in _EXPLICIT_AUX_BRANCH):
                return None, 'conflicting_provider'
            value = self.agree(replacing)
            if value[0] is not None and url is not None and url != value[0]:
                return None, 'conflicting_url'
            return value
        if cls == 'dynamic' or not reg:
            return None, 'dynamic_endpoint'
        main_same = self.main_provider == name
        main_base = normalize_endpoint(self.main_base) if main_same and self.main_base else None
        if main_same and self.main_base and main_base is None:
            return None, 'invalid_url'
        raw = _text(base).rstrip('/')
        if kind == 'other':
            # Hermes resolves these through resolve_runtime_provider with the route as the requested provider; whether
            # a base_url (the route's or the main model's) applies there was not relied on: only the registry URL.
            if (url is not None and url != reg) or (main_base is not None and main_base != reg):
                return None, 'conflicting_url'
            return reg, None
        if cls == 'oauth':
            # runtime_provider.py _pool_entry_mode_and_url + auth_codex.py _codex_pool_route_base_url: a pooled codex
            # credential takes model.base_url, the stored login does not; another base_url is ambiguous.
            if (url is not None and url != reg) or (main_base is not None and main_base != reg):
                return None, 'conflicting_url'
            return reg, None
        if cls == 'anthropic':
            if kind == 'main':
                # runtime_provider.py _anthropic_cfg_base_url: model.base_url only when _anthropic_base_url_override_ok.
                return (reg, None) if url is None else self._anthropic(url, raw, reg, self.catalog.anthropic_main_ok, reg)
            if url is not None:
                # agent/auxiliary_client.py _try_anthropic: an explicit base_url Hermes rejects builds no client.
                return self._anthropic(url, raw, reg, self.catalog.anthropic_aux_ok, None)
            if main_base is not None:
                # _try_anthropic: the main model's base_url when model.provider is literally anthropic.
                return self._anthropic(main_base, self.main_base.rstrip('/'), reg, self.catalog.anthropic_aux_ok, reg)
            return reg, None
        if cls == 'openrouter':
            if url is None or url == reg:
                return reg, None
            if kind == 'main' and _host_matches(url, 'openrouter.ai'):
                # runtime_provider.py _openrouter_should_use_pool: an openrouter.ai base_url is not a mirror (pool URL).
                return None, 'conflicting_url'
            return url, None   # runtime_provider_backends.py _resolve_openrouter_runtime (mirror); _try_openrouter override
        if cls == 'direct':
            # runtime_provider_custom.py expand_direct_api_alias: the main model ignores model.base_url, an aux route keeps
            # its own base_url.
            return (reg, None) if kind == 'main' or url is None else (url, None)
        # api_key: runtime_provider.py _api_key_provider_runtime honours model.base_url for the canonical id; elsewhere a
        # different base_url may be rewritten (auxiliary_client.py _resolve_api_key_branch, _to_openai_base_url): refused.
        if url is None or url == reg:
            return reg, None
        return (url, None) if kind == 'main' else (None, 'conflicting_url')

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

    def provider_route(self, name, kind='other'):
        """(base URL, None) of a provider name, or (None, reason)."""
        if not isinstance(name, str) or name.strip().lower() in _AUTO:
            return None, 'auto'
        if name.strip().lower() == 'main':
            return self.main_alias(None, kind)
        return self.named(name, None, kind)

    def provider_endpoint(self, name):
        return self.provider_route(name)[0]

    def main_alias(self, base, kind='aux'):
        """``provider: main`` on an auxiliary route: Hermes swaps in the main model's provider name and keeps the
        task's own base_url (agent/auxiliary_client.py _normalize_aux_provider). With no named main provider it becomes
        bare ``custom`` and can fall through to cloud keys: refused."""
        if self.main_provider.lower() in ('', 'auto', 'main', 'custom'):
            return None, 'main_not_pinned'
        return self.named(self.main_provider, base, 'other' if kind == 'other' else 'aux')

    def route(self, spec, inherit=(None, 'no_provider'), kind='other'):
        """A route dict ({provider, base_url, api_key}) or a provider name -> (endpoint, reason). ``inherit``: what an
        empty spec means. ``kind``: 'main' (the main model), 'aux' (an auxiliary task), 'delegation' (delegation and
        model aliases: a bare base_url is a direct endpoint) or 'other' (every other route)."""
        named_kind = 'main' if kind == 'main' else 'aux' if kind == 'aux' else 'other'
        if isinstance(spec, str):
            return self.provider_route(spec, named_kind)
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
            return self.main_alias(base or None, named_kind)
        if lower:
            return self.named(provider, base or None, named_kind)
        if not base:
            return inherit
        url = normalize_endpoint(base)
        if url is None:
            return None, 'invalid_url'
        if kind == 'main':
            # No provider: on a cloud host Hermes resolves the provider automatically (runtime_provider.py
            # _local_endpoint_bypass). Elsewhere the main turn uses the base_url, but with no main provider Hermes's
            # _discovery_chain_allowed('') keeps cloud discovery on for call_llm callers without a session and for the
            # auxiliary fallback ladder (agent/auxiliary_client.py): refused (final check), set model.provider: custom.
            return (None, 'auto') if any(_host_matches(url, h) for h in _BYPASS_CLOUD_HOSTS) else (None, 'no_provider')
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
        route = ({'key': key, 'endpoint': endpoint} if endpoint
                 else {'key': key, 'endpoint': None, 'reason': reason if reason in REASONS else 'no_provider'})
        canonical = getattr(value, 'canonical', None)
        if not endpoint and isinstance(canonical, str) and _KEY_RE.fullmatch(canonical):
            route['canonical'] = canonical   # plugin-side only: frame_value drops it
        self.routes.append(route)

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
        def slot_route(item):
            # hermes_cli/moa_config.py _clean_slot drops a slot's base_url and resolves the provider name alone.
            return (None, 'unsupported') if _text(item.get('base_url')) else self.route(item)
        aggregator = preset.get('aggregator')
        self.add(prefix + 'aggregator', slot_route(aggregator) if slot(aggregator) else (None, 'unknown_provider'))
        refs = preset.get('reference_models')
        refs = [refs] if isinstance(refs, dict) else refs if isinstance(refs, list) else []
        valid = [item for item in refs if slot(item)]
        if not valid:
            self.add(prefix + 'reference_models', (None, 'unknown_provider'))
        for index, item in enumerate(valid):
            self.add('%sreference_models[%d]' % (prefix, index), slot_route(item))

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
            value = self.route(spec if isinstance(spec, dict) else {'provider': 'auto'}, (None, 'auto'), kind='aux')
            if task == 'vision' and value[0] and not _text(_dict(spec).get('base_url')):
                # Hermes's vision path: an explicit provider that yields no client (no credentials) and has no task
                # base_url falls back to auto vision backends, OpenRouter, Nous Portal, DeepInfra, whether or not the
                # main provider is pinned (agent/auxiliary_client.py _resolve_call_client, _vision_auto_route).
                # Credentials are not visible here, so only a vision route with its own base_url is certain.
                value = (None, 'vision_fallback')
            self.add('auxiliary.' + task, value)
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
            elif cron_provider == self.main_provider:
                value = self.main   # resolve_runtime_provider(requested=<the main provider>): the main model's route
            else:
                value = self.named(cron_provider, None, 'other')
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
            # hermes_cli/model_switch.py _load_direct_aliases: a string is [provider/]model, a mapping has model and an
            # optional provider and base_url; the provider defaults to the main provider, then custom.
            if isinstance(target, str) and target.strip():
                prefix = target.split('/', 1)[0] if '/' in target else None
                self.add('model.aliases.%s' % name, self.named(prefix, None, 'other') if prefix else self.main)
            elif isinstance(target, dict) and _text(target.get('model')):
                spec = dict(target, provider=_text(target.get('provider')) or self.main_provider or 'custom')
                self.add('model.aliases.%s' % name, self.route(spec, (None, 'no_provider'), kind='delegation'))
            elif target not in (None, '', {}):
                self.add('model.aliases.%s' % name, (None, 'unsupported'))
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


def _plugins_stamp(home):
    """The plugin folders' mtimes and every manifest's mtime and size, so a manifest edited in place is noticed."""
    plugins = Path(home) / 'plugins'
    stamp = [_dir_stamp(plugins), _dir_stamp(plugins / 'model-providers')]
    try:
        for manifest in _manifests(home):
            st = os.stat(manifest)
            stamp.append((str(manifest), st.st_mtime_ns, st.st_size))
    except OSError:
        stamp.append('unreadable')
    return tuple(stamp)


class ProfileRoutes:
    """The routes of one profile home, re-read whenever its ``config.yaml`` changes (mtime or size)."""

    def __init__(self, home, default_aux=None, providers=_FROM_HERMES):
        self.providers = providers
        self.home = Path(home)
        self.path = self.home / 'config.yaml'
        self.default_aux = default_aux
        self._lock = threading.Lock()
        self._stamp = None
        self._value = None

    def current(self):
        try:
            stat = os.stat(self.path)
            stamp = (stat.st_mtime_ns, stat.st_size, _plugins_stamp(self.home))
        except OSError:
            return {'complete': False, 'routes': [], 'hash': None, 'incomplete': 'unreadable'}
        with self._lock:
            if self._stamp == stamp and self._value is not None:
                return self._value
        try:
            raw = self.path.read_bytes()
        except OSError:
            return {'complete': False, 'routes': [], 'hash': None, 'incomplete': 'unreadable'}
        value = resolve_routes(_load_yaml(raw), self.default_aux, providers=self.providers, home=self.home)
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
        elif r.get('reason') == 'provider_alias' and isinstance(r.get('canonical'), str):
            lines.append("  %s: no endpoint (provider_alias): use the canonical name '%s' in config.yaml"
                         % (r['key'], r['canonical']))
        else:
            lines.append('  %s: no endpoint (%s) [%s]; fix it in config.yaml'
                         % (r['key'], REASON_TEXT.get(r.get('reason'), 'not resolvable'), r.get('reason') or 'unresolved'))
    lines.append('  ' + ('%d route(s) without an endpoint refuse page content until fixed in config.yaml.' % len(unresolved)
                         if unresolved else 'All routes resolved; a grant must list each endpoint above.'))
    lines.append('  ' + HONEST_LIMITS)
    warning = hermes_version_warning(hermes_version())
    if warning:
        lines.append('  ' + warning)
    return '\n'.join(lines)
