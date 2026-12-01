# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""The Hermes provider catalog as a test fixture (Hermes v0.23.5, each entry cited), so route tests are deterministic
with or without Hermes on the path. test_r37_providers.AgainstHermes checks it against Hermes's live registry."""
from urllib.parse import urlsplit

CODEX = 'https://chatgpt.com/backend-api/codex'
ANTHROPIC = 'https://api.anthropic.com'
OPENROUTER = 'https://openrouter.ai/api/v1'
OPENAI = 'https://api.openai.com/v1'
# The provider catalog Hermes v0.23.5 builds at runtime (locality.hermes_catalog), as a fixture. Citations:
FIXTURE = {
    'providers': {
        # hermes_cli/auth_constants.py:74 DEFAULT_CODEX_BASE_URL; hermes_cli/auth.py:180; auth_codex.py:71 (env override)
        'openai-codex': ('oauth', CODEX),
        # auth_constants.py:75; auth.py:182-184; auth_xai.py:410
        'xai-oauth': ('oauth', 'https://api.x.ai/v1'),
        # auth_constants.py:84; auth.py:185; auth_qwen.py:114
        'qwen-oauth': ('oauth', 'https://portal.qwen.ai/v1'),
        # auth.py:210; runtime_provider.py:395-409 (a non-Anthropic model.base_url is replaced by api.anthropic.com)
        'anthropic': ('anthropic', ANTHROPIC),
        # hermes_constants.py:1437; runtime_provider_backends.py:116-143 (model.base_url is an OpenRouter mirror)
        'openrouter': ('openrouter', OPENROUTER),
        # hermes_cli/runtime_provider_custom.py:798-815 expand_direct_api_alias
        'openai': ('direct', OPENAI),
        # auth.py:181, 218, 219 (registry api_key rows; runtime_provider.py:1076-1100 honours model.base_url)
        'openai-api': ('api_key', OPENAI),
        'deepseek': ('api_key', 'https://api.deepseek.com/v1'),
        'xai': ('api_key', 'https://api.x.ai/v1'),
        # plugins/model-providers/google/api_key.py:108-111 (bundled plugin profile, api_key)
        'gemini': ('api_key', 'https://generativelanguage.googleapis.com/v1beta'),
        # auth.py:177-179 (per-account portal URL), 191 (key-dependent), 200 (region), 237, 241, 242; runtime_provider.py:1172
        'nous': ('dynamic', None), 'kimi-coding': ('dynamic', None), 'minimax-oauth': ('dynamic', None),
        'bedrock': ('dynamic', None), 'vertex': ('dynamic', None), 'azure-foundry': ('dynamic', None),
    },
    # hermes_cli/auth.py _PROVIDER_ALIASES; plugins/model-providers/openai-codex/__init__.py:7 (codex)
    'aliases': {'google': 'gemini', 'claude': 'anthropic', 'grok': 'xai', 'codex': 'openai-codex', 'chatgpt': 'openai-codex'},
    # hermes_cli/auth.py _PROVIDER_ALIASES entries that map to the generic custom provider
    'other_names': ('local', 'ollama', 'vllm', 'llamacpp', 'llama.cpp', 'llama-cpp'),
}


def _url_parts(url):
    parts = urlsplit(url.strip().lower())
    return (parts.hostname or ''), parts.path.rstrip('/')


def anthropic_main_ok(url):
    """Test mirror of hermes_cli/runtime_provider.py:395-403 _anthropic_base_url_override_ok (checked below)."""
    host, path = _url_parts(url)
    if not host:
        return False
    if host == 'api.anthropic.com' or host.endswith(('.anthropic.com', '.claude.com', '.azure.com')):
        return True
    if host in ('api.x.ai', 'api.meta.ai', 'api.actual.inc', 'api.router.com') or host == 'api.openai.com' \
            or host.endswith('.api.openai.com'):
        return False   # runtime_provider.py:128-131, 156 (host-mandated api modes)
    return path.endswith(('/anthropic', '/anthropic/v1')) or (host == 'api.kimi.com' and '/coding' in url.lower())


def anthropic_aux_ok(url):
    """Test mirror of agent/auxiliary_client.py:1049-1063 _is_anthropic_compatible_host."""
    host, path = _url_parts(url)
    return host == 'api.anthropic.com' or path.endswith(('/anthropic', '/anthropic/v1'))


WITH_PREDICATES = dict(FIXTURE, anthropic_main_ok=anthropic_main_ok, anthropic_aux_ok=anthropic_aux_ok)


def resolve_routes(config, *args, **kw):
    """locality.resolve_routes with the fixture catalog unless a test names another."""
    from sidecar_chrome_test_plugin import locality
    kw.setdefault('providers', WITH_PREDICATES)
    return locality.resolve_routes(config, *args, **kw)


CATALOG = WITH_PREDICATES
