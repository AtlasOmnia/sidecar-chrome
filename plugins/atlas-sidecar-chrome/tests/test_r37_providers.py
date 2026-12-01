# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R37 regression fix (plugin 0.4.6): a built-in named or OAuth provider resolves to the endpoint Hermes actually calls,
instead of being refused outright. Built-in providers come from Hermes's own registry at runtime; these tests use a
fixture with the same entries (each cited) and, when Hermes is importable, check the fixture against the registry.
Per-account, region- or key-dependent and virtual providers stay refused, as do unknown and third-party plugin
providers. Synthetic data only."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from .helpers import plugin  # noqa: F401 - loads the plugin package under its test name
from .test_r37_friction import HERMES_AUX_TASKS, ENDPOINT, failing, NODE
from sidecar_chrome_test_plugin import locality

from .provider_fixture import (CODEX, ANTHROPIC, OPENROUTER, OPENAI, FIXTURE, WITH_PREDICATES,  # noqa: F401
                               anthropic_main_ok, anthropic_aux_ok)


def profile(model, **aux):
    tasks = {task: {'provider': 'custom:gpu-box', 'model': 'm'} for task in HERMES_AUX_TASKS + ('side_question',)}
    tasks['vision'] = {'provider': 'custom:gpu-box', 'model': 'm', 'base_url': ENDPOINT}   # vision needs its own base_url
    tasks.update(aux)
    return {'model': model, 'providers': {'gpu-box': {'base_url': ENDPOINT}}, 'auxiliary': tasks, 'delegation': {'provider': 'custom:gpu-box'}}


def by_key(config, **kw):
    kw.setdefault('providers', WITH_PREDICATES)
    value = locality.resolve_routes(config, default_aux=HERMES_AUX_TASKS, **kw)
    return value, {r['key']: (r['endpoint'], r.get('reason')) for r in value['routes']}


class NamedProviders(unittest.TestCase):
    def test_openai_codex_with_and_without_its_base_url(self):
        # The real mail profile: provider openai-codex with base_url equal to Hermes's codex endpoint.
        for model in ({'default': 'm', 'provider': 'openai-codex', 'base_url': CODEX},
                      {'default': 'm', 'provider': 'openai-codex', 'base_url': CODEX + '/'},
                      {'default': 'm', 'provider': 'openai-codex'}):
            value, by = by_key(profile(model))
            self.assertEqual(by['model'], (CODEX, None), model)
            self.assertTrue(value['complete'])
        # Re-review N1: an alias is never resolved, even one Hermes maps to the same provider.
        self.assertEqual(by_key(profile({'default': 'm', 'provider': 'codex'}))[1]['model'], (None, 'provider_alias'))
        # A different base_url: Hermes uses it on one path (pooled credential) and not another (stored login).
        _, by = by_key(profile({'default': 'm', 'provider': 'openai-codex', 'base_url': 'https://proxy.example.com/codex'}))
        self.assertEqual(by['model'], (None, 'conflicting_url'))
        _, by = by_key(profile({'default': 'm', 'provider': 'custom:gpu-box'}, compression={'provider': 'openai-codex', 'model': 'm'}))
        self.assertEqual(by['auxiliary.compression'], (CODEX, None))

    def test_anthropic_with_a_stale_local_base_url_is_api_anthropic_com(self):
        # Reviewer finding 5 stays fixed: Hermes sends this to api.anthropic.com, never to the local URL.
        _, by = by_key(profile({'default': 'm', 'provider': 'anthropic', 'base_url': ENDPOINT}))
        self.assertEqual(by['model'], (ANTHROPIC, None))
        self.assertNotEqual(by['model'][0], ENDPOINT)
        _, by = by_key(profile({'default': 'm', 'provider': 'claude'}))
        self.assertEqual(by['model'], (None, 'provider_alias'))
        # An Anthropic-protocol base_url is honoured by Hermes, so it is the endpoint.
        for url in ('https://gateway.example.com/anthropic', 'https://eu.api.anthropic.com'):
            _, by = by_key(profile({'default': 'm', 'provider': 'anthropic', 'base_url': url}))
            self.assertEqual(by['model'], (url, None), url)
        _, by = by_key(profile({'default': 'm', 'provider': 'custom:gpu-box'}, vision={'provider': 'anthropic', 'model': 'm', 'base_url': ENDPOINT}))
        self.assertEqual(by['auxiliary.vision'], (None, 'conflicting_url'), 'an aux base_url Hermes refuses is refused')
        # The aux path reads the main model's base_url under its own (narrower) predicate.
        _, by = by_key(profile({'default': 'm', 'provider': 'anthropic', 'base_url': 'https://res.example.azure.com/v1'},
                               compression={'provider': 'anthropic', 'model': 'm'}))
        self.assertEqual(by['model'], ('https://res.example.azure.com/v1', None))
        self.assertEqual(by['auxiliary.compression'], (ANTHROPIC, None))
        # Without Hermes's own predicate, only api.anthropic.com is certain.
        _, by = by_key(profile({'default': 'm', 'provider': 'anthropic', 'base_url': ENDPOINT}), providers=FIXTURE)
        self.assertEqual(by['model'], (None, 'conflicting_url'))
        _, by = by_key(profile({'default': 'm', 'provider': 'anthropic', 'base_url': ANTHROPIC + '/'}), providers=FIXTURE)
        self.assertEqual(by['model'], (ANTHROPIC, None))

    def test_openrouter_and_other_named_providers_on_aux_routes_and_fallbacks(self):
        config = profile({'default': 'm', 'provider': 'custom:gpu-box'}, compression={'provider': 'openrouter', 'model': 'x'})
        config['fallback_providers'] = [{'provider': 'openrouter', 'model': 'x'}, 'deepseek']
        _, by = by_key(config)
        self.assertEqual(by['auxiliary.compression'], (OPENROUTER, None))
        self.assertEqual(by['fallback_providers[0]'], (OPENROUTER, None))
        self.assertEqual(by['fallback_providers[1]'], ('https://api.deepseek.com/v1', None))
        for provider, url in (('xai', 'https://api.x.ai/v1'), ('xai-oauth', 'https://api.x.ai/v1'),
                              ('gemini', 'https://generativelanguage.googleapis.com/v1beta'),
                              ('qwen-oauth', 'https://portal.qwen.ai/v1'), ('openai', OPENAI)):
            _, by = by_key(profile({'default': 'm', 'provider': provider}))
            self.assertEqual(by['model'], (url, None), provider)
        for alias in ('grok', 'google'):
            self.assertEqual(by_key(profile({'default': 'm', 'provider': alias}))[1]['model'], (None, 'provider_alias'), alias)
        # Main model: OpenRouter takes model.base_url as a mirror, API-key providers take their own model.base_url,
        # and provider: openai ignores it (expand_direct_api_alias); on an aux route openai keeps the task's base_url.
        _, by = by_key(profile({'default': 'm', 'provider': 'openrouter', 'base_url': 'https://mirror.example.com/v1'}))
        self.assertEqual(by['model'], ('https://mirror.example.com/v1', None))
        _, by = by_key(profile({'default': 'm', 'provider': 'deepseek', 'base_url': 'https://deepseek.example.com/v1'}))
        self.assertEqual(by['model'], ('https://deepseek.example.com/v1', None))
        _, by = by_key(profile({'default': 'm', 'provider': 'openai', 'base_url': ENDPOINT}))
        self.assertEqual(by['model'], (OPENAI, None))
        _, by = by_key(profile({'default': 'm', 'provider': 'custom:gpu-box'}, mcp={'provider': 'openai', 'model': 'm', 'base_url': ENDPOINT}))
        self.assertEqual(by['auxiliary.mcp'], (ENDPOINT, None))
        _, by = by_key(profile({'default': 'm', 'provider': 'custom:gpu-box'}, mcp={'provider': 'deepseek', 'model': 'm', 'base_url': ENDPOINT}))
        self.assertEqual(by['auxiliary.mcp'], (None, 'conflicting_url'))

    def test_dynamic_virtual_unknown_and_plugin_providers_stay_refused(self):
        for provider in ('nous', 'kimi-coding', 'minimax-oauth', 'bedrock', 'vertex', 'azure-foundry'):
            _, by = by_key(profile({'default': 'm', 'provider': provider}))
            self.assertEqual(by['model'], (None, 'dynamic_endpoint'), provider)
        for provider in ('moa', 'acme-plugin', 'custom:nowhere'):
            _, by = by_key(profile({'default': 'm', 'provider': provider, 'base_url': ENDPOINT}))
            self.assertEqual(by['model'], (None, 'unknown_provider'), provider)
        self.assertIn('dynamic_endpoint', locality.REASON_TEXT)

    def test_a_providers_entry_still_wins_and_a_tuning_only_block_keeps_the_built_in(self):
        config = profile({'default': 'm', 'provider': 'openrouter'})
        config['providers']['openrouter'] = {'base_url': ENDPOINT}
        self.assertEqual(by_key(config)[1]['model'], (ENDPOINT, None))
        config['providers']['openrouter'] = {'request_timeout_seconds': 30}
        self.assertEqual(by_key(config)[1]['model'], (OPENROUTER, None))
        # Hermes reads api, then url, then base_url: fields that disagree are refused.
        config['providers']['openrouter'] = {'url': ENDPOINT, 'base_url': 'https://other.example.com/v1'}
        self.assertEqual(by_key(config)[1]['model'], (None, 'conflicting_url'))
        # custom:openrouter is not the built-in's key, but Hermes matches it on some paths: refused (re-review N2).
        config['providers'] = {'gpu-box': {'base_url': ENDPOINT}, 'custom:openrouter': {'base_url': ENDPOINT}}
        self.assertEqual(by_key(config)[1]['model'], (None, 'conflicting_provider'))

    def test_a_profile_with_its_own_provider_plugins_trusts_no_built_in(self):
        with tempfile.TemporaryDirectory() as home:
            config = profile({'default': 'm', 'provider': 'openai-codex', 'base_url': CODEX})
            self.assertEqual(by_key(config, home=home)[1]['model'], (CODEX, None))
            (Path(home) / 'plugins' / 'sidecar').mkdir(parents=True)
            (Path(home) / 'plugins' / 'sidecar' / 'plugin.yaml').write_text('name: sidecar\nkind: standalone\n')
            if importlib.util.find_spec('yaml') is None:
                # Without PyYAML (Hermes ships it) no manifest can be parsed: every one counts as a provider plugin.
                self.assertEqual(by_key(config, home=home)[1]['model'], (None, 'unknown_provider'))
                return
            self.assertEqual(by_key(config, home=home)[1]['model'], (CODEX, None))
            (Path(home) / 'plugins' / 'acme').mkdir()
            (Path(home) / 'plugins' / 'acme' / 'plugin.yaml').write_text('name: acme\nkind: model-provider\n')
            self.assertEqual(by_key(config, home=home)[1]['model'], (None, 'unknown_provider'))
            self.assertEqual(by_key(profile({'default': 'm', 'provider': 'custom:gpu-box'}), home=home)[1]['model'], (ENDPOINT, None))

    def test_without_hermes_provider_catalog_named_providers_make_the_list_incomplete(self):
        config = profile({'default': 'm', 'provider': 'openai-codex', 'base_url': CODEX})
        value = locality.resolve_routes(config, default_aux=HERMES_AUX_TASKS, providers=None)
        self.assertEqual({r['key']: r.get('reason') for r in value['routes']}['model'], 'unknown_provider')
        self.assertFalse(value['complete'])
        self.assertEqual(value['incomplete'], 'hermes_defaults_unknown')
        # A profile on custom with a base_url everywhere does not need the catalog; a custom:<name> does (re-review).
        plain = {'model': {'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT},
                 'auxiliary': {t: {'provider': 'custom', 'base_url': ENDPOINT} for t in HERMES_AUX_TASKS + ('side_question',)}}
        self.assertTrue(locality.resolve_routes(plain, default_aux=HERMES_AUX_TASKS, providers=None)['complete'])
        self.assertFalse(locality.resolve_routes(profile({'default': 'm', 'provider': 'custom:gpu-box'}), default_aux=HERMES_AUX_TASKS,
                                                 providers=None)['complete'])

    @unittest.skipUnless(NODE, 'needs Node to run the extension verdict')
    def test_an_allowlisted_codex_endpoint_passes_the_extension_check(self):
        value, _ = by_key(profile({'default': 'm', 'provider': 'openai-codex', 'base_url': CODEX}))
        self.assertEqual(failing(value, [ENDPOINT, CODEX]), [])
        self.assertEqual([r['key'] for r in failing(value, [ENDPOINT])], ['model'])


def _hermes():
    try:
        import hermes_cli.auth  # noqa: F401
        return True
    except Exception:   # noqa: BLE001 - Hermes not on sys.path in a plain venv
        return False


@unittest.skipUnless(_hermes(), 'needs hermes-agent on sys.path')
class AgainstHermes(unittest.TestCase):
    def test_the_fixture_matches_hermes_catalog(self):
        catalog = locality.hermes_catalog()
        self.assertIsNotNone(catalog)
        for name, expected in FIXTURE['providers'].items():
            self.assertEqual(catalog.lookup(name), expected, name)
        for alias, name in FIXTURE['aliases'].items():
            self.assertEqual(catalog.lookup(alias), FIXTURE['providers'][name], alias)
        self.assertLessEqual(set(FIXTURE['other_names']), set(catalog.other_names))
        self.assertIsNone(catalog.lookup('acme-plugin'))

    def test_the_anthropic_predicates_are_hermes_own_and_the_test_mirrors_match(self):
        from hermes_cli.runtime_provider import _anthropic_base_url_override_ok
        from agent.auxiliary_client import _is_anthropic_compatible_host
        catalog = locality.hermes_catalog()
        for url in (ENDPOINT, 'https://gateway.example.com/anthropic', 'https://gateway.example.com/anthropic/v1', 'https://eu.api.anthropic.com',
                    'https://x.claude.com', 'https://res.openai.azure.com/v1', 'https://api.kimi.com/coding/v1', 'https://api.openai.com/v1',
                    'https://api.x.ai/anthropic', 'https://api.anthropic.com.attacker.test', 'https://proxy.test/api.anthropic.com/v1'):
            self.assertEqual(catalog.anthropic_main_ok(url), bool(_anthropic_base_url_override_ok(url)), url)
            self.assertEqual(catalog.anthropic_aux_ok(url), bool(_is_anthropic_compatible_host(url)), url)
            self.assertEqual(anthropic_main_ok(url), bool(_anthropic_base_url_override_ok(url)), url)
            self.assertEqual(anthropic_aux_ok(url), bool(_is_anthropic_compatible_host(url)), url)

    def test_resolution_with_hermes_registry_matches_the_fixture(self):
        for model in ({'default': 'm', 'provider': 'openai-codex', 'base_url': CODEX}, {'default': 'm', 'provider': 'openrouter'},
                      {'default': 'm', 'provider': 'anthropic', 'base_url': ENDPOINT}, {'default': 'm', 'provider': 'google'},
                      {'default': 'm', 'provider': 'nous'}, {'default': 'm', 'provider': 'acme-plugin'}):
            config = profile(model)
            live = locality.resolve_routes(config, default_aux=HERMES_AUX_TASKS)
            self.assertEqual(live['routes'], by_key(config)[0]['routes'], model)


if __name__ == '__main__':
    unittest.main()
