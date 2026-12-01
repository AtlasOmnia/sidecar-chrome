# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R37 re-review (plugin 0.4.6): Sidecar accepts a model route only when it is certain where Hermes sends it, and
refuses everything ambiguous with a reason. A built-in is accepted only under its canonical registry id; aliases,
custom entries that match a built-in name (by key, display name or the legacy list), disabled entries, provider
entries Hermes's auxiliary path ignores, and base_url values Hermes may or may not use are refused. Each scenario
replays a reviewer's probe (N1-N6, #1-#6). Synthetic data only."""
import tempfile
import time
import os
import unittest
from pathlib import Path

from .helpers import plugin  # noqa: F401 - loads the plugin package under its test name
from .test_r37_friction import HERMES_AUX_TASKS, ENDPOINT
from .test_r37_providers import WITH_PREDICATES, FIXTURE, CODEX, ANTHROPIC, OPENROUTER
from sidecar_chrome_test_plugin import locality

try:
    import yaml
except ImportError:   # pragma: no cover - Hermes ships PyYAML
    yaml = None

REMOTE = 'https://proxy.example.com/v1'


def config(model, aux=None, **extra):
    tasks = {task: {'provider': 'custom', 'base_url': ENDPOINT, 'model': 'm'} for task in HERMES_AUX_TASKS + ('side_question',)}
    tasks.update(aux or {})
    value = {'model': model, 'auxiliary': tasks, 'delegation': {'provider': 'custom', 'base_url': ENDPOINT}}
    value.update(extra)
    return value


def routes(cfg, providers=WITH_PREDICATES, **kw):
    value = locality.resolve_routes(cfg, default_aux=HERMES_AUX_TASKS, providers=providers, **kw)
    return value, {r['key']: (r['endpoint'], r.get('reason')) for r in value['routes']}


def main(model, **kw):
    return routes(config(model, **kw))[1]['model']


def aux(spec, model=None, **kw):
    return routes(config(model or {'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT}, {'compression': spec}, **kw))[1][
        'auxiliary.compression']


class CanonicalIdsOnly(unittest.TestCase):
    """N1 / #1: an alias is never resolved; the fix names the canonical id."""

    def test_aliases_are_refused_on_every_route_kind(self):
        for alias in ('grok', 'claude', 'codex', 'chatgpt', 'google'):
            self.assertEqual(main({'default': 'm', 'provider': alias, 'base_url': ENDPOINT}), (None, 'provider_alias'), alias)
            self.assertEqual(main({'default': 'm', 'provider': alias}), (None, 'provider_alias'), alias)
            self.assertEqual(aux({'provider': alias, 'model': 'm'}), (None, 'provider_alias'), alias)
        _, by = routes(config({'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT},
                              fallback_providers=[{'provider': 'grok', 'model': 'm'}], cron={'model_provider': 'claude'}))
        self.assertEqual(by['fallback_providers[0]'], (None, 'provider_alias'))
        self.assertEqual(by['cron.model_provider'], (None, 'provider_alias'))

    def test_a_canonical_id_spelled_differently_is_an_alias(self):
        for spelling in ('DeepSeek', 'OpenAI-Codex', ' anthropic'):
            self.assertEqual(main({'default': 'm', 'provider': spelling})[1], 'provider_alias', spelling)

    def test_doctor_names_the_canonical_id(self):
        value, _ = routes(config({'default': 'm', 'provider': 'grok', 'base_url': ENDPOINT}))
        text = locality.doctor_text(value)
        self.assertIn("use the canonical name 'xai'", text)
        self.assertIn('provider_alias', locality.REASON_TEXT)
        self.assertNotIn('canonical', locality.frame_value(value)['routes'][0], 'the hint stays in the plugin')


class CustomEntriesThatMatchABuiltIn(unittest.TestCase):
    """N2, N5 / #3: Hermes looks custom entries up by key, display name and the legacy list."""

    def test_an_alias_matched_by_a_custom_entry_is_conflicting(self):
        shapes = ({'providers': {'gw': {'name': 'claude', 'base_url': REMOTE}}},
                  {'custom_providers': [{'name': 'Claude', 'base_url': REMOTE}]})
        for shape in shapes:
            self.assertEqual(main({'default': 'm', 'provider': 'claude'}, **shape), (None, 'conflicting_provider'), shape)
        self.assertEqual(main({'default': 'm', 'provider': 'codex'}, providers={'x': {'name': 'codex', 'base_url': REMOTE}}),
                         (None, 'conflicting_provider'))
        self.assertEqual(main({'default': 'm', 'provider': 'openai'}, providers={'gw': {'name': 'openai', 'base_url': REMOTE}}),
                         (None, 'conflicting_provider'))

    def test_a_canonical_id_matched_other_than_by_its_exact_key_is_conflicting(self):
        for shape in ({'providers': {'gw': {'name': 'deepseek', 'base_url': REMOTE}}},
                      {'providers': {'DeepSeek': {'base_url': REMOTE}}},
                      {'providers': {'custom:deepseek': {'base_url': REMOTE}}},
                      {'custom_providers': [{'name': 'deepseek', 'base_url': REMOTE}]}):
            self.assertEqual(main({'default': 'm', 'provider': 'deepseek'}, **shape), (None, 'conflicting_provider'), shape)
            self.assertEqual(aux({'provider': 'deepseek', 'model': 'm'}, **shape), (None, 'conflicting_provider'), shape)

    def test_the_exact_key_override_hermes_honours_still_works(self):
        providers = {'deepseek': {'base_url': ENDPOINT}}
        self.assertEqual(main({'default': 'm', 'provider': 'deepseek'}, providers=providers), (ENDPOINT, None))
        self.assertEqual(aux({'provider': 'deepseek', 'model': 'm'}, providers=providers), (ENDPOINT, None))
        tuning = {'deepseek': {'request_timeout_seconds': 30}}
        self.assertEqual(main({'default': 'm', 'provider': 'deepseek'}, providers=tuning), ('https://api.deepseek.com/v1', None))

    def test_custom_names_need_every_matching_entry_to_agree(self):
        providers = {'a': {'name': 'gpu-box', 'base_url': REMOTE}, 'gpu-box': {'base_url': ENDPOINT}}
        self.assertEqual(main({'default': 'm', 'provider': 'custom:gpu-box'}, providers=providers), (None, 'conflicting_url'))
        legacy = [{'name': 'box', 'base_url': REMOTE}]
        self.assertEqual(main({'default': 'm', 'provider': 'custom:box'}, providers={'box': {'base_url': ENDPOINT}},
                              custom_providers=legacy), (None, 'conflicting_url'))
        self.assertEqual(main({'default': 'm', 'provider': 'custom:box'}, providers={'box': {'base_url': ENDPOINT}}), (ENDPOINT, None))

    def test_local_server_aliases_and_custom_with_a_matching_entry_are_conflicting(self):
        legacy = [{'name': 'ollama', 'base_url': REMOTE}]
        self.assertEqual(main({'default': 'm', 'provider': 'ollama', 'base_url': ENDPOINT}, custom_providers=legacy),
                         (None, 'conflicting_provider'))
        self.assertEqual(main({'default': 'm', 'provider': 'vllm', 'base_url': ENDPOINT}, providers={'gpu': {'name': 'vllm', 'base_url': REMOTE}}),
                         (None, 'conflicting_provider'))
        self.assertEqual(main({'default': 'm', 'provider': 'ollama', 'base_url': ENDPOINT}), (ENDPOINT, None))

    def test_custom_prefix_on_a_built_in_name_is_conflicting(self):
        providers = {'openrouter': {'base_url': ENDPOINT}}
        self.assertEqual(main({'default': 'm', 'provider': 'custom:openrouter'}, providers=providers), (None, 'conflicting_provider'))
        self.assertEqual(main({'default': 'm', 'provider': 'custom:claude'}, providers={'claude': {'base_url': ENDPOINT}}),
                         (None, 'conflicting_provider'))
        # Differential finding: Hermes's auxiliary path turns custom:local into the generic custom provider.
        self.assertEqual(aux({'provider': 'custom:local', 'model': 'm'}, providers={'local': {'base_url': ENDPOINT}}),
                         (None, 'conflicting_provider'))

    def test_a_malformed_legacy_list_is_refused(self):
        self.assertEqual(main({'default': 'm', 'provider': 'custom:box'}, providers={'box': {'base_url': ENDPOINT}},
                              custom_providers={'box': {'base_url': REMOTE}}), (None, 'unsupported'))


class DisabledEntries(unittest.TestCase):
    """N3 / #4: a disabled entry that matches the route's provider never masks, nor is masked."""

    def test_disabled_entries_refuse_the_route(self):
        for providers in ({'deepseek': {'base_url': ENDPOINT, 'enabled': False}},
                          {'DeepSeek': {'base_url': ENDPOINT, 'enabled': False}},
                          {'deepseek': {'base_url': ENDPOINT, 'enabled': 'no'}},
                          {'DeepSeek': {'base_url': ENDPOINT, 'enabled': False}, 'deepseek': {'base_url': ENDPOINT}}):
            self.assertEqual(main({'default': 'm', 'provider': 'deepseek'}, providers=providers), (None, 'disabled_provider'), providers)
            self.assertEqual(aux({'provider': 'deepseek', 'model': 'm'}, providers=providers), (None, 'disabled_provider'), providers)
        self.assertEqual(main({'default': 'm', 'provider': 'custom:box'}, providers={'box': {'base_url': ENDPOINT, 'enabled': False}}),
                         (None, 'disabled_provider'))
        self.assertEqual(main({'default': 'm', 'provider': 'openrouter'}, providers={'OpenRouter': {'base_url': ENDPOINT, 'enabled': False}}),
                         (None, 'disabled_provider'))


class ExplicitAuxBranches(unittest.TestCase):
    """N4 / #2: Hermes's auxiliary path never consults a providers: entry for these four ids."""

    def test_an_entry_under_an_explicit_branch_id_is_conflicting_on_auxiliary_routes(self):
        for pid in ('openrouter', 'nous', 'openai-codex', 'xai-oauth'):
            providers = {pid: {'base_url': ENDPOINT}}
            self.assertEqual(aux({'provider': pid, 'model': 'm'}, providers=providers), (None, 'conflicting_provider'), pid)
            _, by = routes(config({'default': 'm', 'provider': pid}, {'compression': {'provider': 'main', 'model': 'm'}}, providers=providers))
            self.assertEqual(by['auxiliary.compression'], (None, 'conflicting_provider'), pid)
            self.assertEqual(by['model'], (ENDPOINT, None), 'the main model honours the exact key (Hermes rung 3)')

    def test_without_an_entry_the_built_in_url_stays(self):
        self.assertEqual(aux({'provider': 'openrouter', 'model': 'm'}), (OPENROUTER, None))
        self.assertEqual(aux({'provider': 'openai-codex', 'model': 'm'}), (CODEX, None))


class OtherRouteKinds(unittest.TestCase):
    """#5: fallback, cron and alias targets refuse a built-in whose endpoint a base_url may change."""

    def test_fallback_and_cron_refuse_a_base_url_dependent_built_in(self):
        model = {'default': 'm', 'provider': 'anthropic', 'base_url': 'https://res.example.azure.com/v1'}
        _, by = routes(config(model, fallback_providers=[{'provider': 'anthropic', 'model': 'm2'}], cron={'model_provider': 'anthropic'}))
        self.assertEqual(by['fallback_providers[0]'], (None, 'conflicting_url'))
        self.assertEqual(by['cron.model_provider'], by['model'], 'cron with the main provider resolves as the main model')
        model = {'default': 'm', 'provider': 'deepseek', 'base_url': REMOTE}
        _, by = routes(config(model, fallback_providers=['deepseek'], cron={'model_provider': 'deepseek'}))
        self.assertEqual(by['fallback_providers[0]'], (None, 'conflicting_url'))
        _, by = routes(config({'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT},
                              fallback_providers=[{'provider': 'deepseek', 'model': 'm', 'base_url': REMOTE}]))
        self.assertEqual(by['fallback_providers[0]'], (None, 'conflicting_url'))
        _, by = routes(config({'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT}, fallback_providers=['deepseek'],
                              providers={'deepseek': {'base_url': ENDPOINT}}))
        self.assertEqual(by['fallback_providers[0]'], (None, 'conflicting_provider'))
        _, by = routes(config({'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT}, fallback_providers=['deepseek']))
        self.assertEqual(by['fallback_providers[0]'], ('https://api.deepseek.com/v1', None))

    def test_model_aliases_dict_entries_are_checked(self):
        model = {'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT,
                 'aliases': {'cloud': {'model': 'x', 'provider': 'acme-cloud'}, 'same': {'model': 'y'}, 'short': 'acme-cloud/x'}}
        _, by = routes(config(model))
        self.assertEqual(by['model.aliases.cloud'], (None, 'unknown_provider'))
        self.assertEqual(by['model.aliases.same'], (None, 'no_url'), 'provider defaults to the main provider (custom), no base_url')
        self.assertEqual(by['model.aliases.short'], (None, 'unknown_provider'))

    def test_without_hermes_catalog_a_bare_name_never_matches_a_custom_entry(self):
        cfg = config({'default': 'm', 'provider': 'openrouter'}, providers={'custom:openrouter': {'base_url': ENDPOINT}})
        value, by = routes(cfg, providers=None)
        self.assertEqual(by['model'], (None, 'unknown_provider'))
        self.assertFalse(value['complete'])
        value, by = routes(config({'default': 'm', 'provider': 'box'}, providers={'box': {'base_url': ENDPOINT}}), providers=None)
        self.assertEqual(by['model'], (None, 'unknown_provider'))
        self.assertFalse(value['complete'])
        value, by = routes(config({'default': 'm', 'provider': 'custom:box'}, providers={'box': {'base_url': ENDPOINT}}), providers=None)
        self.assertEqual(by['model'], (None, 'unknown_provider'), 'whether box is a Hermes name is unknown')
        self.assertFalse(value['complete'])
        value, by = routes(config({'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT}), providers=None)
        self.assertEqual(by['model'], (ENDPOINT, None))
        self.assertTrue(value['complete'], 'custom with a base_url needs no catalog')


class VisionFallback(unittest.TestCase):
    """Found while verifying the differential: when auxiliary.vision names a provider without a base_url of its own and
    that provider has no credentials, Hermes falls back to auto vision backends (the main provider, then OpenRouter,
    Nous Portal, DeepInfra; agent/auxiliary_client.py _resolve_call_client, _vision_auto_route) without checking the
    main provider is pinned. Credentials are not visible to Sidecar, so such a vision route is refused."""

    def vision(self, spec):
        cfg = config({'default': 'm', 'provider': 'openai-codex'}, {'vision': dict(spec, model='m')},
                     providers={'gpu-box': {'base_url': ENDPOINT}})
        return routes(cfg)[1]['auxiliary.vision']

    def test_a_vision_route_without_its_own_base_url_is_refused(self):
        for spec in ({'provider': 'openrouter'}, {'provider': 'xai-oauth'}, {'provider': 'openai-codex'},
                     {'provider': 'custom:gpu-box'}, {'provider': 'main'}, {'provider': 'deepseek'}):
            self.assertEqual(self.vision(spec), (None, 'vision_fallback'), spec)

    def test_a_vision_route_with_its_own_base_url_keeps_its_endpoint(self):
        self.assertEqual(self.vision({'provider': 'custom', 'base_url': ENDPOINT}), (ENDPOINT, None))
        self.assertEqual(self.vision({'provider': 'custom:gpu-box', 'base_url': ENDPOINT}), (ENDPOINT, None))
        self.assertEqual(self.vision({'base_url': ENDPOINT, 'api_key': 'k'}), (ENDPOINT, None))
        # Other tasks are not affected: their explicit-provider fallback stays on checked routes.
        cfg = config({'default': 'm', 'provider': 'openai-codex'}, {'compression': {'provider': 'openrouter', 'model': 'm'}})
        self.assertEqual(routes(cfg)[1]['auxiliary.compression'], (OPENROUTER, None))

    def test_doctor_explains_it(self):
        self.assertIn('vision', locality.REASON_TEXT['vision_fallback'])
        self.assertIn('base_url', locality.REASON_TEXT['vision_fallback'])


class FinalCheck(unittest.TestCase):
    """Final check: a main model without a provider (final check #1) and MoA slots with a base_url (final check F1)."""

    def test_a_main_model_without_a_provider_is_refused(self):
        # Hermes's _discovery_chain_allowed('') keeps cloud discovery on for call_llm callers without a session and
        # for the fallback ladder, so a base_url without model.provider is not certain.
        for model in ({'default': 'm', 'base_url': ENDPOINT}, {'default': 'm', 'base_url': ENDPOINT, 'provider': ''}):
            value, by = routes(config(model))
            self.assertEqual(by['model'], (None, 'no_provider'), model)
        self.assertIn('model.provider: custom', locality.REASON_TEXT['no_provider'])
        self.assertEqual(main({'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT}), (ENDPOINT, None))

    def test_a_moa_slot_with_a_base_url_is_refused(self):
        # hermes_cli/moa_config.py _clean_slot drops a slot's base_url; the provider name alone decides.
        preset = {'aggregator': {'provider': 'custom', 'base_url': ENDPOINT, 'model': 'm'},
                  'reference_models': [{'provider': 'custom:gpu-box', 'model': 'm'}, {'provider': 'ollama', 'base_url': ENDPOINT, 'model': 'm'}]}
        cfg = config({'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT}, providers={'gpu-box': {'base_url': ENDPOINT}},
                     moa={'active_preset': 'p', 'presets': {'p': preset}})
        by = routes(cfg)[1]
        self.assertEqual(by['moa.presets.p.aggregator'], (None, 'unsupported'))
        self.assertEqual(by['moa.presets.p.reference_models[0]'], (ENDPOINT, None))
        self.assertEqual(by['moa.presets.p.reference_models[1]'], (None, 'unsupported'))


class SupportedMailProfile(unittest.TestCase):
    """Keep this supported: a codex main model with every other route on this computer."""

    def test_codex_main_and_every_other_route_local_is_complete(self):
        local = {'provider': 'custom', 'base_url': ENDPOINT, 'model': 'local/model'}
        cfg = {'model': {'default': 'gpt-5.5', 'provider': 'openai-codex', 'base_url': CODEX},
               'auxiliary': {task: dict(local) for task in HERMES_AUX_TASKS + ('side_question',)},
               'delegation': dict(local),
               # cron.model_provider names a provider only: pinned through a providers: entry with the same base_url.
               'providers': {'gpu-box': {'base_url': ENDPOINT}},
               'cron': {'model_provider': 'custom:gpu-box'}}
        value, by = routes(cfg)
        self.assertTrue(value['complete'])
        self.assertEqual(by.pop('model'), (CODEX, None))
        self.assertEqual(set(by.values()), {(ENDPOINT, None)})
        self.assertIn('cron.model_provider', by)
        self.assertIn('delegation', by)
        self.assertEqual(len([k for k in by if k.startswith('auxiliary.')]), len(HERMES_AUX_TASKS) + 1)


class ProviderPluginManifests(unittest.TestCase):
    """N6 / #6b: manifests are parsed as YAML; an unreadable one counts as a provider plugin; edits are noticed."""

    def write(self, home, text, raw=None):
        folder = Path(home) / 'plugins' / 'acme'
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / 'plugin.yaml'
        path.write_bytes(raw if raw is not None else text.encode('utf-8'))
        return path

    @unittest.skipUnless(yaml, 'needs PyYAML')
    def test_every_yaml_spelling_hermes_accepts_is_a_provider_plugin(self):
        spellings = ('"kind": model-provider\n', 'kind : model-provider\n', '{kind: model-provider, name: acme}\n',
                     'name: acme\nkind: !!str model-provider\n', 'kind: >-\n  model-provider\n', '\ufeffkind: model-provider\n')
        for text in spellings:
            with tempfile.TemporaryDirectory() as home:
                self.write(home, text)
                self.assertTrue(locality.home_has_provider_plugins(home), repr(text))
        for text in ('kind: standalone\n', 'name: acme\n'):
            with tempfile.TemporaryDirectory() as home:
                self.write(home, text)
                self.assertFalse(locality.home_has_provider_plugins(home), repr(text))
        for raw in (b'kind: [unclosed\n', b'\xff\xfe\x00bad', b'- just\n- a list\n'):
            with tempfile.TemporaryDirectory() as home:
                self.write(home, None, raw)
                self.assertTrue(locality.home_has_provider_plugins(home), raw)

    @unittest.skipUnless(yaml, 'needs PyYAML')
    def test_editing_a_manifest_in_place_is_noticed(self):
        with tempfile.TemporaryDirectory() as home:
            Path(home, 'config.yaml').write_text(yaml.safe_dump({'model': {'default': 'm', 'provider': 'openai-codex'}}))
            manifest = self.write(home, 'kind: standalone\n')
            plugins_mtime = os.stat(Path(home) / 'plugins').st_mtime_ns
            routes_ = locality.ProfileRoutes(home, default_aux=())
            first = routes_.current()
            time.sleep(0.01)
            manifest.write_text('kind: model-provider\n')
            later = time.time_ns() + 10 ** 9
            os.utime(manifest, ns=(later, later))
            os.utime(Path(home) / 'plugins', ns=(plugins_mtime, plugins_mtime))
            os.utime(Path(home) / 'plugins' / 'acme', ns=(plugins_mtime, plugins_mtime))
            self.assertIsNot(routes_.current(), first)


class Wording(unittest.TestCase):
    """N9a / #6c: the fix sentences match the rules (a built-in under its canonical name can be allowed)."""

    def test_pin_model_route_and_the_skill_match_the_rules(self):
        from sidecar_chrome_test_plugin import refusal_fixes
        from .test_r37_friction import FIXES_MJS, SAFETY
        text = refusal_fixes.FIXES['pin_model_route']
        self.assertNotIn('never allowed', text)
        self.assertIn('canonical name', text)
        self.assertIn(text, FIXES_MJS.read_text(encoding='utf-8'))
        skill = (SAFETY.parents[1] / 'plugins' / 'atlas-sidecar-chrome' / 'skills' / 'chrome-guidance' / 'SKILL.md').read_text(encoding='utf-8')
        self.assertIn('provider_alias', skill)
        self.assertIn('canonical provider name', skill)
        endpoint = refusal_fixes.FIXES['allow_model_endpoint']
        self.assertIn('an alias, a disabled or conflicting provider entry', endpoint)
        self.assertNotIn('never allowed', endpoint)


class HermesVersion(unittest.TestCase):
    """N9c / #6c: the traced Hermes version is stated and doctor warns outside it."""

    def test_doctor_warns_outside_the_traced_range(self):
        self.assertTrue(locality.TRACED_HERMES_VERSIONS)
        self.assertIsNone(locality.hermes_version_warning(locality.TRACED_HERMES_VERSIONS[0]))
        warning = locality.hermes_version_warning('9.9.9')
        self.assertIn('9.9.9', warning)
        self.assertIn(locality.TRACED_HERMES_VERSIONS[0], warning)
        self.assertIn('could not be read', locality.hermes_version_warning(None))


if __name__ == '__main__':
    unittest.main()
