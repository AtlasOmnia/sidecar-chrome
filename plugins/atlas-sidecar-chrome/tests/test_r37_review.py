# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R37 review fixes (plugin 0.4.6): no exempt routes, base_url honoured only where Hermes sends the call there, the
routes the first cut missed, fail-closed route lists, model-facing route data without hosts, the reworded endpoint fix,
and script refusals with the same fix. Each case mirrors a reviewer's probe. Synthetic data only."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from .helpers import plugin  # noqa: F401 - loads the plugin package under its test name
from .test_r37_friction import HERMES_AUX_TASKS, ENDPOINT, CLOUD, SAFETY, failing, NODE
from .provider_fixture import CATALOG, resolve_routes
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import client as script_client
from sidecar_chrome_test_plugin import locality, refusal_fixes

SKILL = SAFETY.parents[1] / 'plugins' / 'atlas-sidecar-chrome' / 'skills' / 'chrome-guidance' / 'SKILL.md'
OTHER_LOCAL = 'http://127.0.0.1:11434/v1'


def pinned(**aux_overrides):
    """Every route (main, delegation, every Hermes aux task and side_question) pinned to ENDPOINT via a providers: entry."""
    local = {'provider': 'custom:gpu-box', 'model': 'local/model'}
    aux = {task: dict(local) for task in HERMES_AUX_TASKS + ('side_question',)}
    aux['vision'] = dict(local, base_url=ENDPOINT)   # re-review: vision needs its own base_url (vision_fallback)
    aux.update(aux_overrides)
    return {'model': {'default': 'local/model', 'provider': 'custom:gpu-box', 'base_url': ENDPOINT},
            'providers': {'gpu-box': {'base_url': ENDPOINT}, 'cloud': {'base_url': CLOUD}},
            'auxiliary': aux, 'delegation': {'provider': 'custom:gpu-box'}}


def routes_of(config, default_aux=HERMES_AUX_TASKS):
    value = resolve_routes(config, default_aux=default_aux)
    return value, {r['key']: (r['endpoint'], r.get('reason')) for r in value['routes']}


def passes(config):
    """What the probes asked: would a grant allowing only ENDPOINT let page content through?"""
    value, by = routes_of(config)
    return value['complete'] and all(endpoint == ENDPOINT for endpoint, _ in by.values())


class NoExemptions(unittest.TestCase):
    def test_disabled_title_generation_and_its_fallback_chain_are_checked(self):
        # Probe F1: llm.oneshot / run_oneshot use auxiliary.title_generation whatever `enabled` says.
        self.assertTrue(passes(pinned()))
        for spec in ({'enabled': False, 'provider': 'openrouter', 'model': 'x'},
                     {'enabled': False, 'provider': 'auto', 'fallback_chain': [{'provider': 'openrouter', 'model': 'x'}]}):
            value, by = routes_of(pinned(title_generation=spec))
            self.assertFalse(passes(pinned(title_generation=spec)), spec)
            self.assertIn('auxiliary.title_generation', by)
            self.assertNotIn('exempt', value)
        _, by = routes_of(pinned(title_generation={'enabled': False, 'provider': 'custom:gpu-box', 'model': 'm',
                                                   'fallback_chain': [{'provider': 'openrouter', 'model': 'x'}]}))
        self.assertNotEqual(by['auxiliary.title_generation.fallback_chain[0]'][0], ENDPOINT)

    def test_safety_doc_has_no_exempt_row_and_says_so(self):
        text = SAFETY.read_text(encoding='utf-8')
        rows = [line for line in text.splitlines() if line.startswith('| `')]
        self.assertTrue(rows)
        self.assertFalse([line for line in rows if line.rstrip('| ').endswith('exempt')], 'no exempt row')
        self.assertIn('There are no exemptions', text)
        self.assertNotIn('Not checked (never called)', locality.doctor_text(routes_of(pinned())[0]))
        self.assertIn('none exempt', locality.doctor_text(routes_of(pinned())[0]))


class BaseUrlAsHermesUsesIt(unittest.TestCase):
    def test_aux_base_url_without_provider_or_key_is_auto(self):
        # Probe 3a: Hermes _resolve_task_provider_model drops a bare base_url without an api_key and uses auto.
        _, by = routes_of(pinned(compression={'base_url': ENDPOINT}))
        self.assertEqual(by['auxiliary.compression'], (None, 'auto'))
        _, by = routes_of(pinned(compression={'base_url': ENDPOINT, 'key_env': 'LOCAL_KEY'}))
        self.assertEqual(by['auxiliary.compression'], (None, 'auto'), 'an env key is not visible: fail closed')
        _, by = routes_of(pinned(compression={'base_url': ENDPOINT, 'api_key': 'not-a-real-key'}))
        self.assertEqual(by['auxiliary.compression'], (ENDPOINT, None))
        _, by = routes_of(pinned(compression={'provider': 'custom', 'base_url': ENDPOINT}))
        self.assertEqual(by['auxiliary.compression'], (ENDPOINT, None))

    def test_base_url_with_a_named_oauth_or_virtual_provider_is_never_taken_at_face_value(self):
        # Probes F5 / 3b, revised after the 0.4.6 regression fix: a built-in provider resolves to the endpoint Hermes
        # calls (test_r37_providers), never to a stale local base_url Hermes ignores.
        from .test_r37_providers import WITH_PREDICATES
        expected = {  # provider: (main model with base_url ENDPOINT, aux vision with base_url ENDPOINT)
            'anthropic': (('https://api.anthropic.com', None), (None, 'conflicting_url')),
            'openai-codex': ((None, 'conflicting_url'), (None, 'conflicting_url')),
            'xai-oauth': ((None, 'conflicting_url'), (None, 'conflicting_url')),
            'nous': ((None, 'dynamic_endpoint'), (None, 'dynamic_endpoint')),
            'moa': ((None, 'unknown_provider'), (None, 'unknown_provider')),
            'llamacpp': ((None, 'unknown_provider'), (None, 'unknown_provider')),
            # Hermes does send these to the base_url: an OpenRouter mirror, and provider: openai on an aux route.
            'openrouter': ((ENDPOINT, None), (ENDPOINT, None)),
            'openai': (('https://api.openai.com/v1', None), (ENDPOINT, None)),
        }
        for provider, (main, aux) in expected.items():
            config = pinned()
            config['model'] = {'default': 'm', 'provider': provider, 'base_url': ENDPOINT}
            value = resolve_routes(config, default_aux=HERMES_AUX_TASKS, providers=WITH_PREDICATES)
            self.assertEqual({r['key']: (r['endpoint'], r.get('reason')) for r in value['routes']}['model'], main, provider)
            value = resolve_routes(pinned(vision={'provider': provider, 'base_url': ENDPOINT, 'model': 'm'}),
                                            default_aux=HERMES_AUX_TASKS, providers=WITH_PREDICATES)
            self.assertEqual({r['key']: (r['endpoint'], r.get('reason')) for r in value['routes']}['auxiliary.vision'], aux, provider)

    def test_a_providers_entry_decides_and_a_different_base_url_conflicts(self):
        config = pinned()
        config['model'] = {'default': 'm', 'provider': 'custom:gpu-box', 'base_url': OTHER_LOCAL}
        self.assertEqual(routes_of(config)[1]['model'], (None, 'conflicting_url'))
        # Re-review N5: 'local' is also Hermes's alias of the generic custom provider; the auxiliary path does not look
        # the entry up under it, so a bare 'local' is refused (and so is custom:local, see test_r37_certain).
        config['model'] = {'default': 'm', 'provider': 'local'}
        self.assertIsNone(routes_of(config)[1]['model'][0])
        config['providers']['local'] = {'base_url': ENDPOINT}
        self.assertEqual(routes_of(config)[1]['model'], (None, 'conflicting_provider'))
        del config['providers']['local']
        config['providers']['moa'] = {'base_url': ENDPOINT}
        config['model'] = {'default': 'm', 'provider': 'moa'}
        self.assertEqual(routes_of(config)[1]['model'], (None, 'unknown_provider'), 'virtual provider: shortcut wins')
        config['model'] = {'default': 'm', 'provider': 'custom:nowhere', 'base_url': ENDPOINT}
        self.assertEqual(routes_of(config)[1]['model'], (None, 'unknown_provider'))

    def test_main_model_without_provider_and_local_server_aliases(self):
        config = pinned()
        config['model'] = {'default': 'm', 'base_url': ENDPOINT}
        # Final check (final check #1): without model.provider Hermes keeps cloud discovery on: refused.
        self.assertEqual(routes_of(config)[1]['model'], (None, 'no_provider'))
        config['model'] = {'default': 'm', 'base_url': 'https://api.openai.com/v1'}
        self.assertEqual(routes_of(config)[1]['model'], (None, 'auto'), 'cloud host: Hermes resolves the provider')
        for alias in ('ollama', 'vllm', 'custom'):
            config['model'] = {'default': 'm', 'provider': alias, 'base_url': ENDPOINT}
            self.assertEqual(routes_of(config)[1]['model'], (ENDPOINT, None), alias)

    def test_provider_main_follows_hermes_normalize_aux_provider(self):
        # Probe 3c: with model.provider unset or custom, Hermes maps main to bare custom and can use cloud keys.
        for main in ({'default': 'm', 'base_url': ENDPOINT}, {'default': 'm', 'provider': 'custom', 'base_url': ENDPOINT},
                     {'default': 'm', 'provider': 'auto', 'base_url': ENDPOINT}):
            config = pinned(compression={'provider': 'main'})
            config['model'] = main
            self.assertEqual(routes_of(config)[1]['auxiliary.compression'], (None, 'main_not_pinned'), main)
        self.assertEqual(routes_of(pinned(compression={'provider': 'main'}))[1]['auxiliary.compression'], (ENDPOINT, None))
        self.assertNotIn('provider: main when', refusal_fixes.FIXES['pin_model_route'])
        self.assertIn('provider: custom', refusal_fixes.FIXES['pin_model_route'])


class RoutesTheFirstCutMissed(unittest.TestCase):
    def test_side_question_is_always_checked(self):
        config = pinned()
        del config['auxiliary']['side_question']
        self.assertEqual(routes_of(config, default_aux=())[1]['auxiliary.side_question'], (None, 'auto'))

    def test_cron_model_provider(self):
        # Probe F6: every unpinned cron run uses cron.model_provider.
        for provider, expected in (('acme-cloud', (None, 'unknown_provider')), ('auto', (None, 'auto')),
                                   ('custom:gpu-box', (ENDPOINT, None)), ('cloud', (CLOUD, None))):
            config = pinned()
            config['cron'] = {'model': 'x', 'model_provider': provider}
            self.assertEqual(routes_of(config)[1]['cron.model_provider'], expected, provider)
        self.assertNotIn('cron.model_provider', routes_of(pinned())[1])

    def test_moa_active_preset_delegation_backend_aliases_and_codex_runtime(self):
        config = pinned()
        config['moa'] = {'active_preset': 'local', 'presets': {'local': {
            'aggregator': {'provider': 'custom:gpu-box', 'model': 'm'}, 'reference_models': [{'provider': 'cloud', 'model': 'x'}]}}}
        by = routes_of(config)[1]
        self.assertEqual(by['moa.presets.local.aggregator'], (ENDPOINT, None))
        self.assertEqual(by['moa.presets.local.reference_models[0]'], (CLOUD, None))
        config['moa'] = {'active_preset': 'default'}
        self.assertEqual(routes_of(config)[1]['moa.active_preset'], (None, 'unsupported'), "Hermes's built-in preset")
        config['moa'] = {'active_preset': 'p', 'presets': {'p': {'aggregator': {'provider': 'custom:gpu-box'}}}}
        by = routes_of(config)[1]
        self.assertEqual(by['moa.presets.p.aggregator'], (None, 'unknown_provider'), 'a slot without a model: Hermes default')
        self.assertEqual(by['moa.presets.p.reference_models'], (None, 'unknown_provider'))
        for delegation in ({'provider': 'custom:gpu-box', 'backend': 'other-profile'}, {'provider': 'custom:gpu-box', 'backends': {'x': {}}}):
            config = pinned()
            config['delegation'] = delegation
            self.assertFalse(passes(config), delegation)
        config = pinned()
        config['model_aliases'] = {'fast': {'model': 'x', 'provider': 'acme-cloud'}, 'here': {'model': 'y', 'base_url': ENDPOINT}}
        config['model']['aliases'] = {'flash': 'vendor/flash-model', 'same': 'other-model'}
        by = routes_of(config)[1]
        self.assertEqual(by['model_aliases.fast'], (None, 'unknown_provider'))
        self.assertEqual(by['model_aliases.here'], (ENDPOINT, None))
        self.assertEqual(by['model.aliases.flash'], (None, 'unknown_provider'))
        self.assertEqual(by['model.aliases.same'], (ENDPOINT, None))
        config = pinned()
        config['model']['openai_runtime'] = 'codex_app_server'
        self.assertEqual(routes_of(config)[1]['model.openai_runtime'], (None, 'unsupported'))

    def test_doctor_names_the_honest_limits(self):
        text = locality.doctor_text(routes_of(pinned())[0])
        for limit in ('per-job cron model pins', '/model', 'launch flags', 'environment variables'):
            self.assertIn(limit, text)
        self.assertIn('What the check does not read', SAFETY.read_text(encoding='utf-8'))


class FailClosed(unittest.TestCase):
    def test_unreadable_hermes_defaults_make_the_list_incomplete(self):
        with mock.patch.dict(sys.modules, {'hermes_cli': None, 'hermes_cli.config_defaults': None}):
            value = resolve_routes(pinned())
        self.assertFalse(value['complete'])
        self.assertEqual(value['incomplete'], 'hermes_defaults_unknown')
        self.assertIn('incomplete', locality.doctor_text(value))

    def test_a_dropped_route_makes_the_list_incomplete(self):
        config = pinned(**{'t' * 90: {'provider': 'custom:gpu-box', 'model': 'm'}})
        self.assertEqual(resolve_routes(config, default_aux=())['complete'], False)
        many = pinned(**{'task%d' % i: {'provider': 'custom:gpu-box', 'model': 'm'} for i in range(70)})
        value = resolve_routes(many, default_aux=())
        self.assertEqual((value['complete'], value['incomplete']), (False, 'too_many_routes'))

    @unittest.skipUnless(NODE, 'needs Node to run the extension verdict')
    def test_an_underscore_host_is_still_reported(self):
        # Probe c: a failing route on a host like llama_cpp:8080 must not vanish from the list.
        routes = {'complete': True, 'routes': [{'key': 'model', 'endpoint': 'http://llama_cpp:8080/v1'},
                                              {'key': 'auxiliary.vision', 'endpoint': CLOUD}]}
        got = failing(routes, [ENDPOINT])
        self.assertEqual([r['key'] for r in got], ['model', 'auxiliary.vision'])
        error = {'code': 'model_not_allowed', 'routeKey': 'model', 'routes': [dict(r, host=r['host']) for r in got]}
        out = broker_module._extension_failure(error)['error']
        self.assertEqual([r['key'] for r in out['routes']], ['model', 'auxiliary.vision'])

    def test_the_broker_never_drops_a_failing_route(self):
        error = {'code': 'model_not_allowed', 'routes': [{'key': 'bad key!', 'reason': 'x'}, 'junk', {'key': 'model', 'reason': 'auto'}]}
        out = broker_module._extension_failure(error)['error']['routes']
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0], {'key': 'unnamed_route', 'reason': 'unresolved', 'class': None})


class ModelFacingRouteData(unittest.TestCase):
    def test_the_model_gets_keys_reasons_and_class_only(self):
        error = {'code': 'model_not_allowed', 'routeKey': 'model', 'origin': 'https://outlook.cloud.microsoft',
                 'routes': [{'key': 'model', 'host': 'gateway.internal.example:8443', 'class': 'remote', 'reason': 'not_listed'},
                            {'key': 'auxiliary.vision', 'host': '127.0.0.1:18080', 'class': 'local', 'reason': 'not_listed'},
                            {'key': 'auxiliary.compression', 'host': None, 'class': None, 'reason': 'auto'}]}
        value = refusal_fixes.attach(broker_module._extension_failure(error), 'mail-profile')
        self.assertEqual(value['error']['routes'], [{'key': 'model', 'reason': 'not_listed', 'class': 'remote'},
                                                    {'key': 'auxiliary.vision', 'reason': 'not_listed', 'class': 'local'},
                                                    {'key': 'auxiliary.compression', 'reason': 'auto', 'class': None}])
        dumped = json.dumps(value)
        for host in ('gateway.internal.example', '127.0.0.1'):
            self.assertNotIn(host, dumped)
        self.assertIn('model (an endpoint on another host', value['error']['message'])


class EndpointFixWording(unittest.TestCase):
    def test_allow_model_endpoint_asks_for_a_check_not_a_click(self):
        text = refusal_fixes.text('allow_model_endpoint', 'mail-profile', 'https://outlook.cloud.microsoft')
        self.assertNotIn('click', text.lower())
        self.assertIn('check', text.lower())
        self.assertIn('where mail and page content from https://outlook.cloud.microsoft may go', text)
        skill = SKILL.read_text(encoding='utf-8')
        self.assertIn('Never ask the person to just allow an endpoint', skill)
        self.assertIn('where mail content may go', skill)


class ScriptFix(unittest.TestCase):
    def test_script_send_and_ready_attach_the_fix_with_text(self):
        refusal = {'ok': False, 'error': {'code': 'scripts_disabled', 'message': 'x'}}
        # The Hermes home must exist: on Windows the client identifies it by opening the folder (location.py).
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name) / 'hermes-home' / 'profiles' / 'mail-profile'
        home.mkdir(parents=True)
        with mock.patch.object(script_client, '_remote', return_value=json.loads(json.dumps(refusal))):
            run = script_client.SidecarClient(home=home)
            value = run.call('chrome_tabs_list')
            self.assertEqual(value['error']['fix']['fixId'], 'allow_scripts')
            self.assertIn("Turn on 'Scripts may use this Chrome' for mail-profile", value['error']['fix']['text'])
        with mock.patch.object(script_client, '_remote', return_value={'ok': False, 'error': {'code': 'not_linked', 'message': 'x'}}):
            value = run.ready()
            self.assertEqual(value['error']['fix']['fixId'], 'link_profile')
            self.assertIn('text', value['error']['fix'])


if __name__ == '__main__':
    unittest.main()
