# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R31 (plugin 0.4.0, Mail Lane): model-route resolution for localModelOnly grants (Task 3.1), the command frame's
modelRoutes, the mail error codes and remediation, the chrome_mail_* schemas (Task 2.1) and the per-profile
``toolset: mail`` option (Task 2.4). The allow/deny verdict itself runs in the extension; the cross-implementation
tests below feed Python-resolved routes to the extension's own modelRoutesVerdict (Node)."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from .helpers import plugin
from . import test_integration as integration   # module imports: their test classes are not collected twice
from . import test_plugin as plugin_tests
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import cron_support, locality
from sidecar_chrome_test_plugin.catalog import BY_NAME, TOOLS, validate

try:
    import yaml   # Hermes ships PyYAML; a bare CI venv does not
except ImportError:   # pragma: no cover - depends on the environment
    yaml = None

ENDPOINT = 'http://127.0.0.1:18080/v1'
NODE = shutil.which('node')
GRANTS = Path(plugin.__file__).resolve().parents[2] / 'extension' / 'src' / 'site-grants.mjs'
# 0.4.6 review: side_question is always checked (Hermes calls it but it is not in DEFAULT_CONFIG).
AUX = ('vision', 'compression', 'approval', 'mcp', 'title_generation', 'curator', 'monitor', 'session_search', 'flush_memories',
       'side_question')


def mail_profile_shaped(**overrides):
    """The shape of a local-model profile: custom provider on an SSH tunnel, every listed aux task pinned to it."""
    local = {'provider': 'custom:local-daily', 'model': 'daily/model', 'base_url': ENDPOINT}
    config = {
        'model': {'default': 'daily/model', 'provider': 'custom:local-daily', 'base_url': ENDPOINT, 'api_mode': 'chat_completions'},
        'providers': {'custom:local-daily': {'api': ENDPOINT, 'api_key': 'not-a-real-key'}},
        'fallback_providers': [],
        'auxiliary': {task: dict(local) for task in AUX},
        'delegation': {'model': 'daily/model', 'provider': 'custom:local-daily', 'fallback_providers': []},
        'memory': {'memory_enabled': False, 'provider': ''},
        'moa': {'enabled': False, 'aggregator': {'provider': 'custom:local-daily'}},
        'smart_model_routing': {'enabled': False},
    }
    config.update(overrides)
    return config


def mixed_profile_shaped():
    """The shape of a cloud-model profile (main model on openai-codex)."""
    return {'model': {'default': 'gpt-5', 'provider': 'openai-codex'}, 'auxiliary': {'vision': {'provider': 'auto'}}}


def verdict(routes, allowed):
    """The extension's own decision (extension/src/site-grants.mjs modelRoutesVerdict) for these routes."""
    script = ('import(process.argv[1]).then(m => { const input = JSON.parse(process.argv[2]); '
              'console.log(JSON.stringify(m.modelRoutesVerdict(input.routes, input.allowed))) })')
    out = subprocess.run([NODE, '--input-type=module', '-e', script, GRANTS.as_uri(), json.dumps({'routes': routes, 'allowed': allowed})],
                         capture_output=True, text=True, encoding='utf-8', timeout=60, check=True)
    return json.loads(out.stdout)


class Routes(unittest.TestCase):
    def test_mail_profile_shaped_config_resolves_every_route_to_the_tunnel(self):
        value = locality.resolve_routes(mail_profile_shaped(), default_aux=())
        self.assertTrue(value['complete'])
        keys = [r['key'] for r in value['routes']]
        self.assertEqual(keys[0], 'model')
        self.assertIn('delegation', keys)
        self.assertEqual({'auxiliary.' + t for t in AUX} - set(keys), set())
        self.assertEqual({r['endpoint'] for r in value['routes']}, {ENDPOINT})
        self.assertNotIn('not-a-real-key', json.dumps(value))

    def test_unset_default_aux_tasks_are_provider_auto_and_unresolved(self):
        value = locality.resolve_routes(mail_profile_shaped(), default_aux=('review', 'voice_chat', 'vision'))
        by = {r['key']: r['endpoint'] for r in value['routes']}
        self.assertIsNone(by['auxiliary.review'])
        self.assertIsNone(by['auxiliary.voice_chat'])
        self.assertEqual(by['auxiliary.vision'], ENDPOINT)

    def test_cloud_auto_unknown_and_malformed_routes_have_no_endpoint(self):
        by = {r['key']: r['endpoint'] for r in locality.resolve_routes(mixed_profile_shaped(), default_aux=())['routes']}
        # 0.4.6: openai-codex resolves to Hermes's codex endpoint when Hermes's registry is available; never the local one.
        self.assertNotEqual(by['model'], ENDPOINT)
        self.assertIsNone(by['auxiliary.vision'])
        aux = mail_profile_shaped()
        aux['auxiliary']['vision'] = {'provider': 'auto', 'base_url': ENDPOINT}
        aux['auxiliary']['mcp'] = {'base_url': 'http://user:pw@127.0.0.1:18080/v1'}
        aux['auxiliary']['monitor'] = {'base_url': 'http://127.0.0.1:18080/v1?key=x'}
        aux['fallback_providers'] = ['acme-cloud']
        aux['memory'] = {'provider': 'honcho'}
        aux['smart_model_routing'] = {'enabled': True, 'cheap_model': {'provider': 'acme-cloud', 'model': 'x'}}
        by = {r['key']: r['endpoint'] for r in locality.resolve_routes(aux, default_aux=())['routes']}
        for key in ('auxiliary.vision', 'auxiliary.mcp', 'auxiliary.monitor', 'fallback_providers[0]', 'memory.provider', 'smart_model_routing.cheap_model'):
            self.assertIsNone(by[key], key)
        # 0.4.6: an unreadable config says why the list is incomplete, and an unresolved route says why (R37).
        self.assertEqual(locality.resolve_routes(None), {'complete': False, 'routes': [], 'incomplete': 'unreadable'})
        self.assertEqual(locality.resolve_routes({'model': 'bare-name'}, default_aux=())['routes'][0], {'key': 'model', 'endpoint': None, 'reason': 'bare_model'})

    def test_delegation_without_its_own_provider_inherits_the_main_route(self):
        config = mail_profile_shaped(delegation={'provider': '', 'model': ''})
        by = {r['key']: r['endpoint'] for r in locality.resolve_routes(config, default_aux=())['routes']}
        self.assertEqual(by['delegation'], ENDPOINT)
        config = mail_profile_shaped(delegation={'provider': 'auto'})
        by = {r['key']: r['endpoint'] for r in locality.resolve_routes(config, default_aux=())['routes']}
        self.assertIsNone(by['delegation'])

    def test_endpoint_normalization_is_exact_not_a_locality_guess(self):
        self.assertEqual(locality.normalize_endpoint('http://127.0.0.1:18080/v1/'), ENDPOINT)
        self.assertEqual(locality.normalize_endpoint('HTTP://LOCALHOST:18080/v1'), 'http://localhost:18080/v1')
        for bad in ('ftp://127.0.0.1/v1', 'http://127.0.0.1:99999/v1', '', None, 'not a url', 'http:///v1'):
            self.assertIsNone(locality.normalize_endpoint(bad), bad)

    @unittest.skipUnless(yaml, 'needs PyYAML (present in every Hermes install)')
    def test_profile_routes_reread_when_the_config_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / 'config.yaml').write_text(yaml.safe_dump(mail_profile_shaped()), encoding='utf-8')
            routes = locality.ProfileRoutes(home, default_aux=())
            first = routes.current()
            self.assertEqual({r['endpoint'] for r in first['routes']}, {ENDPOINT})
            self.assertRegex(first['hash'], r'^[0-9a-f]{16}$')
            self.assertIs(routes.current(), first, 'unchanged file: cached')
            time.sleep(0.01)
            (home / 'config.yaml').write_text(yaml.safe_dump(mixed_profile_shaped()), encoding='utf-8')
            os.utime(home / 'config.yaml', ns=(time.time_ns() + 10**9, time.time_ns() + 10**9))
            second = routes.current()
            self.assertNotEqual(second['hash'], first['hash'])
            self.assertNotEqual(second['routes'][0]['endpoint'], ENDPOINT, 'mid-session change re-evaluated')
            (home / 'config.yaml').unlink()
            self.assertEqual(routes.current()['complete'], False)

    def test_frame_value_keeps_only_keys_endpoints_complete_and_hash(self):
        value = locality.frame_value({'complete': True, 'routes': [{'key': 'model', 'endpoint': ENDPOINT, 'api_key': 'x'},
                                                                   {'key': 'bad key!', 'endpoint': ENDPOINT}, 'junk'], 'hash': 'a' * 16, 'path': '/x'})
        self.assertEqual(value, {'complete': True, 'routes': [{'key': 'model', 'endpoint': ENDPOINT}], 'hash': 'a' * 16})
        self.assertEqual(locality.frame_value(None), {'complete': False, 'routes': []})


@unittest.skipUnless(NODE, 'needs Node to run the extension verdict')
class ExtensionVerdict(unittest.TestCase):
    def test_mail_profile_shaped_allowed_only_with_its_endpoint_listed(self):
        routes = locality.resolve_routes(mail_profile_shaped(), default_aux=())
        self.assertEqual(verdict(routes, [ENDPOINT]), {'ok': True})
        self.assertEqual(verdict(routes, [ENDPOINT + '/']), {'ok': False, 'routeKey': 'model', 'reason': 'not_allowed'},
                         'the allowlist is compared exactly; the panel normalizes it on save')
        self.assertEqual(verdict(routes, [])['ok'], False)

    def test_cloud_shaped_and_auto_aux_are_refused_naming_the_route(self):
        self.assertEqual(verdict(locality.resolve_routes(mixed_profile_shaped(), default_aux=()), [ENDPOINT])['routeKey'], 'model')
        routes = locality.resolve_routes(mail_profile_shaped(), default_aux=('review',))
        self.assertEqual(verdict(routes, [ENDPOINT]), {'ok': False, 'routeKey': 'auxiliary.review', 'reason': 'not_allowed'})
        self.assertEqual(verdict({'complete': False, 'routes': []}, [ENDPOINT])['ok'], False)


class BrokerFrames(integration.BrokerBase):
    def test_command_frames_carry_the_profiles_routes_and_mail_codes_have_fixed_text(self):
        self.attachment.model_routes = lambda: {'complete': True, 'routes': [{'key': 'model', 'endpoint': ENDPOINT}], 'hash': 'b' * 16}
        token = self.pair()
        refusals = {'chrome.keypress': {'ok': False, 'error': {'code': 'lane_refused', 'tool': 'chrome.keypress', 'message': 'page text'}},
                    'chrome.mail.list': {'ok': False, 'error': {'code': 'model_not_allowed', 'routeKey': 'auxiliary.review', 'message': 'x'}},
                    'chrome.mail.open': {'ok': False, 'error': {'code': 'account_mismatch', 'message': 'someone@contoso.example'}}}
        client, responder = self.connect(token, answer=lambda m: refusals.get(m['tool'], {'ok': True, 'data': {}}))
        client.send({'type': 'links', 'profiles': ['test'], 'features': ['scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1']})
        self.wait_for(lambda: 'mail-v1' in self.broker._sessions['Chrome'].features)
        lane = self.broker.command('chrome.keypress', {'selector': 'body', 'keys': 'Enter'}, profile='test', caller='cron', session='s-' + 'c' * 32)
        self.assertEqual(lane['error']['code'], 'lane_refused')
        self.assertEqual(lane['error']['hint'], 'chrome_mail_draft_save')
        self.assertTrue(lane['error']['message'].startswith('Use chrome_mail_draft_save.'))
        self.assertNotIn('page text', json.dumps(lane))
        model = self.broker.command('chrome.mail.list', {}, profile='test', caller='cron', session='s-' + 'c' * 32)
        self.assertEqual((model['error']['code'], model['error']['routeKey']), ('model_not_allowed', 'auxiliary.review'))
        account = self.broker.command('chrome.mail.open', {'id': 'x'}, profile='test', caller='cron', session='s-' + 'c' * 32)
        self.assertEqual(account['error']['code'], 'account_mismatch')
        self.assertNotIn('someone@', json.dumps(account))
        frame = responder.commands[0]
        self.assertEqual(frame['modelRoutes'], {'complete': True, 'routes': [{'key': 'model', 'endpoint': ENDPOINT}], 'hash': 'b' * 16})

    def test_an_extension_without_mail_v1_gets_mail_not_supported(self):
        token = self.pair()
        client, responder = self.connect(token)
        client.send({'type': 'links', 'profiles': ['test'], 'features': ['scripts-v1', 'uploads-v1', 'ready-v1']})
        self.wait_for(lambda: self.broker._sessions['Chrome'].announced)
        value = self.broker.command('chrome.mail.list', {}, profile='test', caller='cron', session='s-' + 'd' * 32)
        self.assertEqual(value['error']['code'], 'mail_not_supported')
        self.assertEqual([c['tool'] for c in responder.commands], [])


class MailSchemasAndCodes(unittest.TestCase):
    def test_nine_mail_tools_with_compact_schemas(self):
        mail = [t for t in TOOLS if t['canonical'].startswith('chrome.mail.')]
        self.assertEqual([t['name'] for t in mail], ['chrome_mail_open_tab', 'chrome_mail_close_tab',   # 0.4.2
                                                     'chrome_mail_ready', 'chrome_mail_list', 'chrome_mail_search', 'chrome_mail_open',
                                                     'chrome_mail_draft_new', 'chrome_mail_draft_reply', 'chrome_mail_draft_update',
                                                     'chrome_mail_draft_save', 'chrome_mail_draft_attach', 'chrome_mail_draft_readback'])
        for tool in mail:
            self.assertFalse(tool['parameters']['additionalProperties'], tool['name'])
            self.assertIn('cannot bypass them', tool['description'])
        validate('chrome.mail.list', {'limit': 50, 'unreadOnly': True})
        for canonical, args in (('chrome.mail.list', {'limit': 51}), ('chrome.mail.list', {'limit': 0}), ('chrome.mail.search', {}),
                                ('chrome.mail.open', {}), ('chrome.mail.draftReply', {'id': 'x'}), ('chrome.mail.draftNew', {'to': 'a@b.example'}),
                                ('chrome.mail.draftNew', {'send': True}), ('chrome.mail.draftSave', {})):
            with self.assertRaises(ValueError, msg=f'{canonical} {args}'):
                validate(canonical, args)
        self.assertNotIn('send', json.dumps([t['parameters'] for t in mail]).lower().replace('never sent', '').replace('never sends', ''))

    def test_every_mail_code_has_fixed_text_and_a_remediation(self):
        for code in ('lane_refused', 'account_mismatch', 'account_unknown', 'model_not_allowed', 'adapter_version_unknown',
                     'adapter_not_available', 'mail_item_not_found', 'mail_folder_not_found', 'draft_not_found', 'mail_op_failed', 'mail_not_supported'):
            self.assertIn(code, broker_module.ERROR_MESSAGES)
            self.assertIn(code, cron_support.REMEDIATION)
        self.assertFalse(cron_support.annotate({'ok': False, 'error': {'code': 'account_mismatch'}})['error']['retryable'])
        self.assertTrue(cron_support.annotate({'ok': False, 'error': {'code': 'account_unknown'}})['error']['retryable'])


class MailToolset(unittest.TestCase):
    setUp, gateway, register = plugin_tests.PluginTests.setUp, plugin_tests.PluginTests.gateway, plugin_tests.PluginTests.register

    def test_default_toolset_unchanged_and_mail_toolset_registers_exactly_the_mail_set(self):
        self.gateway(False)
        full = self.register()
        self.assertEqual(len(full.tools), 48)
        ctx = plugin_tests.FakeCtx({'broker_port': self.port, 'toolset': 'mail'})
        plugin.register(ctx)
        self.addCleanup(ctx.unload)
        # 0.4.2: no generic tab or navigation tools; the mail tools open and close their own tab.
        self.assertEqual(sorted(ctx.tools), sorted(['chrome_ready', 'chrome_screenshot'] +
                                                   [t['name'] for t in TOOLS if t['canonical'].startswith('chrome.mail.')]))
        odd = plugin_tests.FakeCtx({'broker_port': self.port, 'toolset': 'everything'})
        plugin.register(odd)
        self.addCleanup(odd.unload)
        self.assertEqual(len(odd.tools), 48, 'an unknown value keeps the full set')
        for name in ('chrome_click', 'chrome_type', 'chrome_keypress'):
            self.assertNotIn(name, ctx.tools)

    def test_mail_toolset_handlers_validate_like_the_full_set(self):
        self.gateway(False)
        ctx = plugin_tests.FakeCtx({'broker_port': self.port, 'toolset': 'mail'})
        plugin.register(ctx)
        self.addCleanup(ctx.unload)
        value = json.loads(ctx.tools['chrome_mail_list']({'limit': 99}))
        self.assertEqual(value['error']['code'], 'invalid_args')


if __name__ == '__main__':
    unittest.main()
