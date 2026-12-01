# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R37 (plugin 0.4.6, friction fixes): which model routes the local-model-only check reads (and the one it may skip),
the failing-route diagnostics of model_not_allowed, the unattended-upload refusal text and the ``fix`` of every
refusal. Synthetic data only (example.com hosts, a 'mail-profile' profile name)."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import unittest

from .helpers import plugin
from . import test_plugin as plugin_tests
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import locality, refusal_fixes

ENDPOINT = 'http://127.0.0.1:18080/v1'
CLOUD = 'https://api.example.com/v1'
NODE = shutil.which('node')
REPO = Path(plugin.__file__).resolve().parents[2]
GRANTS = REPO / 'extension' / 'src' / 'site-grants.mjs'
FIXES_MJS = REPO / 'extension' / 'src' / 'refusal-fixes.mjs'
SAFETY = REPO / 'docs' / 'safety.md'
# The auxiliary tasks Hermes defines in DEFAULT_CONFIG (hermes_cli/config_defaults.py, every block with a provider).
HERMES_AUX_TASKS = ('approval', 'background_review', 'compression', 'curator', 'goal_judge', 'group_router', 'kanban_decomposer',
                    'mcp', 'memory_query_rewrite', 'moa_aggregator', 'moa_reference', 'monitor', 'profile_describer', 'review',
                    'title_generation', 'triage_specifier', 'tts_audio_tags', 'vision', 'voice_chat')
# Leftover blocks older Hermes versions used (session_search, web_extract, skills_hub): still checked when present.
LEFTOVER_AUX_TASKS = ('session_search', 'web_extract', 'skills_hub', 'flush_memories')
# Routes that receive conversation, tool output (so page or mail content) or text derived from them.
CONTENT_ROUTES = ('compression', 'session_search', 'title_generation', 'vision', 'web_extract', 'approval', 'mcp', 'review',
                  'background_review', 'goal_judge', 'monitor', 'memory_query_rewrite', 'tts_audio_tags', 'voice_chat',
                  'moa_reference', 'moa_aggregator', 'group_router', 'triage_specifier', 'kanban_decomposer', 'curator',
                  'profile_describer')


def pinned(**aux_overrides):
    """A local-model profile whose every route (main, delegation, every Hermes aux task) is pinned to ENDPOINT."""
    local = {'provider': 'custom:local', 'model': 'local/model', 'base_url': ENDPOINT}
    aux = {task: dict(local) for task in HERMES_AUX_TASKS + LEFTOVER_AUX_TASKS}
    aux.update(aux_overrides)
    return {'model': {'default': 'local/model', 'provider': 'custom:local', 'base_url': ENDPOINT},
            'providers': {'custom:local': {'api': ENDPOINT}, 'custom:cloud': {'api': CLOUD}},
            'auxiliary': aux, 'delegation': {'provider': 'custom:local'}}


def run_node(script, *args):
    out = subprocess.run([NODE, '--input-type=module', '-e', script, *args], capture_output=True, text=True, encoding='utf-8',
                         timeout=60, check=True)
    return json.loads(out.stdout)


def failing(routes, allowed):
    """The extension's own failing-route list (site-grants.mjs modelRoutesFailing) for these routes."""
    script = ('import(process.argv[1]).then(m => { const input = JSON.parse(process.argv[2]); '
              'console.log(JSON.stringify(m.modelRoutesFailing(input.routes, input.allowed))) })')
    return run_node(script, GRANTS.as_uri(), json.dumps({'routes': routes, 'allowed': allowed}))


class RouteScope(unittest.TestCase):
    def test_every_auxiliary_task_hermes_defines_is_checked_and_auto_has_a_reason(self):
        value = locality.resolve_routes({'model': {'provider': 'custom:local', 'base_url': ENDPOINT}}, default_aux=HERMES_AUX_TASKS)
        by = {r['key']: r for r in value['routes']}
        for task in HERMES_AUX_TASKS:
            self.assertIsNone(by['auxiliary.' + task]['endpoint'], task)
            self.assertEqual(by['auxiliary.' + task]['reason'], 'auto', task)
        self.assertEqual(value['exempt'], [])

    def test_disabled_title_generation_is_exempt_with_its_reason_and_nothing_else_is(self):
        config = pinned(title_generation={'enabled': False, 'provider': 'auto', 'fallback_chain': [{'provider': 'openrouter'}]})
        value = locality.resolve_routes(config, default_aux=HERMES_AUX_TASKS)
        keys = [r['key'] for r in value['routes']]
        self.assertNotIn('auxiliary.title_generation', keys)
        self.assertNotIn('auxiliary.title_generation.fallback_chain[0]', keys)
        self.assertEqual(value['exempt'], [{'key': 'auxiliary.title_generation', 'why': 'disabled'}])
        self.assertEqual({r['endpoint'] for r in value['routes']}, {ENDPOINT})
        # Only the exact boolean switches it off; a string, the upgrade switch alone or background_review stay checked.
        for spec in ({'enabled': 'false', 'provider': 'auto'}, {'model_upgrade_enabled': False, 'provider': 'auto'}):
            by = {r['key']: r for r in locality.resolve_routes(pinned(title_generation=spec), default_aux=HERMES_AUX_TASKS)['routes']}
            self.assertIsNone(by['auxiliary.title_generation']['endpoint'], spec)
        by = {r['key']: r for r in locality.resolve_routes(pinned(background_review={'enabled': False, 'provider': 'auto'}),
                                                          default_aux=HERMES_AUX_TASKS)['routes']}
        self.assertIsNone(by['auxiliary.background_review']['endpoint'], '/refine still uses it')

    def test_an_auxiliary_tasks_own_fallback_chain_is_checked(self):
        config = pinned(vision={'provider': 'custom:local', 'fallback_chain': [{'provider': 'custom:cloud'}, {'provider': 'openrouter'}]})
        by = {r['key']: r for r in locality.resolve_routes(config, default_aux=())['routes']}
        self.assertEqual(by['auxiliary.vision']['endpoint'], ENDPOINT)
        self.assertEqual(by['auxiliary.vision.fallback_chain[0]']['endpoint'], CLOUD)
        self.assertEqual((by['auxiliary.vision.fallback_chain[1]']['endpoint'], by['auxiliary.vision.fallback_chain[1]']['reason']),
                         (None, 'unknown_provider'))

    def test_unresolved_routes_say_why(self):
        config = {'model': 'bare-name', 'providers': {'custom:nourl': {'model': 'x'}},
                  'auxiliary': {'vision': {'provider': 'auto', 'base_url': ENDPOINT}, 'mcp': {'base_url': 'http://u:p@127.0.0.1/v1'},
                                'approval': {'provider': 'nowhere'}, 'curator': {'provider': 'custom:nourl'}, 'monitor': {'model': 'x'}},
                  'memory': {'provider': 'honcho'}}
        by = {r['key']: r for r in locality.resolve_routes(config, default_aux=())['routes']}
        expected = {'model': 'bare_model', 'auxiliary.vision': 'auto', 'auxiliary.mcp': 'invalid_url', 'auxiliary.approval': 'unknown_provider',
                    'auxiliary.curator': 'no_url', 'auxiliary.monitor': 'auto', 'memory.provider': 'external_memory'}
        self.assertEqual({key: by[key]['reason'] for key in expected}, expected)
        for route in by.values():
            self.assertIn(route['reason'], locality.REASONS)
            self.assertIn(route['reason'], locality.REASON_TEXT)
        self.assertNotIn('reason', locality.resolve_routes(pinned(), default_aux=())['routes'][0], 'resolved routes have no reason')

    def test_frame_value_carries_only_known_reasons_of_unresolved_routes(self):
        value = locality.frame_value({'complete': True, 'routes': [
            {'key': 'model', 'endpoint': ENDPOINT, 'reason': 'auto'}, {'key': 'auxiliary.vision', 'endpoint': None, 'reason': 'auto'},
            {'key': 'auxiliary.mcp', 'endpoint': None, 'reason': 'a secret'}], 'exempt': [{'key': 'auxiliary.title_generation', 'why': 'disabled'}]})
        self.assertEqual(value, {'complete': True, 'routes': [{'key': 'model', 'endpoint': ENDPOINT},
                                                              {'key': 'auxiliary.vision', 'endpoint': None, 'reason': 'auto'},
                                                              {'key': 'auxiliary.mcp', 'endpoint': None}]})

    def test_doctor_lists_each_route_by_name_with_its_host_or_reason(self):
        config = pinned(compression={'provider': 'auto'}, title_generation={'enabled': False})
        config['model'] = {'provider': 'custom:cloud'}
        text = locality.doctor_text(dict(locality.resolve_routes(config, default_aux=HERMES_AUX_TASKS), complete=True))
        self.assertIn('auxiliary.compression: no endpoint (automatic provider selection', text)
        self.assertIn('model: api.example.com', text)
        self.assertIn('auxiliary.vision: 127.0.0.1:18080', text)
        self.assertIn('Not checked (never called): auxiliary.title_generation (enabled: false)', text)
        for line in text.splitlines()[1:]:
            self.assertNotIn('/v1', line, 'per-route lines name hosts only')
        self.assertIn('unknown', locality.doctor_text({'complete': False, 'routes': []}))

    def test_safety_doc_classifies_every_hermes_auxiliary_task(self):
        rows = {}
        for line in SAFETY.read_text(encoding='utf-8').splitlines():
            match = re.match(r'^\| `([^`]+)`([^|]*)\|([^|]+)\|([^|]+)\|([^|]+)\|$', line)
            if match:
                rows[match.group(1) + match.group(2).strip()] = (match.group(3).strip().lower(), match.group(5).strip().lower())
        for task in HERMES_AUX_TASKS + LEFTOVER_AUX_TASKS:
            content, check = rows['auxiliary.' + task]
            self.assertEqual(check, 'checked', task)
        for task in CONTENT_ROUTES:
            self.assertTrue(rows['auxiliary.' + task][0].startswith('yes'), task)
        self.assertEqual(rows['auxiliary.title_generationwith `enabled: false`'], ('no (never called)', 'exempt'))
        for key in ('model', 'fallback_providers[i]', 'delegation', 'auxiliary.<task>.fallback_chain[i]', 'memory.provider'):
            self.assertEqual(rows[key][1], 'checked', key)
        self.assertEqual([k for k, v in rows.items() if v[1] != 'checked'], ['auxiliary.title_generationwith `enabled: false`'])


@unittest.skipUnless(NODE, 'needs Node to run the extension verdict')
class SecurityRegression(unittest.TestCase):
    def test_a_content_receiving_aux_route_on_a_disallowed_endpoint_still_fails_the_check(self):
        for task in CONTENT_ROUTES:
            routes = locality.resolve_routes(pinned(**{task: {'provider': 'custom:cloud'}}), default_aux=HERMES_AUX_TASKS)
            got = failing(routes, [ENDPOINT])
            self.assertEqual(got, [{'key': 'auxiliary.' + task, 'endpoint': CLOUD, 'host': 'api.example.com', 'reason': 'not_listed'}], task)
        routes = locality.resolve_routes(pinned(), default_aux=HERMES_AUX_TASKS)
        self.assertEqual(failing(routes, [ENDPOINT]), [])

    def test_failing_list_names_every_route_with_host_and_reason(self):
        config = pinned(compression={'provider': 'auto'}, vision={'provider': 'auto'})
        config['model'] = {'provider': 'custom:cloud'}
        got = failing(locality.resolve_routes(config, default_aux=()), [ENDPOINT])
        self.assertEqual(got, [{'key': 'model', 'endpoint': CLOUD, 'host': 'api.example.com', 'reason': 'not_listed'},
                               {'key': 'auxiliary.compression', 'endpoint': None, 'host': None, 'reason': 'auto'},
                               {'key': 'auxiliary.vision', 'endpoint': None, 'host': None, 'reason': 'auto'}])


class FailingRouteDiagnostics(unittest.TestCase):
    def test_model_not_allowed_lists_each_failing_route_by_name_and_host_only(self):
        error = {'code': 'model_not_allowed', 'routeKey': 'model', 'origin': 'https://outlook.cloud.microsoft', 'fixId': 'pin_model_route',
                 'routes': [{'key': 'model', 'host': 'cloud.example.com', 'reason': 'not_listed', 'endpoint': 'https://x/secret'},
                            {'key': 'auxiliary.compression', 'host': None, 'reason': 'auto'},
                            {'key': 'bad key!', 'host': 'a.example.com', 'reason': 'not_listed'},
                            {'key': 'auxiliary.vision', 'host': 'a.example.com/path', 'reason': 'not_listed'},
                            {'key': 'auxiliary.mcp', 'host': None, 'reason': 'made up'}]}
        value = refusal_fixes.attach(broker_module._extension_failure(error), 'mail-profile')
        out = value['error']
        self.assertEqual(out['code'], 'model_not_allowed')
        self.assertEqual(out['routeKey'], 'model', 'kept for compatibility')
        self.assertEqual(out['routes'], [{'key': 'model', 'host': 'cloud.example.com', 'reason': 'not_listed'},
                                         {'key': 'auxiliary.compression', 'host': None, 'reason': 'auto'}])
        self.assertIn('model (cloud.example.com: endpoint not on this site grant', out['message'])
        self.assertIn('auxiliary.compression (no endpoint: automatic provider selection', out['message'])
        self.assertEqual(out['fix']['fixId'], 'pin_model_route')
        dumped = json.dumps(value)
        for leak in ('secret', '/path', 'made up', 'bad key'):
            self.assertNotIn(leak, dumped)

    def test_an_old_extension_without_a_route_list_keeps_the_single_route_answer(self):
        value = refusal_fixes.attach(broker_module._extension_failure({'code': 'model_not_allowed', 'routeKey': 'auxiliary.review'}))
        self.assertEqual(value['error']['routeKey'], 'auxiliary.review')
        self.assertNotIn('routes', value['error'])
        self.assertEqual(value['error']['fix']['fixId'], 'allow_model_endpoint')


class UnattendedUploads(unittest.TestCase):
    def test_unattended_attach_refusal_says_nobody_can_approve_and_names_the_switch(self):
        error = {'code': 'needs_approval', 'action': 'chrome.mail.draftAttach', 'origin': 'https://outlook.cloud.microsoft',
                 'fixId': 'allow_unattended_uploads'}
        value = refusal_fixes.attach(broker_module._extension_failure(error), 'mail-profile')
        sentence = ("No one is available to approve this upload: turn on 'Allow unattended uploads' for mail-profile in "
                    'Sidecar settings > Hermes profiles and cron jobs.')
        self.assertEqual(value['error']['code'], 'needs_approval')
        self.assertEqual(value['error']['fix'], {'fixId': 'allow_unattended_uploads', 'text': sentence})
        self.assertTrue(value['error']['message'].startswith('No one is available to approve this upload'), value['error']['message'])
        self.assertIn("'Allow unattended uploads'", value['error']['message'])
        self.assertNotIn('add a site grant', value['error']['message'])

    def test_a_fix_id_the_code_does_not_allow_falls_back_to_the_default(self):
        value = refusal_fixes.attach(broker_module._extension_failure({'code': 'needs_approval', 'fixId': 'allow_scripts'}), 'mail-profile')
        self.assertEqual(value['error']['fix']['fixId'], 'add_site_grant')
        value = refusal_fixes.attach(broker_module._extension_failure({'code': 'lane_refused', 'fixId': 'allow_unattended_uploads'}))
        self.assertEqual(value['error']['fix']['fixId'], 'use_mail_tools')


class RefusalFixes(unittest.TestCase):
    REFUSALS = ('needs_approval', 'model_not_allowed', 'mail_site_not_granted', 'lane_refused', 'account_mismatch', 'account_unknown',
                'scripts_disabled', 'outside_workspace', 'file_not_allowed', 'not_linked', 'not_connected', 'not_running', 'replaced',
                'no_target', 'unknown_target', 'paused', 'user_window_close', 'user_used_tab', 'tab_unverifiable', 'agent_tabs_full',
                'workspace_full', 'cap_reached_user_used_tabs', 'adapter_version_unknown', 'adapter_not_available', 'mail_not_supported')

    def test_every_refusal_keeps_its_code_and_names_its_fix(self):
        self.assertEqual(set(self.REFUSALS), set(refusal_fixes.CODE_FIXES))
        for code in self.REFUSALS:
            value = refusal_fixes.attach(broker_module.failure(code), 'mail-profile')
            self.assertEqual(value['error']['code'], code)
            fix = value['error']['fix']
            self.assertRegex(fix['fixId'], r'^[a-z_]{3,40}$')
            self.assertTrue(re.search(r"Sidecar settings > |Sidecar panel|/sidecar-chrome |config\.yaml|upload_dirs|chrome_mail_|chrome_navigate|Sidecar for Chrome extension|Sidecar agent window|attended chat",
                                      fix['text']), (code, fix['text']))
            self.assertNotIn('{', fix['text'].replace('chrome_mail_open_tab {}', '').replace('chrome_mail_ready {}', ''))
        for code in ('failed', 'timeout', 'target_not_found', 'invalid_args'):
            self.assertNotIn('fix', refusal_fixes.attach(broker_module.failure(code))['error'], 'not a refusal')
        self.assertEqual(refusal_fixes.attach({'ok': True, 'data': {}}), {'ok': True, 'data': {}})

    def test_fix_sentences_never_carry_invalid_profile_or_site_text(self):
        value = refusal_fixes.attach(broker_module._extension_failure({'code': 'needs_approval', 'origin': 'https://a.example/path?x'}),
                                     '../etc')
        self.assertIn('this Hermes profile', value['error']['fix']['text'])
        self.assertIn('the site', value['error']['fix']['text'])
        self.assertNotIn('../etc', json.dumps(value))

    @unittest.skipUnless(NODE, 'needs Node to read the extension table')
    def test_the_plugin_and_extension_tables_are_identical(self):
        script = ('import(process.argv[1]).then(m => console.log(JSON.stringify({ fixes: m.FIXES, codes: m.CODE_FIXES, '
                  'alt: m.ALT_FIXES })))')
        js = run_node(script, FIXES_MJS.as_uri())
        self.assertEqual(js['fixes'], refusal_fixes.FIXES)
        self.assertEqual(js['codes'], refusal_fixes.CODE_FIXES)
        self.assertEqual({k: tuple(v) for k, v in js['alt'].items()}, refusal_fixes.ALT_FIXES)
        for fix in list(refusal_fixes.CODE_FIXES.values()) + [i for v in refusal_fixes.ALT_FIXES.values() for i in v]:
            self.assertIn(fix, refusal_fixes.FIXES)


class HandlerFix(unittest.TestCase):
    setUp, gateway, register = plugin_tests.PluginTests.setUp, plugin_tests.PluginTests.gateway, plugin_tests.PluginTests.register

    def test_tool_handlers_return_the_fix_with_the_calling_profile(self):
        self.gateway(False)
        ctx = self.register()
        value = json.loads(ctx.tools['chrome_tabs_list']({}))
        self.assertEqual(value['error']['code'], 'not_running')
        self.assertEqual(value['error']['fix']['fixId'], 'start_gateway')
        self.assertIn('hermes gateway run', value['error']['fix']['text'])


if __name__ == '__main__':
    unittest.main()
