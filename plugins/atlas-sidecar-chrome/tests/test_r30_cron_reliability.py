# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R30 (plugin 0.3.0): cron reliability.

- A command waits (bounded) for the linked Chrome to connect instead of failing ``not_connected`` at once;
  it never waits for a profile no pairing links, and a script waits until the extension announced its
  features. Outside the gateway a call is retried while the broker cannot be reached, but never resent
  once it reached the broker.
- ``chrome_ready`` gives one verdict with an exact fix (not_paired, not_linked, extension_not_connected,
  paused, scripts_disabled, origin_not_granted, ready); the extension's ready-v1 answer carries only the
  profile's own switches and, for the origins asked, whether its cron grants cover them.
- Failures carry ``retryable`` (+ ``retryAfterMs``) and ``remediation``; ``action_delivered`` is never retryable.
- Wrong argument names get a precise hint and nothing is sent; same-meaning spellings are fixed.
- Cron runs whose prompt mentions the browser get a short guidance context (pre_llm_call).
- ``/sidecar-chrome doctor`` flags agent cron jobs that mention Sidecar but whose enabled_toolsets omit it.
"""
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from .helpers import Client, plugin
from .test_integration import BrokerBase
from .test_plugin import FakeCtx
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import client as script_client
from sidecar_chrome_test_plugin import cron_support
from sidecar_chrome_test_plugin.catalog import BY_NAME, validate


class FakeExtension(threading.Thread):
    """Answers commands with ``answer`` and readiness frames with ``ready`` (None: stay silent)."""

    def __init__(self, client, answer=lambda m: {'ok': True, 'data': {'echo': m['tool']}}, ready=None):
        super().__init__(daemon=True)
        self.client, self.answer, self.ready = client, answer, ready
        self.commands, self.readiness = [], []

    def run(self):
        try:
            while True:
                message = self.client.receive()
                if message.get('type') == 'command':
                    self.commands.append(message)
                    reply = self.answer(message)
                    if reply is not None:
                        self.client.send({'type': 'result', 'id': message['id'], **reply})
                elif message.get('type') == 'readiness':
                    self.readiness.append(message)
                    if self.ready is not None:
                        self.client.send({'type': 'readiness_result', 'id': message['id'], **self.ready(message)})
        except (OSError, EOFError, ValueError):
            return


class Base(BrokerBase):
    def chrome(self, token, features=('scripts-v1', 'uploads-v1', 'ready-v1'), ready=None, links=True,
               answer=lambda m: {'ok': True, 'data': {'echo': m['tool']}}):
        client = Client(self.port, token)
        self.addCleanup(client.close)
        self.assertEqual(client.ready['type'], 'ready')
        if links:
            client.send({'type': 'links', 'profiles': ['test'], 'features': list(features)})
        fake = FakeExtension(client, answer, ready)
        fake.start()
        return client, fake


class ConnectWait(Base):
    def test_command_waits_for_chrome_to_connect_instead_of_not_connected(self):
        token = self.pair()   # paired and linked, Chrome not connected yet (worker asleep)
        result = {}
        thread = threading.Thread(target=lambda: result.update(self.broker.command(
            'chrome.tabs.list', {}, profile='test', caller='cron', connect_wait_ms=10000)))
        started = time.monotonic()
        thread.start()
        time.sleep(0.6)
        self.assertTrue(thread.is_alive(), 'the command must wait for the connection')
        _, fake = self.chrome(token)
        thread.join(10)
        self.assertEqual(result, {'ok': True, 'data': {'echo': 'chrome.tabs.list'}})
        self.assertGreaterEqual(time.monotonic() - started, 0.6)
        self.assertEqual(len(fake.commands), 1)

    def test_wait_is_bounded_and_then_not_connected(self):
        self.pair()
        started = time.monotonic()
        value = self.broker.command('chrome.tabs.list', {}, profile='test', caller='cron', connect_wait_ms=800)
        self.assertEqual(value['error']['code'], 'not_connected')
        self.assertTrue(0.7 <= time.monotonic() - started < 5)

    def test_wait_keeps_time_for_chrome_to_act(self):
        self.pair()
        started = time.monotonic()
        value = self.broker.command('chrome.tabs.list', {'timeoutMs': 6000}, profile='test', caller='cron',
                                    connect_wait_ms=60000)
        self.assertEqual(value['error']['code'], 'not_connected')
        self.assertLess(time.monotonic() - started, 2.5)   # 6 s deadline: at most 1 s of it is spent waiting

    def test_never_waits_for_a_profile_no_pairing_links(self):
        self.pair()
        started = time.monotonic()
        value = self.broker.command('chrome.tabs.list', {}, profile='other', caller='cron', connect_wait_ms=30000)
        self.assertEqual(value['error']['code'], 'not_linked')
        self.assertLess(time.monotonic() - started, 3.0)   # no 30 s wait (emulated CI runners are slow)

    def test_own_chrome_disconnected_while_another_pairing_is_live_is_not_connected_and_waits(self):
        # Live finding (R30 matrix): alpha's Chrome asleep, beta's Chrome connected -> was not_linked at once.
        token = self.pair('test', label='Mine')
        other = self.pair('other', label='Theirs')
        client = Client(self.port, other)
        self.addCleanup(client.close)
        client.send({'type': 'links', 'profiles': ['other'], 'features': ['scripts-v1', 'ready-v1']})
        FakeExtension(client).start()
        self.wait_for(lambda: self.broker.connected('Theirs'))
        self.assertEqual(self.broker.command('chrome.tabs.list', {}, profile='test')['error']['code'], 'not_connected')
        result = {}
        thread = threading.Thread(target=lambda: result.update(self.broker.command(
            'chrome.tabs.list', {}, profile='test', caller='cron', connect_wait_ms=10000)))
        thread.start()
        time.sleep(0.6)
        self.assertTrue(thread.is_alive(), 'must wait for its own Chrome')
        mine = Client(self.port, token)
        self.addCleanup(mine.close)
        mine.send({'type': 'links', 'profiles': ['test'], 'features': ['scripts-v1', 'ready-v1']})
        FakeExtension(mine).start()
        thread.join(10)
        self.assertEqual(result.get('ok'), True, result)
        self.assertEqual(self.broker.readiness('nobody', wait_ms=0)['data']['verdict'], 'not_paired')

    def test_readiness_waits_briefly_for_the_features_frame_after_connect(self):
        # Live finding (R30 M3): a worker woken by the keepalive alarm connects, then announces ready-v1 a moment
        # later; readiness answered in between with "extension older than 0.3.0" and no checks.
        token = self.pair('test', label='Mine')
        client = Client(self.port, token)
        self.addCleanup(client.close)
        fake = FakeExtension(client)
        fake.start()
        self.wait_for(lambda: self.broker.connected('Mine'))
        threading.Timer(0.5, lambda: client.send({'type': 'links', 'profiles': ['test'],
                                                   'features': ['scripts-v1', 'ready-v1']})).start()
        verdict = self.broker.readiness('test', wait_ms=0)['data']
        self.assertNotIn('extensionChecks', verdict, verdict)

    def test_script_waits_for_the_extension_to_announce_its_features(self):
        token = self.pair()
        client, fake = self.chrome(token, links=False)
        result = {}
        thread = threading.Thread(target=lambda: result.update(self.broker.command(
            'chrome.tabs.list', {}, profile='test', caller='cron', session='script-' + 'a' * 32, client='script',
            connect_wait_ms=10000)))
        thread.start()
        time.sleep(0.5)
        client.send({'type': 'links', 'profiles': ['test'], 'features': ['scripts-v1']})
        thread.join(10)
        self.assertEqual(result.get('ok'), True, result)

    def test_gateway_restart_gap_is_survived_by_the_remote_path_without_resending(self):
        calls = []
        replies = [(broker_module.failure('not_running'), False), (broker_module.failure('not_running'), False),
                   ({'ok': True, 'data': {}}, True)]
        with mock.patch.object(plugin, '_remote_once', side_effect=lambda *a, **k: calls.append(a) or replies[len(calls) - 1]):
            value = plugin._remote(None, None, 'test', 'chrome.tabs.list', {}, 'cron', connect_wait_ms=30000,
                                   sleep=lambda s: None)
        self.assertEqual(value, {'ok': True, 'data': {}})
        self.assertEqual(len(calls), 3)
        sent = [(broker_module.failure('not_running'), True)]
        calls.clear()
        with mock.patch.object(plugin, '_remote_once', side_effect=lambda *a, **k: calls.append(a) or sent[0]):
            value = plugin._remote(None, None, 'test', 'chrome.click', {'selector': 'a'}, 'cron', connect_wait_ms=30000,
                                   sleep=lambda s: None)
        self.assertEqual(len(calls), 1, 'a command that reached the broker is never resent')

    def test_remote_connect_wait_reaches_the_broker(self):
        token = self.pair()
        result = {}
        thread = threading.Thread(target=lambda: result.update(plugin._remote(
            self.key_dir, self.store.root, 'test', 'chrome.tabs.list', {}, 'cron', session='s-1', connect_wait_ms=10000)))
        thread.start()
        time.sleep(0.6)
        self.chrome(token)
        thread.join(10)
        self.assertEqual(result.get('ok'), True, result)


class Readiness(Base):
    def ready_answer(self, **over):
        return lambda m: {'linked': True, 'paused': False, 'scripts': True, 'version': '0.3.0',
                          'grants': {o: o == 'https://granted.example' for o in m['origins']}, **over}

    def test_not_paired_and_not_linked_answer_at_once(self):
        started = time.monotonic()
        self.assertEqual(self.broker.readiness('test', wait_ms=30000)['data']['verdict'], 'not_paired')
        self.pair()
        self.assertEqual(self.broker.readiness('other', wait_ms=30000)['data']['verdict'], 'not_paired')
        self.assertLess(time.monotonic() - started, 3.0)   # no 30 s wait (emulated CI runners are slow)

    def test_extension_not_connected_after_the_wait(self):
        self.pair()
        value = self.broker.readiness('test', wait_ms=300)
        self.assertEqual((value['ok'], value['data']['ready'], value['data']['verdict']), (True, False, 'extension_not_connected'))
        self.assertIn('chrome://extensions', value['data']['fix'])

    def test_ready_paused_scripts_and_grants(self):
        token = self.pair()
        _, fake = self.chrome(token, ready=self.ready_answer())
        time.sleep(0.2)
        ok = self.broker.readiness('test', origins=['https://granted.example'], wait_ms=2000)
        self.assertEqual(ok['data']['verdict'], 'ready', ok)
        self.assertEqual(ok['data']['extension'], '0.3.0')
        missing = self.broker.readiness('test', origins=['https://granted.example', 'https://other.example'], wait_ms=2000)
        self.assertEqual(missing['data']['verdict'], 'origin_not_granted')
        self.assertEqual(missing['data']['missing'], ['https://other.example'])
        self.assertIn('https://other.example', missing['data']['fix'])
        fake.ready = self.ready_answer(paused=True)
        self.assertEqual(self.broker.readiness('test', wait_ms=2000)['data']['verdict'], 'paused')
        fake.ready = self.ready_answer(scripts=False)
        self.assertEqual(self.broker.readiness('test', client='script', wait_ms=2000)['data']['verdict'], 'scripts_disabled')
        self.assertEqual(self.broker.readiness('test', wait_ms=2000)['data']['verdict'], 'ready')
        fake.ready = self.ready_answer(linked=False)
        self.assertEqual(self.broker.readiness('test', wait_ms=2000)['data']['verdict'], 'not_linked')
        # The frame carries the profile, client and the asked origins only.
        self.assertEqual(set(fake.readiness[0]), {'type', 'id', 'profile', 'client', 'origins'})

    def test_readiness_waits_for_a_sleeping_extension(self):
        token = self.pair()
        result = {}
        thread = threading.Thread(target=lambda: result.update(self.broker.readiness('test', wait_ms=10000)))
        thread.start()
        time.sleep(0.6)
        self.chrome(token, ready=self.ready_answer())
        thread.join(10)
        self.assertEqual(result['data']['verdict'], 'ready')
        self.assertGreaterEqual(result['data']['waitedMs'], 500)

    def test_silent_or_old_extension(self):
        token = self.pair()
        self.chrome(token, features=('scripts-v1', 'uploads-v1'))
        time.sleep(0.2)
        value = self.broker.readiness('test', wait_ms=1000)
        self.assertEqual(value['data']['verdict'], 'ready')
        self.assertIn('older than 0.3.0', value['data']['extensionChecks'])

    def test_remote_ready_through_v1_command(self):
        token = self.pair()
        self.chrome(token, ready=self.ready_answer())
        time.sleep(0.2)
        value = plugin._remote(self.key_dir, self.store.root, 'test', 'sidecar.ready', {'origins': ['https://other.example']},
                               'cron', session='s-1', connect_wait_ms=2000)
        self.assertEqual(value['data']['verdict'], 'origin_not_granted', value)
        bad = plugin._remote(self.key_dir, self.store.root, 'test', 'sidecar.ready', {'origins': ['javascript:alert(1)']},
                             'cron', session='s-1')
        self.assertEqual(bad['error']['code'], 'invalid_args')

    def test_script_client_ready(self):
        token = self.pair()
        self.chrome(token, ready=self.ready_answer(scripts=False))
        time.sleep(0.2)
        run = script_client.SidecarClient(home=Path(self.tmp.name) / 'profiles' / 'test', wait_seconds=2)
        run._root, run._key_dir = self.store.root, self.key_dir
        value = run.call('chrome_ready', {'origins': ['https://granted.example/path']})
        self.assertEqual(value['data']['verdict'], 'scripts_disabled')
        self.assertEqual(script_client.exit_code(value), script_client.EXIT_REFUSED)
        self.assertEqual(script_client.exit_code(cron_support.verdict('extension_not_connected')), script_client.EXIT_UNAVAILABLE)
        self.assertEqual(script_client.exit_code(cron_support.verdict('ready')), script_client.EXIT_OK)


class Annotations(unittest.TestCase):
    def test_retryable_and_remediation(self):
        for code in ('not_connected', 'not_running', 'busy', 'window_settling', 'replaced', 'target_not_found'):
            error = cron_support.annotate(broker_module.failure(code))['error']
            self.assertIs(error['retryable'], True, code)
            self.assertIsInstance(error['retryAfterMs'], int)
            self.assertTrue(error['remediation'])
        for code in ('action_delivered', 'needs_approval', 'tab_unverifiable', 'user_used_tab', 'paused', 'timeout',
                     'target_changed', 'not_linked', 'scripts_disabled', 'agent_tabs_full'):
            error = cron_support.annotate(broker_module.failure(code))['error']
            self.assertIs(error['retryable'], False, code)
            self.assertNotIn('retryAfterMs', error)
            self.assertTrue(error['remediation'], code)
        delivered = cron_support.annotate(broker_module.failure('action_delivered'))['error']
        self.assertIs(delivered['neverRetry'], True)
        self.assertIn('Never retry', delivered['remediation'])
        self.assertIn('fresh agent tab', cron_support.REMEDIATION['tab_unverifiable'])
        self.assertEqual(cron_support.annotate({'ok': True, 'data': {}}), {'ok': True, 'data': {}})

    def test_every_broker_code_has_a_remediation(self):
        self.assertEqual(set(broker_module.ERROR_MESSAGES) - set(cron_support.REMEDIATION), set())


class ArgumentHints(unittest.TestCase):
    def call(self, name, args):
        tool = BY_NAME[name]
        value, fixes = cron_support.fix_aliases(tool['parameters'], dict(args))
        try:
            validate(tool['canonical'], value)
            return {'ok': True, 'args': value, 'fixes': fixes}
        except ValueError:
            return cron_support.invalid_args(tool, tool['parameters'], value)

    def test_click_index_exact_button_get_hints_not_bare_invalid_args(self):
        for key, phrase in (('index', 'chrome_find_element'), ('exact', 'chrome_click_by_text'), ('button', 'left-clicks')):
            value = self.call('chrome_click', {'tabId': 1, 'selector': 'a', key: 1 if key != 'exact' else True})
            self.assertEqual(value['error']['code'], 'invalid_args')
            self.assertIn(phrase, value['error']['message'])
            self.assertIn('Nothing was sent to Chrome', value['error']['message'])
            self.assertIn('nodeId', value['error']['message'])
            self.assertIs(value['error']['retryable'], False)

    def test_wrong_names_and_missing_required(self):
        value = self.call('chrome_type_into_field', {'tabId': 1, 'nodeId': 'n1', 'value': 'hi'})
        self.assertIn("use 'text'", value['error']['message'])
        self.assertIn('missing required text', value['error']['message'])
        value = self.call('chrome_find_element', {'tabId': 1, 'aria_label': 'Post'})
        self.assertIn("use 'name'", value['error']['message'])

    def test_same_meaning_spellings_are_fixed(self):
        value = self.call('chrome_click', {'tab_id': '42', 'node_id': 'n7'})
        self.assertEqual(value['args'], {'tabId': 42, 'nodeId': 'n7'})
        value = self.call('chrome_dom_snapshot', {'tabId': '7'})
        self.assertEqual(value['args'], {'tabId': 7})
        # A key given in both spellings is not merged; the camelCase one wins and the other is refused.
        value = self.call('chrome_click', {'tabId': 1, 'tab_id': 2, 'selector': 'a'})
        self.assertEqual(value['error']['code'], 'invalid_args')


class PluginHandler(Base):
    """The registered handlers (gateway process) end to end."""

    def register(self, config=None):
        ctx = FakeCtx(config or {})
        root = Path(self.tmp.name)
        for patch in (mock.patch.object(plugin, '_home', lambda: root / 'profiles' / 'test'),
                      mock.patch.object(plugin, '_root', lambda home: root),
                      mock.patch.object(plugin, '_api_key', lambda: 'api-key'),
                      mock.patch.object(plugin, '_in_gateway_process', lambda: False),
                      mock.patch.object(plugin, '_launched_as_gateway_run', lambda: False)):
            patch.start()
            self.addCleanup(patch.stop)
        plugin.register(ctx)
        self.addCleanup(ctx.unload)
        return ctx

    def test_click_with_index_is_answered_by_the_plugin_and_never_sent(self):
        token = self.pair()
        _, fake = self.chrome(token)
        ctx = self.register()
        value = json.loads(ctx.tools['chrome_click']({'tabId': 1, 'selector': 'a', 'index': 2}))
        self.assertEqual(value['error']['code'], 'invalid_args')
        self.assertIn('chrome_find_element', value['error']['message'])
        self.assertEqual(fake.commands, [])

    def test_chrome_ready_is_registered_with_the_sidecar_toolset(self):
        ctx = self.register()
        self.assertIn('chrome_ready', ctx.tools)
        self.assertIn('pre_llm_call', ctx.hooks)
        value = json.loads(ctx.tools['chrome_ready']({'origins': ['not a url']}))
        self.assertEqual(value['error']['code'], 'invalid_args')

    def test_cron_guidance_only_for_cron_runs_that_mention_the_browser(self):
        hook = self.register().hooks['pre_llm_call']
        value = hook(user_message='Open x.com in Chrome and read the timeline', platform='cron', is_first_turn=True)
        self.assertIn('chrome_ready', value['context'])
        self.assertIn('tool_search', value['context'])
        self.assertIn('retryable', value['context'])
        self.assertIsNone(hook(user_message='Open Chrome', platform='telegram', is_first_turn=True))
        self.assertIsNone(hook(user_message='Summarise my email', platform='cron', is_first_turn=True))
        self.assertIsNone(hook(user_message='Open Chrome', platform='cron', is_first_turn=False))

    def test_panel_fence_allows_chrome_ready(self):
        self.assertIsNone(plugin._panel_fence('chrome_ready', {}, session_id='chrome-' + 'a' * 32))


@unittest.skipUnless(importlib.util.find_spec('yaml') is not None, 'needs PyYAML (Hermes ships it; a bare CI venv does not)')
class DoctorCronChecks(unittest.TestCase):
    def home(self, config, jobs=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name)
        import yaml
        (home / 'config.yaml').write_text(yaml.safe_dump(config), encoding='utf-8')
        if jobs is not None:
            (home / 'cron').mkdir()
            (home / 'cron' / 'jobs.json').write_text(json.dumps({'jobs': jobs}), encoding='utf-8')
        return home

    def test_job_whose_toolsets_omit_sidecar_is_flagged_with_the_fix(self):
        home = self.home({'plugins': {'enabled': ['atlas-sidecar-chrome']}}, [
            {'id': 'abc123', 'name': 'X replies', 'prompt': 'Use chrome_tabs_list then reply', 'enabled_toolsets': ['web', 'file']},
            {'id': 'ok1', 'name': 'ok', 'prompt': 'Use Sidecar for Chrome', 'enabled_toolsets': ['sidecar-chrome']},
            {'id': 'ok2', 'name': 'default', 'prompt': 'chrome_navigate somewhere'},
            {'id': 'mail', 'name': 'mail', 'prompt': 'summarise mail', 'enabled_toolsets': ['web']},
            {'id': 'sc', 'name': 'script', 'no_agent': True, 'script': 'x.py'},
        ])
        lines = cron_support.cron_checks(home)
        failed = [line for ok, line in lines if not ok]
        self.assertEqual(len(failed), 1, lines)
        self.assertIn('abc123', failed[0])
        self.assertIn('web,file,sidecar-chrome', failed[0])
        self.assertTrue(any('script-only' in line for ok, line in lines if ok))

    def test_plugin_disabled_and_toolset_disabled(self):
        home = self.home({'plugins': {'enabled': []}, 'agent': {'disabled_toolsets': ['sidecar-chrome']},
                          'platform_toolsets': {'cron': ['web']}, 'known_plugin_toolsets': {'cron': ['sidecar-chrome']}})
        failed = [line for ok, line in cron_support.cron_checks(home) if not ok]
        self.assertEqual(len(failed), 3, failed)
        self.assertTrue(any('plugins enable' in line for line in failed))
        self.assertTrue(any('disabled_toolsets' in line for line in failed))
        self.assertTrue(any('platform_toolsets.cron' in line for line in failed))


class Descriptions(unittest.TestCase):
    def test_ready_schema_names_every_verdict_and_says_call_first(self):
        text = cron_support.READY_SCHEMA['description']
        for verdict in cron_support.VERDICT_FIX:
            if verdict not in ('unknown_target',):
                self.assertIn(verdict, text)
        self.assertIn('FIRST', text)
        self.assertTrue(text.startswith('Sidecar for Chrome'))

    def test_origins_normalised_and_refused(self):
        self.assertEqual(cron_support.normalize_origins(['https://X.com/home?x=1', 'https://x.com']), ['https://x.com'])
        for bad in (['file:///etc/passwd'], ['https://user@x.com'], ['javascript:1'], ['x'] * 11, 'https://x.com'):
            with self.assertRaises(ValueError):
                cron_support.normalize_origins(bad)


if __name__ == '__main__':
    unittest.main()
