# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Unattended (cron) mode, wire protocol 2: one hub/broker for several Hermes profiles, several
pairings with their own sockets, links, routing, link requests and the caller of each command."""
import contextvars
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
import types
import unittest
from unittest import mock



def _has_module(name):
    """find_spec of a dotted name imports its parent and raises when the parent is missing."""
    try:
        return importlib.util.find_spec(name) is not None
    except ModuleNotFoundError:
        return False


from .helpers import EXT, ROOT, ChromeChat, Client, Cred, FakeAPI, Hub, pair_body, pair_cred, plugin, request
from .test_integration import BrokerBase, Responder, sse_events
from .test_plugin import FakeCtx, free_port
from sidecar_chrome_test_plugin import broker as broker_module
from sidecar_chrome_test_plugin import hub as hub_module
from sidecar_chrome_test_plugin.pairing import write_private


class TwoProfiles(BrokerBase):
    """Hub with main and moderation attached; pairings "Work" (from main) and "Mod" (from moderation)."""

    def setUp(self):
        super().setUp()
        self.mod_chat = ChromeChat(lambda: 'mod-key', self.api.port, '/p/moderation')
        self.mod_key_dir = Path(self.tmp.name) / 'profiles' / 'moderation' / 'sidecar-chrome'
        self.mod = self.hub.attach('moderation', self.mod_chat, key_dir=self.mod_key_dir)
        self.addCleanup(self.hub.detach, self.mod)

    def two(self, work_links=('test',), mod_links=('moderation',)):
        self.work_token = self.pair('test', 'Work')
        self.mod_token = self.pair('moderation', 'Mod')
        # Links beyond the creator exist only after a broker-issued link request was allowed (A6).
        for label, links in (('Work', work_links), ('Mod', mod_links)):
            for profile in links:
                self.store.add_link(label, profile)
        self.work, self.work_responder = self.connect(self.work_token, links=work_links, label='Work',
                                                      answer=lambda m: {'ok': True, 'data': 'work'})
        self.modc, self.mod_responder = self.connect(self.mod_token, links=mod_links, label='Mod',
                                                     answer=lambda m: {'ok': True, 'data': 'mod'})

    def code(self, profile, **kwargs):
        result = self.broker.command('chrome.tabs.list', {}, profile=profile, **kwargs)
        return result['data'] if result['ok'] else result['error']['code']


class HubAndPairings(TwoProfiles):
    def test_two_profiles_share_one_broker_and_ready_lists_them(self):
        self.assertEqual(self.hub.profiles(), ['moderation', 'test'])
        self.assertIs(self.hub.chat('moderation'), self.mod_chat)
        self.two()
        self.assertEqual(self.work.ready['profile'], 'test')
        self.assertEqual(self.modc.ready['profile'], 'moderation')
        self.assertEqual(self.modc.ready['links'], ['moderation'])
        self.assertNotIn('profiles', self.modc.ready)   # F-08: other attached profiles are not listed

    def test_two_pairings_have_separate_sockets_and_route_by_profile(self):
        self.two()
        self.assertEqual(self.code('test', caller='chat'), 'work')
        self.assertEqual(self.code('moderation', caller='cron'), 'mod')
        self.assertEqual(self.work_responder.commands[0]['profile'], 'test')
        self.assertEqual((self.mod_responder.commands[0]['profile'], self.mod_responder.commands[0]['caller']),
                         ('moderation', 'cron'))
        # Replacing one pairing's socket leaves the other alone.
        again = Client(self.port, self.work_token)
        self.addCleanup(again.close)
        self.assertTrue(self.broker.connected('Mod'))
        self.assertEqual(self.code('moderation'), 'mod')
        # Status is per pairing token and lists only that pairing (R2 T4: never other pairings' labels).
        for token, label in ((self.work_token, 'Work'), (self.mod_token, 'Mod')):
            value = json.loads(request(self.port, '/v1/status', token=token)[2])
            self.assertEqual(value['label'], label)
            self.assertEqual([p['label'] for p in value['pairings']], [label])

    def test_pair_with_existing_label_replaces_only_that_pairing(self):
        self.two()
        new = self.pair('test', 'Work')
        self.wait_for(lambda: {'close': 4401} in self.work_responder.other)
        self.assertIsNone(self.store.get(self.work_token.pairing_id))
        self.assertIsNotNone(self.store.get(new.pairing_id))
        self.assertTrue(self.broker.connected('Mod'))
        self.assertEqual(sorted(e['label'] for e in self.store.entries()), ['Mod', 'Work'])

    def test_invalid_links_frame_closes_the_socket(self):
        token = self.pair('test', 'Work')
        for bad in ([1], ['../x'], 'main', ['p'] * 65):
            with self.subTest(bad=bad):
                client = Client(self.port, token)
                self.addCleanup(client.close)
                client.send({'type': 'links', 'profiles': bad})
                self.assertEqual(client.receive(), {'close': 1002})

    def test_panel_chat_uses_the_creating_profiles_api_and_marks_the_conversation(self):
        self.two()
        status, _, raw = request(self.port, '/v1/chat', {'message': 'hi'}, token=self.mod_token)
        self.assertEqual(status, 200)
        conversation = sse_events(raw)[0][1]['conversationId']
        posts = [c for c in self.api.calls if c[0] == 'POST']
        self.assertEqual(posts[0][1], '/p/moderation/v1/runs')
        self.assertEqual(posts[0][2]['Authorization'], 'Bearer mod-key')
        self.assertEqual(self.broker._conversations[conversation], 'Mod')
        value = json.loads(request(self.port, '/v1/status', token=self.mod_token)[2])
        self.assertEqual(value['chat'], {'available': True, 'reason': None})

    def test_chat_unavailable_when_creating_profile_is_not_loaded(self):
        token = self.pair('elsewhere', 'Other')
        value = json.loads(request(self.port, '/v1/status', token=token)[2])
        self.assertFalse(value['chat']['available'])
        self.assertIn('not loaded', value['chat']['reason'])
        status, _, raw = request(self.port, '/v1/chat', {'message': 'hi'}, token=token)
        self.assertEqual((status, json.loads(raw)['error']['code']), (503, 'chat_failed'))


class Routing(TwoProfiles):
    def test_single_link_target_setting_argument_and_panel(self):
        self.two(work_links=('test', 'moderation'))
        self.assertEqual(self.code('test'), 'work')
        result = self.broker.command('chrome.tabs.list', {}, profile='moderation')
        self.assertEqual(result['error']['code'], 'no_target')
        self.assertNotIn('Work', result['error']['message'])   # B12: no labels in model-visible errors
        self.assertNotIn('Mod,', result['error']['message'])
        self.assertEqual(self.code('moderation', configured='Work'), 'work')
        self.assertEqual(self.code('moderation', configured='mod'), 'mod')          # case-insensitive label
        self.assertEqual(self.code('moderation', configured='Mod', target='Work'), 'work')  # argument wins
        self.broker.note_conversation('chrome-' + 'd' * 32, 'Work')
        self.assertEqual(self.code('moderation', configured='Mod', conversation='chrome-' + 'd' * 32), 'work')
        # The argument and the setting only choose among the profile's links.
        self.assertEqual(self.code('test', target='Mod'), 'not_linked')
        self.assertEqual(self.code('test', configured='Missing'), 'unknown_target')
        self.assertEqual(self.code('nobody'), 'not_linked')
        self.assertEqual(self.code(None), 'not_linked')
        for kwargs in ({'profile': 'nobody'}, {'profile': 'nobody', 'target': 'Nope'}, {'profile': 'test', 'target': 'Mod'}):
            message = self.broker.command('chrome.tabs.list', {}, **kwargs)['error']['message']
            self.assertNotIn('Labels', message)
            self.assertNotIn('Work', message)
            self.assertNotIn('"Mod"', message)
        self.assertIn('/sidecar-chrome link <label>', self.broker.command('chrome.tabs.list', {}, profile='nobody')['error']['message'])

    def test_hermes_side_unlink_and_disconnect(self):
        self.two(work_links=('test', 'moderation'))
        self.assertEqual(self.broker.unlink('moderation', 'work'), 'Work')
        self.assertEqual(self.code('moderation'), 'mod')
        self.assertEqual(self.code('moderation', target='Work'), 'not_linked')
        self.modc.close()
        self.wait_for(lambda: not self.broker.connected('Mod'))
        # 0.3.0 (R30): moderation's own Chrome (Mod) is down while Work is live: not_connected (was not_linked).
        self.assertEqual(self.code('moderation'), 'not_connected')
        self.assertEqual(self.code('moderation', target='Mod'), 'not_connected')
        self.work.close()
        self.wait_for(lambda: not self.broker.connected())
        self.assertEqual(self.code('test'), 'not_connected')

    def test_links_frame_can_only_remove(self):
        self.two()
        self.work.send({'type': 'links', 'profiles': ['test', 'moderation']})   # self-asserted extra link
        self.modc.send({'type': 'ping', 't': 1})
        time.sleep(0.2)
        self.assertEqual(self.broker.links('Work'), {'test'})
        self.assertEqual(self.code('moderation'), 'mod')
        self.assertEqual(self.code('moderation', target='Work'), 'not_linked')
        self.work.send({'type': 'links', 'profiles': []})                          # panel Remove
        self.wait_for(lambda: self.broker.links('Work') == set())
        self.assertEqual(self.code('test'), 'not_linked')
        self.work.send({'type': 'links', 'profiles': ['test']})                    # cannot re-add itself
        time.sleep(0.2)
        self.assertEqual(self.broker.links('Work'), set())
        self.assertEqual(self.code('test'), 'not_linked')
        self.assertEqual(self.store.links('Work'), set())   # persisted


class LinkRequests(TwoProfiles):
    def setUp(self):
        super().setUp()
        self.token = self.pair('test', 'Work')
        self.client = Client(self.port, self.token)
        self.addCleanup(self.client.close)
        self.client.send({'type': 'links', 'profiles': ['test']})
        self.wait_for(lambda: self.links('Work') == {'test'})

    def ask(self):
        state, label, pending = self.broker.request_link('moderation', 'work')
        self.assertEqual((state, label), ('sent', 'Work'))
        frame = self.client.receive()
        self.assertEqual(set(frame), {'type', 'id', 'profile'})
        self.assertEqual((frame['type'], frame['profile'], frame['id']), ('link_request', 'moderation', pending.id))
        return frame, pending

    def test_allowed_then_links_route(self):
        frame, pending = self.ask()
        self.client.send({'type': 'link_result', 'id': frame['id'], 'profile': 'moderation', 'allowed': True})
        self.client.send({'type': 'links', 'profiles': ['test', 'moderation']})
        self.assertEqual(pending.wait(2), 'allowed')
        self.wait_for(lambda: self.links('Work') == {'test', 'moderation'})
        self.assertEqual(self.broker.route('moderation')[0].label, 'Work')
        self.assertEqual(self.broker.request_link('moderation', 'Work')[0], 'linked')

    def test_denied(self):
        frame, pending = self.ask()
        self.client.send({'type': 'link_result', 'id': frame['id'], 'profile': 'moderation', 'allowed': False})
        self.assertEqual(pending.wait(2), 'denied')
        self.assertEqual(self.broker.route('moderation')[1]['error']['code'], 'not_linked')

    def test_timeout_and_late_or_foreign_answers_are_ignored(self):
        self.broker.link_timeout = 0.2
        frame, pending = self.ask()
        self.client.send({'type': 'link_result', 'id': frame['id'], 'profile': 'main', 'allowed': True})  # wrong profile
        self.assertEqual(pending.wait(2), 'timeout')
        self.client.send({'type': 'link_result', 'id': frame['id'], 'profile': 'moderation', 'allowed': True})
        self.client.send({'type': 'ping', 't': 1})
        self.assertEqual(self.client.receive(), {'type': 'pong', 't': 1})  # still connected, nothing changed
        self.assertEqual(self.broker._link_requests, {})
        self.assertEqual(self.broker.route('moderation')[1]['error']['code'], 'not_linked')

    def test_disconnect_settles_pending_request(self):
        _, pending = self.ask()
        self.client.close()
        self.assertEqual(pending.wait(3), 'not_connected')

    def test_unknown_unconnected_and_relink(self):
        self.assertEqual(self.broker.request_link('moderation', 'Nope')[0], 'unknown_target')
        self.pair('moderation', 'Mod')
        self.assertEqual(self.broker.request_link('test', 'Mod')[0:2], ('not_connected', 'Mod'))
        self.assertEqual(self.broker.unlink('test', 'Work'), 'Work')
        self.assertEqual(self.broker.route('test')[1]['error']['code'], 'not_linked')
        # Re-linking needs a fresh request allowed in the panel; until then nothing routes.
        self.assertEqual(self.broker.request_link('test', 'Work')[0], 'sent')
        self.assertEqual(self.client.receive()['type'], 'link_request')
        self.assertEqual(self.broker.route('test')[1]['error']['code'], 'not_linked')

    def test_malformed_link_result_closes(self):
        self.client.send({'type': 'link_result', 'id': 'x', 'profile': 'moderation', 'allowed': 'yes'})
        self.assertEqual(self.client.receive(), {'close': 1002})


class NewErrorCodes(BrokerBase):
    def test_fixed_messages_and_named_approval(self):
        token = self.pair()
        errors = iter([{'code': 'needs_approval', 'message': 'page secret'},
                       {'code': 'needs_approval', 'origin': 'https://www.reddit.com', 'action': 'chrome.click'},
                       {'code': 'needs_approval', 'origin': 'javascript:alert(1)', 'action': 'chrome.click'},
                       {'code': 'not_linked'}, {'code': 'outside_workspace', 'message': 'page secret'}])
        self.connect(token, answer=lambda m: {'ok': False, 'error': next(errors)})
        results = [self.broker.command('chrome.tabs.list', {}, profile='test', caller='cron')['error'] for _ in range(5)]
        self.assertEqual([r['code'] for r in results],
                         ['needs_approval', 'needs_approval', 'needs_approval', 'not_linked', 'outside_workspace'])
        self.assertEqual(results[0]['message'], broker_module.NEEDS_APPROVAL)
        self.assertIn('site grant', results[0]['message'])
        self.assertIn('Sidecar panel', results[0]['message'])
        self.assertIn('chrome.click on https://www.reddit.com', results[1]['message'])
        self.assertEqual(results[2]['message'], broker_module.NEEDS_APPROVAL)
        self.assertEqual(results[4]['message'], broker_module.ERROR_MESSAGES['outside_workspace'])
        self.assertIn('downloads', results[4]['message'])  # also the code for a user's download (cron mode)
        self.assertFalse(any('page secret' in r['message'] for r in results))


class HubLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_detach_of_last_profile_closes_broker(self):
        hub = Hub(self.tmp.name, 0)
        dirs = {p: Path(self.tmp.name) / 'profiles' / p / 'sidecar-chrome' for p in ('main', 'moderation')}
        one = hub.attach('main', ChromeChat(lambda: None), key_dir=dirs['main'])
        two = hub.attach('moderation', ChromeChat(lambda: None), key_dir=dirs['moderation'])
        broker = hub.broker
        port = broker.port
        keys = {p: d / f'command-{p}.key' for p, d in dirs.items()}
        self.assertTrue(all(k.exists() for k in keys.values()))
        self.assertFalse(hub.detach(one))
        self.assertIs(hub.broker, broker)
        self.assertFalse(keys['main'].exists())     # a detached profile's key is gone
        self.assertTrue(keys['moderation'].exists())
        socket.create_connection(('127.0.0.1', port), timeout=1).close()
        self.assertEqual(hub.profiles(), ['moderation'])
        self.assertTrue(hub.detach(two))
        self.assertIsNone(hub.broker)
        self.assertFalse(keys['moderation'].exists())
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
        with self.assertRaises(RuntimeError):
            hub.attach('main')

    def test_busy_port_is_retried_by_a_later_attach(self):
        with socket.socket() as busy:
            busy.bind(('127.0.0.1', 0))
            busy.listen()
            hub = Hub(self.tmp.name, busy.getsockname()[1])
            first = hub.attach('main')
            self.assertIsNone(hub.broker)
        second = hub.attach('moderation')
        self.assertIsNotNone(hub.broker)
        hub.detach(first)
        hub.detach(second)
        self.assertIsNone(hub.broker)

    def test_root_migration_on_attach_requires_repair(self):
        legacy = Path(self.tmp.name) / 'profiles' / 'moderation' / 'sidecar-chrome'
        write_private(legacy / 'pairing.json', json.dumps({   # private: R3 B1 reads only a private folder
            'tokenHash': hashlib.sha256(b'old-token').hexdigest(), 'extensionId': EXT, 'createdAt': 1}), self.tmp.name)
        hub = Hub(Path(self.tmp.name) / 'sidecar-chrome', 0)
        attachment = hub.attach('moderation', legacy_dir=legacy)
        self.addCleanup(hub.detach, attachment)
        # A1: a hash-only pairing cannot do protocol 3; it is kept only to say "pair again".
        self.assertEqual([(e['label'], e['profile']) for e in hub.store.legacy_entries()], [('Chrome', 'moderation')])
        self.assertEqual(hub.store.entries(), [])
        self.assertFalse((legacy / 'pairing.json').exists())
        self.assertNotIn(hashlib.sha256(b'old-token').hexdigest(), hub.store.path.read_text(encoding="utf-8"))
        client = Client(hub.broker.port, 'old-token', authenticate=False)   # an old extension keeps its token
        self.addCleanup(client.close)
        client.send({'type': 'auth', 'token': 'old-token'})
        self.assertEqual(client.receive(), {'close': 4426})


def load_copy(name):
    """The plugin imported again under another module name, as Hermes does for a second profile."""
    spec = importlib.util.spec_from_file_location(name, ROOT / '__init__.py', submodule_search_locations=[str(ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class PluginInGateway(unittest.TestCase):
    """register(ctx) for several profiles in one fake multiplexed gateway process."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.port = free_port()
        for patch in (mock.patch.object(sys, 'argv', ['hermes', 'gateway', 'run']),
                      mock.patch.dict(os.environ, {'_HERMES_GATEWAY': '1'}),
                      mock.patch.dict(sys.modules, {'gateway.run': types.ModuleType('gateway.run')})):
            patch.start()
            self.addCleanup(patch.stop)
        self.assertIsNone(hub_module.current())

    def register(self, module, profile, config=None):
        home = self.root / 'profiles' / profile
        with mock.patch.object(module, '_home', lambda: home), \
                mock.patch.object(module, '_root', lambda h: self.root), \
                mock.patch.object(module, '_api_key', lambda: 'api-key'):
            ctx = FakeCtx({'broker_port': self.port, **(config or {})})
            module.register(ctx)
        self.addCleanup(ctx.unload)
        return ctx

    def pair_and_connect(self, ctx, links, label='Chrome'):
        code = ctx.commands['sidecar-chrome']('pair ' + label).split(': ', 1)[1].split()[0]
        body = pair_body(code, port=self.port)
        status, _, raw = request(self.port, '/v1/pair', body)
        self.assertEqual(status, 200, raw)
        value = json.loads(raw)
        for profile in links:   # as if each link request had been allowed in the panel (A6)
            hub_module.current().store.add_link(label, profile)
        client = Client(self.port, pair_cred(code, body, value, self.port))
        self.addCleanup(client.close)
        client.send({'type': 'links', 'profiles': list(links)})
        responder = Responder(client, lambda m: {'ok': True, 'data': {'tool': m['tool']}})
        responder.start()
        broker = hub_module.current().broker
        deadline = time.monotonic() + 2
        while not (broker.connected(label) and broker.links(label) == set(links)) and time.monotonic() < deadline:
            time.sleep(0.01)
        return client, responder

    def test_profiles_under_different_module_names_share_one_hub_and_last_unload_closes(self):
        copy = load_copy('sidecar_chrome_second_profile_copy')
        self.addCleanup(sys.modules.pop, 'sidecar_chrome_second_profile_copy', None)
        self.assertIsNot(copy.register, plugin.register)
        main = self.register(plugin, 'main')
        hub = hub_module.current()
        mod = self.register(copy, 'moderation', {'broker_port': free_port()})  # first profile's port wins
        self.assertIs(sys.modules['atlas_sidecar_chrome_hub'].hub, hub)
        self.assertEqual(hub.profiles(), ['main', 'moderation'])
        self.assertEqual(hub.broker.port, self.port)
        keys = [plugin.state_location(self.root / 'profiles' / p, self.root, p).key_file for p in ('main', 'moderation')]
        self.assertEqual(len(set(k.parent for k in keys)), 2)
        self.assertTrue(all(k.exists() for k in keys))   # A5: one key per profile, in its own folder
        self.assertFalse((plugin.state_location(self.root, self.root, 'default').pairing_dir / 'command.key').exists())
        client, responder = self.pair_and_connect(main, ['main', 'moderation'])
        self.assertEqual(client.ready['links'], ['main', 'moderation'])
        self.assertEqual(json.loads(mod.tools['chrome_tabs_list']({}))['ok'], True)
        self.assertEqual(responder.commands[-1]['profile'], 'moderation')
        main.unload()
        main.unloads.clear()
        self.assertIs(hub_module.current(), hub)
        self.assertEqual(json.loads(mod.tools['chrome_tabs_list']({}))['ok'], True)
        mod.unload()
        mod.unloads.clear()
        self.assertIsNone(hub_module.current())
        self.assertFalse(any(k.exists() for k in keys))
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=0.5).close()
        self.assertEqual(json.loads(mod.tools['chrome_tabs_list']({}))['error']['code'], 'not_running')

    @unittest.skipUnless(_has_module('gateway.session_context'), 'needs hermes-agent on sys.path')
    def test_cron_session_passes_caller_cron(self):
        from gateway.session_context import _VAR_MAP
        ctx = self.register(plugin, 'moderation')
        _, responder = self.pair_and_connect(ctx, ['moderation'])

        def cron_run():
            # What cron/scheduler.py _CronRunScope.enter() binds for every cron job run.
            _VAR_MAP['HERMES_CRON_SESSION'].set('1')
            return ctx.tools['chrome_tabs_list']({})
        self.assertTrue(json.loads(contextvars.copy_context().run(cron_run))['ok'])
        self.assertEqual((responder.commands[-1]['caller'], responder.commands[-1]['profile']), ('cron', 'moderation'))

        def chat_turn():
            _VAR_MAP['HERMES_SESSION_PLATFORM'].set('telegram')
            _VAR_MAP['HERMES_CRON_SESSION'].set('')
            return ctx.tools['chrome_tabs_list']({})
        contextvars.copy_context().run(chat_turn)
        self.assertEqual(responder.commands[-1]['caller'], 'chat')

    def test_callers_from_environment_fallback(self):
        ctx = self.register(plugin, 'moderation')
        _, responder = self.pair_and_connect(ctx, ['moderation'])
        with mock.patch.object(plugin, '_session_env', lambda name: '1' if name == 'HERMES_CRON_SESSION' else ''):
            ctx.tools['chrome_tabs_list']({})
            self.assertEqual(responder.commands[-1]['caller'], 'cron')
            with mock.patch.object(plugin, '_in_gateway_process', lambda: False):  # external cron worker
                ctx.tools['chrome_tabs_list']({'timeoutMs': 5000})
            self.assertEqual(responder.commands[-1]['caller'], 'cron')
        with mock.patch.object(plugin, '_session_env', lambda name: ''):
            ctx.tools['chrome_tabs_list']({})
            self.assertEqual(responder.commands[-1]['caller'], 'unknown')
            ctx.tools['chrome_tabs_list']({}, session_id='chrome-' + 'e' * 32)
            self.assertEqual(responder.commands[-1]['caller'], 'panel')
            with mock.patch.object(plugin, '_in_gateway_process', lambda: False):
                ctx.tools['chrome_tabs_list']({'timeoutMs': 5000})
            self.assertEqual(responder.commands[-1]['caller'], 'cli')

    def test_target_argument_setting_and_schema(self):
        ctx = self.register(plugin, 'main', {'chrome_target': 'Second'})
        self.pair_and_connect(ctx, ['main'], 'First')
        _, second = self.pair_and_connect(ctx, ['main'], 'Second')
        self.assertTrue(json.loads(ctx.tools['chrome_tabs_list']({}))['ok'])
        self.assertEqual(len(second.commands), 1)
        self.assertTrue(json.loads(ctx.tools['chrome_tabs_list']({'target': 'First'}))['ok'])
        self.assertEqual(len(second.commands), 1)
        self.assertNotIn('target', second.commands[0]['args'])
        self.assertEqual(json.loads(ctx.tools['chrome_tabs_list']({'target': ''}))['error']['code'], 'invalid_args')
        self.assertEqual(json.loads(ctx.tools['chrome_tabs_list']({'target': 'Nope'}))['error']['code'], 'unknown_target')
        ctx.config['chrome_target'] = 7
        self.assertEqual(json.loads(ctx.tools['chrome_tabs_list']({}))['error']['code'], 'unknown_target')
        ctx.config['chrome_target'] = ''
        self.assertEqual(json.loads(ctx.tools['chrome_tabs_list']({}))['error']['code'], 'no_target')
        schema = plugin._schema(next(t for t in plugin.TOOLS if t['name'] == 'chrome_tabs_list'))
        self.assertEqual(schema['parameters']['properties']['target']['type'], 'string')

    def test_slash_link_unlink_status_and_unpair(self):
        main = self.register(plugin, 'main')
        mod = self.register(plugin, 'moderation')
        client, _ = self.pair_and_connect(main, ['main'], 'Main')
        command = mod.commands['sidecar-chrome']
        self.assertIn('No Chrome is linked to this profile', command('status'))
        text = command('link main')  # returns at once; the panel answers within link_timeout
        self.assertIn('Asked Chrome "Main"', text)
        self.assertIn('within 2 minutes', text)
        self.assertEqual(len(hub_module.current().broker._link_requests), 1)
        self.assertEqual(command('link Other'), 'No paired Chrome has that label. Use the label shown in that '
                                                'Chrome\'s Sidecar panel.')   # B12: no labels listed
        self.assertIn('"Main": Chrome connected; linked profiles: main', main.commands['sidecar-chrome']('status'))
        self.assertIn('No Chrome linked to this profile', command('unlink Main'))   # mod was never allowed
        self.assertIn('no longer uses Chrome "Main"', main.commands['sidecar-chrome']('unlink Main'))
        self.assertIn('unpaired "Main"', main.commands['sidecar-chrome']('unpair'))
        self.assertIn('Not paired', command('status'))

    def test_profile_pairing_migrates_to_root_on_gateway_load(self):
        legacy = self.root / 'profiles' / 'moderation' / 'sidecar-chrome'
        write_private(legacy / 'pairing.json', json.dumps({   # private: R3 B1 reads only a private folder
            'tokenHash': hashlib.sha256(b'old-token').hexdigest(), 'extensionId': EXT, 'createdAt': 1}), self.root)
        ctx = self.register(plugin, 'moderation')
        self.assertEqual(hub_module.current().store.legacy_entries()[0]['profile'], 'moderation')
        self.assertIn('"Chrome": paired by an older Sidecar version', ctx.commands['sidecar-chrome']('status'))


class RootResolution(unittest.TestCase):
    def test_root_of_profile_and_default_homes(self):
        outside = Path('/nonexistent-sidecar-root')
        self.assertEqual(plugin._root(outside / 'profiles' / 'moderation'), outside)
        with mock.patch.dict(sys.modules, {'hermes_constants': None}):
            self.assertEqual(plugin._root(outside / 'profiles' / 'moderation'), outside)
            self.assertEqual(plugin._root(outside), outside)


if __name__ == '__main__':
    unittest.main()
