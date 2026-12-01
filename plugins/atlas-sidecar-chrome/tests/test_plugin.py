# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""register(ctx) with a fake Hermes plugin context: tools, slash command, skill, hook, unload,
gateway-only broker, in-process and HTTP tool dispatch, screenshot image results."""
import base64
import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from .helpers import EXT, Client, Cred, pair_body, pair_cred, plugin, request
from sidecar_chrome_test_plugin.catalog import TOOLS

PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 32


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class FakeCtx:
    def __init__(self, config=None, full=True):
        self.config = config or {}
        self.tools, self.commands, self.skills, self.hooks, self.unloads = {}, {}, {}, {}, []
        if not full:
            self.register_hook = None
            self.on_unload = None

    def get_config(self, key, default=None):
        return self.config.get(key, default)

    def register_tool(self, name, toolset, schema, handler, check_fn=None, requires_env=None, is_async=False,
                      description='', emoji='', override=False):
        assert toolset == 'sidecar-chrome' and not override and schema['name'] == name
        self.tools[name] = handler

    def register_command(self, name, handler, description='', args_hint='', argument_mode=None):
        self.commands[name] = handler

    def register_skill(self, name, path, description=''):
        assert Path(path).is_file()
        self.skills[name] = path

    def register_hook(self, name, callback):
        self.hooks[name] = callback

    def on_unload(self, callback):
        self.unloads.append(callback)

    def unload(self):
        for callback in reversed(self.unloads):
            callback()


class PluginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / 'profiles' / 'work'
        # The location helper decides: <root>/sidecar-chrome and <home>/sidecar-chrome on macOS/Linux,
        # %LOCALAPPDATA%\\Atlas Omnia\\Sidecar for Chrome\\<root id> on Windows (tests/__init__ redirects it).
        self.location = plugin.state_location(self.home, self.root, 'work')
        self.state = self.location.pairing_dir
        self.keys = self.location.key_dir
        # TMPDIR may sit under ~/.hermes, where the real root rule would resolve to the live root.
        patches = [mock.patch.object(plugin, '_home', lambda: self.home),
                   mock.patch.object(plugin, '_root', lambda home: self.root),
                   mock.patch.object(plugin, '_api_key', lambda: 'api-key')]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.port = free_port()

    def gateway(self, on=True):
        argv = mock.patch.object(sys, 'argv', ['hermes', 'gateway', 'run'] if on else ['hermes', 'chat'])
        argv.start()
        self.addCleanup(argv.stop)
        env = mock.patch.dict(os.environ, {'_HERMES_GATEWAY': '1'} if on else {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        if not on:
            os.environ.pop('_HERMES_GATEWAY', None)
        modules = mock.patch.dict(sys.modules, {'gateway.run': types.ModuleType('gateway.run')} if on else {})
        modules.start()
        self.addCleanup(modules.stop)
        if not on:
            sys.modules.pop('gateway.run', None)

    def register(self, **kwargs):
        ctx = FakeCtx({'broker_port': self.port}, **kwargs)
        plugin.register(ctx)
        self.addCleanup(ctx.unload)
        return ctx

    def test_cli_process_registers_without_broker_or_state(self):
        self.gateway(False)
        ctx = self.register()
        self.assertEqual(sorted(ctx.tools), sorted([t['name'] for t in TOOLS] + ['chrome_ready']))
        self.assertEqual(len(ctx.tools), 48)   # 0.4.0: + 9 chrome_mail_* tools; 0.4.2: + 2 mail tab tools
        self.assertEqual(list(ctx.commands), ['sidecar-chrome'])
        self.assertEqual(list(ctx.skills), ['chrome-guidance'])
        self.assertEqual(list(ctx.hooks), ['pre_tool_call', 'pre_llm_call'])   # 0.3.0: cron guidance
        self.assertEqual(len(ctx.unloads), 1)
        self.assertFalse(self.keys.exists())
        self.assertFalse(self.state.exists())
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=0.5).close()
        result = json.loads(ctx.tools['chrome_tabs_list']({}))
        self.assertEqual(result['error']['code'], 'not_running')
        self.assertIn('Sidecar for Chrome is not running', result['error']['message'])
        result = json.loads(ctx.tools['chrome_navigate']({}))
        self.assertEqual(result['error']['code'], 'invalid_args')

    def wait_listening(self, seconds=5.0):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=0.2).close()
                return True
            except OSError:
                time.sleep(0.05)
        return False

    def test_gateway_launch_attaches_once_gateway_run_is_imported(self):
        # Hermes discovers plugins on a background thread at CLI startup, so register() can run in the
        # `hermes gateway run` process before gateway.run is imported (seen live: the default profile
        # then had no broker attachment and no command key, and /sidecar-chrome pair failed).
        self.gateway(False)
        with mock.patch.object(sys, 'argv', ['/opt/hermes/hermes_cli/main.py', 'gateway', 'run']):
            ctx = self.register()
            self.assertFalse(self.wait_listening(0.3), 'no broker before the gateway is importable')
            self.gateway(True)
            self.assertTrue(self.wait_listening(), 'the broker starts once this is provably the gateway')
        key = self.keys / 'command-work.key'
        for _ in range(100):
            if key.exists():
                break
            time.sleep(0.05)
        self.assertTrue(key.exists(), 'the profile command key is written')
        ctx.unload()
        self.assertFalse(key.exists())
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=0.5).close()

    def test_deferred_attach_never_happens_after_unload_or_outside_gateway_run(self):
        self.gateway(False)
        with mock.patch.object(sys, 'argv', ['/opt/hermes/hermes_cli/main.py', 'gateway', 'run']):
            ctx = self.register()
            ctx.unload()
        with mock.patch.object(sys, 'argv', ['/opt/hermes/hermes_cli/main.py', 'chat', '-q', 'gateway run']):
            self.register()
        self.gateway(True)
        self.assertFalse(self.wait_listening(1.0), 'unloaded, or not launched as `gateway run`: no broker')
        self.assertFalse(self.keys.exists())

    def test_dashboard_importing_gateway_never_hosts_or_waits(self):
        self.gateway(True)  # gateway.run sets the marker even when merely imported by Desktop
        for argv in (['hermes', 'dashboard'], ['hermes', 'serve'], ['hermes', 'chat'],
                     ['hermes', '--tui'], ['hermes', 'acp'],
                     ['hermes', 'chat', '-q', 'gateway', 'run'],
                     ['hermes', '--profile', 'gateway', 'run']):
            with self.subTest(argv=argv), mock.patch.object(sys, 'argv', argv), \
                    mock.patch.object(plugin.threading, 'Thread') as thread:
                ctx = self.register()
                self.assertFalse(plugin._in_gateway_process())
                self.assertFalse(plugin._launched_as_gateway_run())
                thread.assert_not_called()
                self.assertFalse(self.keys.exists())
                self.assertFalse(self.state.exists())
                self.assertFalse(self.wait_listening(0.1))
                doctor = ctx.commands['sidecar-chrome']('doctor')
                self.assertIn('non-gateway client; never hosts', doctor)
                self.assertIn('misconfiguration', doctor)
                with mock.patch.object(plugin, '_remote', return_value={'ok': False}) as remote:
                    ctx.tools['chrome_tabs_list']({})
                    remote.assert_called_once()
                ctx.unload()

    def test_gateway_argv_identity(self):
        self.gateway(True)
        for argv in (['hermes', 'gateway', 'run'],
                     ['hermes', '-p', 'work', 'gateway', 'run', '--multiplex'],
                     ['hermes', '--profile=work', 'gateway', 'run']):
            with self.subTest(argv=argv), mock.patch.object(sys, 'argv', argv):
                self.assertTrue(plugin._in_gateway_process())
                ctx = self.register()
                self.assertTrue(self.wait_listening())
                ctx.unload()

    def test_dashboard_cron_keeps_cron_caller_on_remote_path(self):
        self.gateway(True)
        with mock.patch.object(sys, 'argv', ['hermes', 'dashboard']), \
                mock.patch.object(plugin, '_session_env', lambda k: '1' if k == 'HERMES_CRON_SESSION' else ''):
            self.assertEqual(plugin._caller(None), 'cron')

    def test_manifest_lists_exact_tools(self):
        manifest = (Path(plugin.__file__).parent / 'plugin.yaml').read_text(encoding="utf-8")
        declared = [line.strip()[2:] for line in manifest.splitlines() if line.startswith('  - chrome_')]
        self.assertEqual(sorted(declared), sorted([t['name'] for t in TOOLS] + ['chrome_ready']))

    def test_without_hook_or_unload_no_broker(self):
        self.gateway(True)
        self.register(full=False)
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=0.5).close()

    def test_slash_command_pair_status_unpair(self):
        self.gateway(False)
        command = self.register().commands['sidecar-chrome']
        self.assertIn('Not paired', command('status'))
        self.assertIn('Not paired', command(''))
        # R2 P4: no broker this process can reach -> an explanation and no pending code.
        text = command('pair')
        self.assertIn('No pairing code was created', text)
        self.assertNotRegex(text, r'[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}')
        self.assertFalse((self.state / 'pairing.json').exists())
        self.assertIn('No pairing code was created', command('pair Work Chrome'))
        self.assertIn('1-40 characters', command('pair ' + 'x' * 41))
        for bogus in ('bogus', 'link', 'unlink', 'status now'):
            self.assertIn('Usage', command(bogus))
        self.assertIn('No Chrome pairing belongs', command('unpair'))
        self.assertIn('needs the running Hermes gateway', command('link Work Chrome'))
        self.assertIn('No Chrome linked to this profile has that label', command('unlink Work Chrome'))
        self.assertFalse(self.keys.exists())
        self.assertFalse(self.state.exists())

    def test_panel_fence(self):
        self.gateway(False)
        fence = self.register().hooks['pre_tool_call']
        panel = 'chrome-' + 'a' * 32
        self.assertIsNone(fence(tool_name='terminal', args={}, session_id='other'))
        self.assertIsNone(fence(tool_name='chrome_tabs_list', args={}, session_id=panel))
        self.assertIsNone(fence(tool_name='skill_view', args={}, conversation_id=panel))
        self.assertEqual(fence(tool_name='terminal', args={}, session_id=panel)['action'], 'block')
        self.assertEqual(fence(tool_name='tool_call', args={'calls': [{'name': 'terminal'}]}, session_id=panel)['action'], 'block')
        self.assertIsNone(fence(tool_name='tool_call', args={'calls': [{'name': 'chrome_click'}]}, session_id=panel))

    def test_gateway_broker_in_process_remote_and_screenshot(self):
        self.gateway(True)
        ctx = self.register()
        command = ctx.commands['sidecar-chrome']
        text = command('pair')
        code = text.split(': ', 1)[1].split()[0]
        self.assertRegex(code, r'^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$')
        self.assertIn('listening on 127.0.0.1:%d' % self.port, text)   # R2 P4: the port is printed
        # Pair codes are written to the shared root state, not the profile home.
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((self.state / 'pairing.json').stat().st_mode), 0o600)
        body = pair_body(code, port=self.port)
        status, _, raw = request(self.port, '/v1/pair', body)
        self.assertEqual(status, 200)
        value = json.loads(raw)
        token = pair_cred(code, body, value, self.port)
        self.assertIn('"Chrome": Chrome not connected', command('status'))
        client = Client(self.port, token)
        self.addCleanup(client.close)
        self.assertEqual((client.ready['profile'], client.ready['links'], client.ready['protocol']), ('work', ['work'], 3))
        client.send({'type': 'links', 'profiles': ['work']})
        deadline = time.monotonic() + 2
        while 'linked profiles: work' not in command('status') and time.monotonic() < deadline:
            time.sleep(0.01)

        def answer():
            message = client.receive()
            data = {'tabs': []}
            if message['tool'] == 'chrome.screenshot':
                data = {'tabId': 3, 'windowId': 1, 'capturedAt': 'now',
                        'dataUrl': 'data:image/png;base64,' + base64.b64encode(PNG).decode()}
            client.send({'type': 'result', 'id': message['id'], 'ok': True, 'data': data})
            return message

        import threading
        holder = {}
        thread = threading.Thread(target=lambda: holder.update(m=answer()))
        thread.start()
        result = json.loads(ctx.tools['chrome_tabs_list']({}))
        thread.join(3)
        self.assertEqual(result, {'ok': True, 'data': {'tabs': []}})
        self.assertEqual((holder['m']['tool'], holder['m']['profile']), ('chrome.tabs.list', 'work'))
        self.assertIn('"Chrome": Chrome connected; linked profiles: work', command('status'))

        thread = threading.Thread(target=lambda: holder.update(m=answer()))
        thread.start()
        image = ctx.tools['chrome_screenshot']({})
        thread.join(3)
        self.assertIs(image['_multimodal'], True)
        self.assertEqual(image['content'][1]['type'], 'image_url')
        self.assertTrue(image['content'][1]['image_url']['url'].startswith('data:image/png;base64,'))
        summary = json.loads(image['text_summary'])
        self.assertEqual(summary['tabId'], 3)
        path = Path(summary['path'])
        self.assertEqual(path.read_bytes(), PNG)
        self.assertEqual(path.parent, self.location.screenshots_dir)
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        # The same tool from a non-gateway process goes over POST /v1/command with this profile's key.
        self.assertTrue((self.keys / 'command-work.key').exists())
        with mock.patch.object(plugin, '_in_gateway_process', lambda: False):
            thread = threading.Thread(target=lambda: holder.update(m=answer()))
            thread.start()
            result = json.loads(ctx.tools['chrome_tabs_list']({'timeoutMs': 5000}))
            thread.join(3)
        self.assertEqual(result, {'ok': True, 'data': {'tabs': []}})
        self.assertEqual((holder['m']['profile'], holder['m']['caller']), ('work', 'cli'))

        self.assertIn('unpaired "Chrome"', command('unpair'))
        self.assertEqual(client.receive(), {'close': 4401})
        ctx.unload()
        ctx.unloads.clear()
        with self.assertRaises(OSError):
            socket.create_connection(('127.0.0.1', self.port), timeout=0.5).close()
        self.assertFalse((self.keys / 'command-work.key').exists())
        self.assertFalse((self.state / 'command.key').exists())
        with mock.patch.object(plugin, '_in_gateway_process', lambda: False):
            self.assertEqual(json.loads(ctx.tools['chrome_tabs_list']({}))['error']['code'], 'not_running')

    def test_port_in_use_keeps_plugin_loaded(self):
        self.gateway(True)
        with socket.socket() as busy:
            busy.bind(('127.0.0.1', self.port))
            busy.listen()
            ctx = self.register()
            self.assertEqual(len(ctx.tools), 48)
            self.assertEqual(json.loads(ctx.tools['chrome_tabs_list']({}))['error']['code'], 'not_running')

    def test_invalid_screenshot_payload(self):
        for data in ({}, {'dataUrl': 'data:image/jpeg;base64,AAAA'}, {'dataUrl': 'data:image/png;base64,AAAA'},
                     {'dataUrl': 'data:image/png;base64,***'}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                plugin._screenshot({'ok': True, 'data': data}, Path(self.tmp.name) / 'shots')


if __name__ == '__main__':
    unittest.main()
