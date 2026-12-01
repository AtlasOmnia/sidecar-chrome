# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Script client (0.2.0): a profile's own scripts call Sidecar tools without a model.

For deterministic jobs such as Hermes ``no_agent`` cron scripts. Every call goes through the same
authenticated path as other non-gateway Hermes processes (``_remote``: this profile's command key,
challenge, request MAC, response proof) to the broker in the running Hermes gateway, and is marked
``caller: cron`` + ``client: script``. Those two values are fixed here, not taken from arguments:

- the extension treats a script exactly like an unattended cron run (granted sites only, the profile's
  own agent tabs only, never waits for an approval, user-used or user tabs refused), and never applies
  "May use my tabs" or chat/panel rules to it;
- it refuses every script command with ``scripts_disabled`` unless the user turned on "Scripts may use
  this Chrome" for the profile in the Sidecar panel (default off).

Use from Python (stdlib only)::

    import sys; sys.path.insert(0, PLUGIN_DIR)        # the folder that holds this plugin
    import atlas_sidecar_chrome_client as sidecar
    client = sidecar.SidecarClient()                  # HERMES_HOME's profile; one session per client
    tabs = client.call('chrome_tabs_list')            # {'ok': True, 'data': ...} or {'ok': False, 'error': ...}

or from any language through the JSON CLI (see ``main``). Exit codes: 0 ok, 1 Sidecar or Chrome
refused or failed the action (JSON ``error.code``), 2 bad usage or arguments (nothing was sent),
3 Sidecar is not reachable (gateway or broker not running, or Chrome not connected).

0.3.0: every call waits (``wait_seconds``, default 45, at most 60) for the gateway's broker and the Chrome
extension to come up, so a sleeping MV3 worker or a gateway restart does not fail a script. Failures carry
``retryable`` (+ ``retryAfterMs``) and ``remediation``; ``action_delivered`` is never retryable. Start a script
with ``client.ready(origins=[...])`` (CLI: ``sidecar-chrome ready --origin URL``) for one readiness verdict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import uuid

from . import _profile, _remote, _root, _location
from . import cron_support
from . import refusal_fixes
from .catalog import BY_CANONICAL, BY_NAME, validate
from .pairing import PairingStateUnreadable, StateNotPrivate, valid_label

CALLER = 'cron'      # never anything else: scripts are unattended
CLIENT = 'script'
EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_UNAVAILABLE = 0, 1, 2, 3
UNAVAILABLE = frozenset({'not_running', 'not_connected', 'replaced', 'state_unavailable'})
SESSION_ARG = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,100}$')
SESSION_ENV = 'SIDECAR_CHROME_SESSION'
WAIT_SECONDS = 45   # 0.3.0: how long a call waits for the broker and Chrome to come up (0-60)
NOT_READY_UNAVAILABLE = frozenset({'broker_not_running', 'extension_not_connected'})
CLI_DESCRIPTION = ('Call one Sidecar for Chrome tool for this Hermes profile and print its JSON result. Scripts always '
                   "follow the cron rules and need 'Scripts may use this Chrome' on for the profile in the Sidecar panel. "
                   'Exit codes: 0 ok, 1 refused/failed, 2 usage, 3 not reachable.')


def default_home():
    """This process's Hermes profile home: HERMES_HOME (set for cron scripts), else Hermes's own rule."""
    value = os.environ.get('HERMES_HOME')
    if value:
        return Path(value)
    try:
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home())
    except ImportError:
        return Path.home() / '.hermes'


def new_session():
    """A fresh script session id: pass it to every call of one script run (``--session``)."""
    return 'run-' + uuid.uuid4().hex


def canonical_tool(name):
    """``chrome_tabs_list`` or ``chrome.tabs.list`` -> ``chrome.tabs.list``; None if unknown."""
    if not isinstance(name, str):
        return None
    if name in BY_CANONICAL:
        return name
    tool = BY_NAME.get(name)
    return tool['canonical'] if tool else None


_STATE_ERRORS = (StateNotPrivate, PairingStateUnreadable, OSError)


class UsageError(ValueError):
    """Bad tool name or arguments: nothing was sent (CLI exit code 2)."""


def _usage(message):
    return {'ok': False, 'error': {'code': 'invalid_args', 'message': message}}


# R27 (review F8): local state problems become one fixed JSON error (exit 3), never a traceback with paths.
STATE_UNAVAILABLE = {'ok': False, 'error': {'code': 'state_unavailable', 'message': (
    "Sidecar for Chrome could not use this Hermes profile's local state (missing, unreadable or not private). "
    'Run hermes -p <profile> sidecar-chrome doctor (or /sidecar-chrome doctor) for details.')}}


class SidecarClient:
    """One script run's connection settings. ``session``: reuse one id for all calls of a run (default:
    a fresh id per client). ``target``: the paired Chrome's label (default: the profile's chrome_target
    setting is NOT read here; give it when several Chromes are linked)."""

    def __init__(self, home=None, session=None, target=None, timeout_ms=None, wait_seconds=WAIT_SECONDS):
        self.home = Path(home) if home is not None else default_home()
        if session is not None and (not isinstance(session, str) or not SESSION_ARG.fullmatch(session)):
            raise ValueError('session must be 1-101 characters: letters, digits, _ . : -')
        if target is not None and not valid_label(target):
            raise ValueError('target must be a pairing label of 1-40 characters')
        self.session = session or new_session()
        self.target = target
        self.timeout_ms = timeout_ms
        if isinstance(wait_seconds, bool) or not isinstance(wait_seconds, (int, float)) or not 0 <= wait_seconds <= 60:
            raise ValueError('wait_seconds must be 0-60')
        self.wait_ms = int(wait_seconds * 1000)
        self.profile = _profile(self.home)
        root = _root(self.home)
        self._root = root
        self._key_dir = _location(self.home, self.profile).key_dir

    @property
    def wire_session(self):
        """What the broker sees: a hash of the profile and the run's id, prefixed ``script-`` so a script
        never shares a data-flow read set with an agent session."""
        digest = hashlib.sha256(('sidecar-chrome/script|' + self.profile + '|' + self.session).encode('utf-8'))
        return 'script-' + digest.hexdigest()[:32]

    def prepare(self, tool, args=None, timeout_ms=None):
        """``(canonical, args, target)`` checked against the tool schema, else UsageError."""
        canonical = canonical_tool(tool)
        if canonical is None:
            raise UsageError('Unknown Sidecar tool name.')
        args = {} if args is None else args
        if not isinstance(args, dict):
            raise UsageError('Tool arguments must be a JSON object.')
        args = dict(args)
        target = args.pop('target', self.target)
        limit = timeout_ms if timeout_ms is not None else self.timeout_ms
        if limit is not None and 'timeoutMs' not in args:
            args['timeoutMs'] = limit
        if target is not None and not valid_label(target):
            raise UsageError('Invalid arguments for ' + canonical + ': target must be a pairing label of 1-40 characters.')
        tool_entry = BY_CANONICAL[canonical]
        args, _fixes = cron_support.fix_aliases(tool_entry['parameters'], args)
        try:
            validate(canonical, args)
        except (ValueError, TypeError, OverflowError):
            raise UsageError(cron_support.explain(tool_entry, tool_entry['parameters'], args)) from None
        return canonical, args, target

    def send(self, prepared):
        canonical, args, target = prepared
        # 0.4.6 review: scripts get the same {fixId, text} fix on a refusal as the agent's tools.
        return refusal_fixes.attach(cron_support.annotate(_remote(self._key_dir, self._root, self.profile, canonical, args, CALLER,
                                                                  target, self.wire_session, client=CLIENT,
                                                                  connect_wait_ms=self.wait_ms)), self.profile)

    def call(self, tool, args=None, timeout_ms=None):
        """Run one tool; returns the tool's JSON value ``{'ok': True, 'data': ...}`` or ``{'ok': False, 'error': ...}``."""
        if tool in (cron_support.READY_TOOL, 'chrome.ready'):
            args = {} if args is None else args
            if not isinstance(args, dict) or not set(args) <= {'origins', 'waitSeconds', 'target'}:
                return _usage('chrome_ready takes origins (up to 10 site URLs), waitSeconds (0-60) and target.')
            return self.ready(**args)
        try:
            prepared = self.prepare(tool, args, timeout_ms)
        except UsageError as exc:
            return _usage(str(exc))
        return self.send(prepared)

    def ready(self, origins=None, waitSeconds=None, target=None):
        """0.3.0: one readiness verdict ``{'ok': True, 'data': {'ready', 'verdict', 'fix', ...}}`` for this profile's
        scripts (scripts switch, pairing, link, connection, Pause, the given origins' cron grants)."""
        try:
            origins = cron_support.normalize_origins(origins)
            if target is not None and not valid_label(target):
                raise ValueError()
            wait = self.wait_ms if waitSeconds is None else int(waitSeconds * 1000)
            if not 0 <= wait <= 60000:
                raise ValueError()
        except (ValueError, TypeError):
            return _usage('chrome_ready takes origins (up to 10 site URLs), waitSeconds (0-60) and target.')
        value = _remote(self._key_dir, self._root, self.profile, 'sidecar.ready', {'origins': origins} if origins else {},
                        CALLER, target if target is not None else self.target, self.wire_session, client=CLIENT,
                        connect_wait_ms=wait)
        if value.get('ok') is False and value.get('error', {}).get('code') == 'not_running':
            return cron_support.verdict('broker_not_running')
        return refusal_fixes.attach(cron_support.annotate(value), self.profile)


_default = None


def call(tool, args=None, **options):
    """Module-level call with one client (and so one session) per process."""
    global _default
    if options:
        return SidecarClient(**options).call(tool, args)
    if _default is None:
        _default = SidecarClient(session=os.environ.get(SESSION_ENV) or None)
    return _default.call(tool, args)


def exit_code(value):
    data = value.get('data') if isinstance(value, dict) and value.get('ok') is True else None
    if isinstance(data, dict) and isinstance(data.get('verdict'), str) and 'ready' in data:   # chrome_ready
        return EXIT_OK if data['ready'] is True else (EXIT_UNAVAILABLE if data['verdict'] in NOT_READY_UNAVAILABLE else EXIT_REFUSED)
    if not isinstance(value, dict) or value.get('ok') is not True:
        code = value.get('error', {}).get('code') if isinstance(value, dict) and isinstance(value.get('error'), dict) else None
        return EXIT_UNAVAILABLE if code in UNAVAILABLE else EXIT_REFUSED
    return EXIT_OK


def setup_parser(parser):
    commands = parser.add_subparsers(dest='sidecar_command', metavar='{call,ready,new-session,tools}')
    run = commands.add_parser('call', help='Call one tool and print its JSON result.')
    run.add_argument('tool', help='Tool name, e.g. chrome_tabs_list or chrome.tabs.list')
    run.add_argument('args', nargs='?', default=None,
                     help="JSON object of tool arguments, or '-' to read it from standard input")
    run.add_argument('--session', default=None,
                     help=f'Script-run id shared by the calls of one run (default: ${SESSION_ENV}, else a fresh one)')
    run.add_argument('--target', default=None, help='Label of the paired Chrome (when several are linked)')
    run.add_argument('--timeout-ms', type=int, default=None, help='Command deadline in milliseconds (<= 90000)')
    run.add_argument('--home', default=None, help='Hermes profile home (default: $HERMES_HOME)')
    run.add_argument('--wait-seconds', type=float, default=WAIT_SECONDS,
                     help='How long to wait for the gateway and Chrome to come up (0-60, default 45)')
    ready = commands.add_parser('ready', help='Print one readiness verdict for this profile (exit 0 = ready).')
    ready.add_argument('--origin', action='append', default=None, help='A site the script will use (repeatable)')
    ready.add_argument('--wait-seconds', type=float, default=WAIT_SECONDS, help='Wait for Chrome (0-60, default 45)')
    ready.add_argument('--target', default=None, help='Label of the paired Chrome (when several are linked)')
    ready.add_argument('--home', default=None, help='Hermes profile home (default: $HERMES_HOME)')
    commands.add_parser('new-session', help='Print a fresh script-run id for --session.')
    commands.add_parser('tools', help='List the tool names.')
    return parser


def run_cli(namespace, stdin=None, stdout=None):
    """Execute a parsed CLI namespace; returns the exit code (the JSON goes to ``stdout``)."""
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    command = getattr(namespace, 'sidecar_command', None)
    if command == 'new-session':
        print(new_session(), file=stdout)
        return EXIT_OK
    if command == 'tools':
        for name in sorted(set(BY_NAME) | {cron_support.READY_TOOL}):
            print(name, file=stdout)
        return EXIT_OK
    if command == 'ready':
        try:
            client = SidecarClient(home=namespace.home, target=namespace.target, wait_seconds=namespace.wait_seconds)
        except _STATE_ERRORS:
            print(json.dumps(STATE_UNAVAILABLE), file=stdout)
            return EXIT_UNAVAILABLE
        except ValueError as exc:
            print(json.dumps(_usage(str(exc))), file=stdout)
            return EXIT_USAGE
        try:
            value = client.ready(origins=namespace.origin)
        except Exception:   # noqa: BLE001 - one fixed JSON error, never a traceback with local paths
            print(json.dumps(STATE_UNAVAILABLE), file=stdout)
            return EXIT_UNAVAILABLE
        print(json.dumps(value, separators=(',', ':'), allow_nan=False), file=stdout)
        return EXIT_USAGE if value.get('ok') is False and value.get('error', {}).get('code') == 'invalid_args' else exit_code(value)
    if command != 'call':
        print(json.dumps(_usage('Usage: sidecar-chrome call <tool> [<json args>|-] [--session ID] | ready [--origin URL]')), file=stdout)
        return EXIT_USAGE
    raw = namespace.args
    if raw == '-':
        raw = stdin.read()
    try:
        args = json.loads(raw) if raw not in (None, '') else {}
    except ValueError:
        print(json.dumps(_usage('Tool arguments are not valid JSON.')), file=stdout)
        return EXIT_USAGE
    timeout = namespace.timeout_ms
    if timeout is not None and not 0 < timeout <= 90000:
        print(json.dumps(_usage('--timeout-ms must be 1-90000.')), file=stdout)
        return EXIT_USAGE
    try:
        client = SidecarClient(home=namespace.home, session=namespace.session or os.environ.get(SESSION_ENV) or None,
                               target=namespace.target, timeout_ms=timeout,
                               wait_seconds=getattr(namespace, 'wait_seconds', WAIT_SECONDS))
    except _STATE_ERRORS:
        print(json.dumps(STATE_UNAVAILABLE), file=stdout)
        return EXIT_UNAVAILABLE
    except ValueError as exc:
        print(json.dumps(_usage(str(exc))), file=stdout)
        return EXIT_USAGE
    if namespace.tool in (cron_support.READY_TOOL, 'chrome.ready'):
        if not isinstance(args, dict):
            print(json.dumps(_usage('Tool arguments must be a JSON object.')), file=stdout)
            return EXIT_USAGE
        value = client.call(namespace.tool, args)
        print(json.dumps(value, separators=(',', ':'), allow_nan=False), file=stdout)
        return EXIT_USAGE if value.get('ok') is False else exit_code(value)
    try:
        prepared = client.prepare(namespace.tool, args)
    except UsageError as exc:
        print(json.dumps(_usage(str(exc))), file=stdout)
        return EXIT_USAGE
    try:
        value = client.send(prepared)
    except Exception:   # noqa: BLE001 - a script gets one fixed JSON error, never a traceback with local paths
        print(json.dumps(STATE_UNAVAILABLE), file=stdout)
        return EXIT_UNAVAILABLE
    print(json.dumps(value, separators=(',', ':'), allow_nan=False), file=stdout)
    return exit_code(value)


def handle_cli(namespace):
    """``hermes -p <profile> sidecar-chrome ...`` (Hermes plugin CLI command)."""
    sys.exit(run_cli(namespace))


def main(argv=None):
    parser = argparse.ArgumentParser(prog='sidecar-chrome', description=CLI_DESCRIPTION)
    setup_parser(parser)
    return run_cli(parser.parse_args(argv))


__all__ = ['SidecarClient', 'UsageError', 'call', 'new_session', 'canonical_tool', 'exit_code', 'main',
           'EXIT_OK', 'EXIT_REFUSED', 'EXIT_USAGE', 'EXIT_UNAVAILABLE']
