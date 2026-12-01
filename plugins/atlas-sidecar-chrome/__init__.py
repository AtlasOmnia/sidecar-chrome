# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Sidecar for Chrome: native Hermes tools and a gateway-owned loopback broker shared by all profiles.

How a multiplexed Hermes gateway runs this plugin (hermes-agent, read for protocol 2):
- One PluginManager per profile home (hermes_cli/plugins.py ``_plugin_managers_by_home``,
  ``get_plugin_manager``); discovery runs under that home (plugins_loader ``_plugin_home_scope``
  -> ``set_hermes_home_override``), so ``register(ctx)`` runs once per profile with its own ``ctx``
  and ``get_hermes_home()`` = that profile's home. The module is imported under a per-profile name
  (plugins_loader ``_directory_module_name``), hence the process-wide hub in hub.py.
- Tools register into the profile's registry overlay (plugins_context ``register_tool`` with
  ``scope=manager.scope_key``); a turn binds its profile home (gateway/run.py
  ``_profile_runtime_scope``) and the registry looks tools up by ``hermes_home_key()``, so a handler
  only runs for the profile whose ``register`` created it; the closure's profile is the caller's.
- Cron runs bind ``HERMES_CRON_SESSION="1"`` (cron/scheduler.py ``_CronRunScope.enter``), read with
  ``gateway.session_context.get_session_env`` like tools/managed_gateway_identity.py does. Runs are
  in-process unless a systemd-managed gateway hands them to an external worker process; there the
  handler uses POST /v1/command with ``caller: cron``.
"""
from __future__ import annotations
import base64
import hashlib
import hmac
import http.client
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
import uuid

from . import hub as hub_module
from . import proto3
from .broker import CHALLENGE_PATH, VERSION, failure, resolve_label
from .catalog import TOOLS, BY_NAME, validate
from .chat_bridge import ChromeChat, SecretProvider, SecretUnavailable
from .location import adopt_old_profile_dir, adopt_old_state, doctor_report, doctor_text, state_location
from .pairing import (EXTENSION_RE, PairingStore, PairingStateUnreadable, ProfileDirMismatch, StateNotPrivate, claim_profile_dir,
                      read_command_key, valid_label, write_private)
from . import uploads
from . import cron_support
from . import locality
from . import refusal_fixes

log = logging.getLogger(__name__)


def _in_gateway_process():
    # Importing gateway.run (including from Desktop/cron) sets _HERMES_GATEWAY itself.
    # Neither is process identity. Require the actual CLI command as well; never consult
    # a runner weakref/private core API or forward gateway calls to a port holder.
    return (_launched_as_gateway_run() and os.environ.get('_HERMES_GATEWAY') == '1'
            and 'gateway.run' in sys.modules)


# Hermes may discover plugins on a background thread at CLI startup, so register() can run in the
# `hermes gateway run` process before gateway.run is imported. Such a process waits (bounded) until it
# is provably the gateway, then attaches; any other process never waits.
GATEWAY_WAIT_SECONDS = 120
GATEWAY_POLL_SECONDS = 0.1


def _launched_as_gateway_run():
    """Recognize the command, not words in a prompt or a global option's value.

    Profile selection can precede the command (or be stripped by Hermes already).
    Unknown leading flags fail closed rather than guessing their argument arity.
    Gateway options, including multiplex mode, follow ``gateway run``.
    """
    args = sys.argv[1:]
    while args:
        if args[0] in ('-p', '--profile'):
            if len(args) < 2:
                return False
            args = args[2:]
        elif args[0].startswith('--profile='):
            args = args[1:]
        elif args[0] in ('--quiet', '--verbose'):
            args = args[1:]
        else:
            break
    return args[:2] == ['gateway', 'run']


def _home():
    from hermes_constants import get_hermes_home
    return Path(get_hermes_home())


def _profile(home):
    return home.name if home.parent.name == 'profiles' else 'default'


def _root(home):
    """The Hermes ROOT holding this profile home (hermes_constants.get_default_hermes_root)."""
    try:
        from hermes_constants import get_default_hermes_root
        return Path(get_default_hermes_root(home=home))
    except (ImportError, TypeError):  # older Hermes without the ``home`` keyword: same rule
        return home.parent.parent if home.parent.name == 'profiles' else home


def _location(home, profile):
    """Where this profile's Sidecar state lives (location.state_location: the Hermes root on macOS/Linux,
    %LOCALAPPDATA%\\Atlas Omnia\\Sidecar for Chrome\\<root id> on Windows)."""
    return state_location(home, _root(home), profile)


_PANEL_ID = re.compile(r'chrome-[0-9a-f]{32}')


def _session_env(name):
    try:
        from gateway.session_context import get_session_env
        return get_session_env(name, '')
    except (ImportError, RuntimeError):
        return os.environ.get(name, '')


def _panel_conversation(session_id='', conversation_id='', **_):
    """The Sidecar panel conversation id (``chrome-<32 hex>``) of this turn, if it is one."""
    identities = [session_id, conversation_id]
    identities += [_session_env(k).rsplit(':', 1)[-1] for k in ('HERMES_SESSION_CHAT_ID', 'HERMES_SESSION_KEY')]
    return next((x for x in identities if isinstance(x, str) and _PANEL_ID.fullmatch(x)), None)


def _caller(panel_conversation):
    """``cron`` | ``panel`` | ``chat`` | ``cli`` | ``unknown``. Cron first: a cron run is never attended."""
    if str(_session_env('HERMES_CRON_SESSION') or '').strip().lower() in ('1', 'true', 'yes', 'on'):
        return 'cron'
    if panel_conversation:
        return 'panel'
    if not _in_gateway_process():
        return 'cli'
    if _session_env('HERMES_SESSION_PLATFORM') or _session_env('HERMES_SESSION_SOURCE'):
        return 'chat'
    return 'unknown'


def _api_key():
    from agent.secret_scope import get_secret, UnscopedSecretError
    try:
        return get_secret('API_SERVER_KEY', '')
    except UnscopedSecretError:
        raise SecretUnavailable() from None


def _port(ctx, name, default):
    value = ctx.get_config(name, default=default)
    return value if isinstance(value, int) and not isinstance(value, bool) and 1024 <= value <= 65535 else default


def _panel_fence(tool_name='', args=None, session_id='', conversation_id='', **kwargs):
    if not _panel_conversation(session_id, conversation_id):
        return None
    allowed = set(BY_NAME) | {cron_support.READY_TOOL, 'skill_view', 'skills_list', 'tool_search', 'tool_describe'}
    names = [tool_name]
    if tool_name == 'tool_call':
        calls = args.get('calls') if isinstance(args, dict) else None
        names = [c.get('name') if isinstance(c, dict) else None for c in calls] if isinstance(calls, list) and calls else [None]
    if all(isinstance(n, str) and n in allowed for n in names):
        return None
    return {'action': 'block', 'message': 'Chrome panel chats can use only Sidecar Chrome tools and skill/tool discovery. Ask in Hermes itself for other operations.'}


def _session(profile, caller, session_id='', conversation_id='', task_id='', **_):
    """Opaque per-session id for command frames (B3): derived from the Hermes session context the
    dispatcher passes (never from tool arguments), hashed with the profile so it reveals nothing.
    Chats use the conversation id (stable across compression); cron runs use the run's own session
    id (``cron_<job>_<timestamp>``, one per run). Unknown: a fresh id per call (nothing is shared)."""
    def text(value):
        return value if isinstance(value, str) and value and len(value) <= 512 else ''
    if caller == 'cron':
        raw = text(session_id) or text(task_id) or text(conversation_id) or text(_session_env('HERMES_SESSION_ID'))
        prefix = 'cron-'
    else:
        raw = (text(conversation_id) or text(session_id) or text(_session_env('HERMES_SESSION_ID'))
               or text(_session_env('HERMES_SESSION_KEY')))
        prefix = 's-'
    if not raw:
        return ('cron-' if caller == 'cron' else 'u-') + uuid.uuid4().hex
    return prefix + hashlib.sha256(('sidecar-chrome/session|' + profile + '|' + raw).encode('utf-8')).hexdigest()[:32]


MAX_RESULT = 20 * 1024 * 1024


def _challenge(connection, secret, profile, port):
    """GET the command challenge on ``connection`` with a fresh nonce and check the broker's proof
    (HMAC over our nonce, its nonce and the port). ``(nc, ns)`` or None."""
    nc = proto3.new_nonce()
    connection.request('GET', CHALLENGE_PATH + '?kid=' + profile + '&nc=' + nc, headers={'Accept': 'application/json'})
    response = connection.getresponse()
    raw = response.read(4097)
    if response.status != 200 or len(raw) > 4096 or response.will_close:
        return None
    value = json.loads(raw)
    ns = value.get('ns') if isinstance(value, dict) else None
    if not proto3.valid_nonce(ns) or not proto3.equal(value.get('proof'), proto3.cmd_challenge_proof(secret, nc, ns, port)):
        return None
    return nc, ns


def _broker_listening(key_dir, root, profile):
    """R2 P4 outside the gateway: the port of a broker that answered this profile's command-key
    challenge with a valid proof (so it holds the key the gateway wrote for this profile), or None."""
    key, port = read_command_key(key_dir, root, profile)
    if not key:
        return None
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        return port if _challenge(connection, key.encode('utf-8'), profile, port) else None
    except (OSError, ValueError, AttributeError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def _extension_ids(ctx):
    """The plugin setting extra_extension_ids: a list of 32-letter (a-p) Chrome extension ids."""
    value = ctx.get_config('extra_extension_ids', default=[])
    if not isinstance(value, list):
        return ()
    return tuple(sorted({i for i in value if isinstance(i, str) and EXTENSION_RE.fullmatch(i)}))


def _protected_folders(home):
    """Folders upload_dirs may never be or hold (R27): the user's home, this Hermes home and the Hermes root."""
    out = []
    try:
        out.append(Path.home())
    except (RuntimeError, KeyError, OSError):
        pass
    if home is not None:
        out += [Path(home), _root(Path(home))]
    return tuple(out)


def _check_upload_dirs(ctx, home):
    return uploads.check_upload_dirs(ctx.get_config('upload_dirs', default=[]), protected=_protected_folders(home))


def _upload_dirs(ctx, home):
    """The plugin setting upload_dirs: absolute folders (uploads.check_upload_dirs drops anything else, and
    refuses roots and folders that are or hold the user's home, the Hermes home or the Hermes root)."""
    return _check_upload_dirs(ctx, home)['dirs']


# 0.3.0: how long a call waits for Chrome (and, outside the gateway, for the gateway's broker) before it gives up.
CONNECT_WAIT_SECONDS = 45
ATTENDED_WAIT_SECONDS = 10
REMOTE_RETRY_SECONDS = 2


def _connect_wait_ms(ctx, caller):
    """The ``connect_wait_seconds`` setting (0-60, default 45) for unattended callers; attended ones wait at most 10 s."""
    value = ctx.get_config('connect_wait_seconds', default=CONNECT_WAIT_SECONDS) if ctx is not None else CONNECT_WAIT_SECONDS
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 60:
        value = CONNECT_WAIT_SECONDS
    seconds = value if caller == 'cron' else min(value, ATTENDED_WAIT_SECONDS)
    return int(seconds * 1000)


def _remote(key_dir, root, profile, canonical, args, caller, target=None, session=None, client=None, connect_wait_ms=0,
            clock=time.monotonic, sleep=time.sleep):
    """``_remote_once``, retried while the gateway's broker cannot be reached (restart, not yet up) and nothing was
    sent, until ``connect_wait_ms`` is used up. A command that reached the broker is never sent twice."""
    end = clock() + max(0, connect_wait_ms) / 1000
    while True:
        remaining_ms = int(max(0.0, end - clock()) * 1000)
        value, sent = _remote_once(key_dir, root, profile, canonical, args, caller, target, session, client, remaining_ms)
        if sent or value.get('error', {}).get('code') != 'not_running' or clock() + REMOTE_RETRY_SECONDS > end:
            return value
        sleep(REMOTE_RETRY_SECONDS)


def _remote_once(key_dir, root, profile, canonical, args, caller, target=None, session=None, client=None, connect_wait_ms=0):
    """POST /v1/command from a non-gateway process with this profile's own command key (A5).

    One connection: GET the challenge with a fresh nonce, check the broker's proof (HMAC over our
    nonce, its nonce and the port), then send the command MAC'd over both nonces, the port and the
    body hash on the SAME connection (http.client may not reconnect), and accept the answer only
    with a valid response proof. The key itself is never sent; an impostor learns nothing reusable.
    """
    key, port = read_command_key(key_dir, root, profile)
    if not key:
        return failure('not_running'), False
    secret = key.encode('utf-8')
    timeout = min(90000, args.get('timeoutMs', 90000))
    body = {'tool': canonical, 'args': args, 'timeoutMs': timeout, 'caller': caller,
            'session': session or 'u-' + uuid.uuid4().hex}
    if connect_wait_ms:
        body['connectWaitMs'] = int(min(connect_wait_ms, 60000))
    if target is not None:
        body['target'] = target
    if client is not None:
        body['client'] = client   # 0.2.0: 'script' only from client.py, which always sends caller cron
    raw_body = json.dumps(body, separators=(',', ':')).encode('utf-8')
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    sent = False
    try:
        nonces = _challenge(connection, secret, profile, port)
        if nonces is None:
            return failure('not_running'), False
        nc, ns = nonces
        connection.auto_open = 0   # the command must go on this very connection
        connection.sock.settimeout(timeout / 1000 + 10 + body.get('connectWaitMs', 0) / 1000)
        mac = proto3.cmd_request_mac(secret, nc, ns, port, raw_body)
        sent = True   # from here on the broker may have run it: never resend
        connection.request('POST', '/v1/command', raw_body, {
            'Authorization': proto3.command_authorization(profile, nc, ns, mac), 'Content-Type': 'application/json'})
        response = connection.getresponse()
        raw = response.read(MAX_RESULT + 1)
        if len(raw) > MAX_RESULT or not proto3.equal(response.getheader('X-Sidecar-Proof'),
                                                     proto3.cmd_response_proof(secret, nc, response.status, raw)):
            return failure('not_running'), True
        if response.status == 400:
            return failure('invalid_args'), True
        if response.status != 200:
            return failure('not_running'), True
        value = json.loads(raw)
        if not isinstance(value, dict) or not isinstance(value.get('ok'), bool):
            return failure('failed'), True
        return value, True
    except (OSError, ValueError, AttributeError, http.client.HTTPException):
        # 0.3.0: lost after sending: the action may have run, so this is not a retryable "not running".
        return failure('timeout' if sent else 'not_running'), sent
    finally:
        connection.close()


SCREENSHOT_KEEP = 20
SCREENSHOT_MAX_AGE = 24 * 3600
_SCREENSHOT_NAME = re.compile(r'^[0-9a-f]{32}\.png$')


def _prune_screenshots(directory, current=None, keep=SCREENSHOT_KEEP, max_age=SCREENSHOT_MAX_AGE, clock=time.time):
    """Keep at most ``keep`` newest Sidecar screenshots and none older than ``max_age`` seconds.

    Only files this plugin names (``<32 hex>.png``) are considered; anything else is left alone.
    ``current`` (the file just saved, returned to the agent) always counts as newest and is kept.
    """
    shots = []
    try:
        entries = list(os.scandir(directory))
    except OSError:
        return
    for entry in entries:
        try:
            if _SCREENSHOT_NAME.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
                shots.append((entry.stat(follow_symlinks=False).st_mtime, entry.name))
        except OSError:
            continue
    shots.sort(key=lambda shot: (shot[1] == current, shot[0], shot[1]), reverse=True)
    cutoff = clock() - max_age
    for index, (mtime, name) in enumerate(shots):
        if name != current and (index >= keep or mtime < cutoff):
            try:
                os.unlink(os.path.join(directory, name))
            except OSError:
                pass


def _screenshot(value, directory, root=None, profile=None):
    data = value.get('data')
    url = data.get('dataUrl') if isinstance(data, dict) else None
    if not isinstance(url, str) or not url.startswith('data:image/png;base64,') or len(url) > 24 * 1024 * 1024:
        raise ValueError('Chrome returned an invalid PNG screenshot.')
    try:
        raw = base64.b64decode(url.split(',', 1)[1], validate=True)
    except ValueError:
        raise ValueError('Chrome returned invalid screenshot encoding.') from None
    if not raw.startswith(b'\x89PNG\r\n\x1a\n'):
        raise ValueError('Chrome returned invalid PNG data.')
    path = directory / (uuid.uuid4().hex + '.png')
    root = Path(root) if root is not None else directory.parent
    if profile is not None:   # R4 K1: only into this profile's own folder (its profile-name record)
        claim_profile_dir(directory.parent, root, profile)
    # A9: private directory chain and file, verified before the pixels are written (else refused).
    write_private(path, raw, root)
    _prune_screenshots(directory, current=path.name)
    meta = {k: data[k] for k in ('tabId', 'windowId', 'capturedAt') if isinstance(data.get(k), (int, str)) and not isinstance(data.get(k), bool)}
    text = json.dumps({'ok': True, **meta, 'path': str(path), 'result': 'MEDIA:' + str(path)})
    # Native Hermes envelope, as used in tools/mcp_tool_content.py and vision tools.
    # Its text half also carries a persistent path for clients/routes without inline images.
    return {'_multimodal': True, 'content': [{'type': 'text', 'text': text},
            {'type': 'image_url', 'image_url': {'url': url}}], 'text_summary': text}


TARGET_SCHEMA = {'type': 'string', 'description': (
    'Optional label of the paired Chrome to use; it must be linked to this Hermes profile. Defaults to '
    'the plugin setting chrome_target, else the only linked Chrome.')}
USAGE = 'Usage: /sidecar-chrome pair [label] | status | link <label> | unlink <label> | unpair [label] | doctor'


def _schema(tool):
    parameters = json.loads(json.dumps(tool['parameters']))
    parameters.setdefault('properties', {})['target'] = dict(TARGET_SCHEMA)
    return {'name': tool['name'], 'description': tool['description'], 'parameters': parameters}


# 0.4.0 (Task 2.4): the per-profile ``toolset`` setting. ``mail`` registers only these, so a small local model sees a short
# tool list (with Hermes tool search off for the profile, they are offered directly; see docs/safety.md "Mail lanes").
TOOLSETS = ('full', 'mail')
# 0.4.2: the mail tools open, reuse and close their own tab (chrome_mail_open_tab / chrome_mail_close_tab), so the mail
# toolset offers no generic tab or navigation tools at all (a small model called those by wrong names and left its tab).
MAIL_TOOLSET = frozenset({'chrome_screenshot'} | {t['name'] for t in TOOLS if t['canonical'].startswith('chrome.mail.')})


def _toolset(ctx):
    value = ctx.get_config('toolset', default='full') if ctx is not None else 'full'
    return value if value in TOOLSETS else 'full'


def _quoted(labels):
    return ', '.join('"' + label + '"' for label in sorted(labels))


def register(ctx):
    home = _home()
    profile = _profile(home)
    location = _location(home, profile)
    root = location.anchor          # where the privacy checks start (pairing.secure_dir)
    store = PairingStore(location.pairing_dir, root=root)
    key_dir = location.key_dir      # this profile's own command key (A5), never shared with another profile
    port = _port(ctx, 'broker_port', 8670)
    api_key = SecretProvider(_api_key)
    owned = {'hub': None, 'attachment': None, 'active': False}
    routes = locality.ProfileRoutes(home)   # 0.4.0: this profile's model routes for localModelOnly grants

    def broker():
        hub = owned['hub']
        return hub.broker if hub is not None else None

    def configured_target():
        value = ctx.get_config('chrome_target', default=None)
        return None if value in (None, '') else value

    def dumps(value):
        # 0.4.6: every refusal names its fix (refusal_fixes), with this profile's name in the sentence.
        return json.dumps(refusal_fixes.attach(cron_support.annotate(value), profile), separators=(',', ':'), allow_nan=False)

    def handler_for(tool):
        def handler(args, **kwargs):
            try:
                if not isinstance(args, dict):
                    return dumps(cron_support.invalid_args(tool, tool['parameters'], args))
                args = dict(args)
                target = args.pop('target', None)
                if target is not None and not valid_label(target):
                    return dumps({'ok': False, 'error': {'code': 'invalid_args', 'message': (
                        'Invalid arguments for ' + tool['name'] + ': target must be the label (1-40 characters) of a '
                        'paired Chrome linked to this profile; omit it to use the default. Nothing was sent to Chrome.')}})
                # 0.3.0: spelling aliases with the same meaning are fixed; anything else gets a precise hint.
                args, _fixes = cron_support.fix_aliases(tool['parameters'], args)
                try:
                    validate(tool['canonical'], args)
                except (ValueError, TypeError, OverflowError):
                    return dumps(cron_support.invalid_args(tool, tool['parameters'], args))
                configured = configured_target()
                if configured is not None and not valid_label(configured):
                    return dumps(failure('unknown_target'))
                conversation = _panel_conversation(**kwargs)
                caller = _caller(conversation)
                session = _session(profile, caller, **kwargs)
                wait = _connect_wait_ms(ctx, caller)
                api_key.refresh()
                if _in_gateway_process():
                    # The gateway never forwards to whatever else may listen on the port.
                    live = broker()
                    value = live.command(tool['canonical'], args, profile=profile, caller=caller, target=target,
                                         configured=configured, conversation=conversation,
                                         session=session, connect_wait_ms=wait) if live else failure('not_running')
                else:
                    value = _remote(key_dir, root, profile, tool['canonical'], args, caller,
                                    target if target is not None else configured, session, connect_wait_ms=wait)
                if tool['canonical'] == 'chrome.screenshot' and value.get('ok'):
                    return _screenshot(value, location.screenshots_dir, root, profile=profile)
                return dumps(value)
            except (ValueError, TypeError, OverflowError):
                return json.dumps({'ok': False, 'error': {'code': 'invalid_args', 'message': 'Invalid Chrome arguments or screenshot result.'}})
            except ProfileDirMismatch:
                return json.dumps({'ok': False, 'error': {'code': 'failed', 'message': 'Sidecar for Chrome refused to store the screenshot: its folder belongs to another profile name.'}})
            except StateNotPrivate:
                return json.dumps({'ok': False, 'error': {'code': 'failed', 'message': 'Sidecar for Chrome refused to store the screenshot: its state folder is not private.'}})
            except Exception:
                return json.dumps({'ok': False, 'error': {'code': 'failed', 'message': 'Sidecar for Chrome could not complete this tool call.'}})
        return handler

    def readiness(args, caller):
        """chrome_ready: one verdict (cron_support.verdict) for this profile."""
        args = dict(args or {})
        target = args.pop('target', None)
        if target is not None and not valid_label(target):
            raise ValueError()
        origins = cron_support.normalize_origins(args.pop('origins', None))
        seconds = args.pop('waitSeconds', None)
        if args or (seconds is not None and (isinstance(seconds, bool) or not isinstance(seconds, (int, float))
                                             or not 0 <= seconds <= 60)):
            raise ValueError()
        wait = int(seconds * 1000) if seconds is not None else _connect_wait_ms(ctx, 'cron')
        configured = configured_target()
        if _in_gateway_process():
            live = broker()
            if live is None:
                return cron_support.verdict('broker_not_running')
            return live.readiness(profile, target=target, configured=configured, origins=origins, wait_ms=wait)
        value = _remote(key_dir, root, profile, 'sidecar.ready', {'origins': origins} if origins else {}, 'cron',
                        target if target is not None else configured, 'u-' + uuid.uuid4().hex, connect_wait_ms=wait)
        if value.get('ok') is False and value.get('error', {}).get('code') == 'not_running':
            try:
                paired = any(e['profile'] == profile for e in store.entries())
            except Exception:   # noqa: BLE001 - unreadable state: the broker answer decides
                paired = True
            return cron_support.verdict('broker_not_running' if paired else 'not_paired')
        return value

    def ready_handler(args, **kwargs):
        try:
            conversation = _panel_conversation(**kwargs)
            return json.dumps(readiness(args, _caller(conversation)), separators=(',', ':'), allow_nan=False)
        except (ValueError, TypeError, OverflowError):
            return dumps(cron_support.invalid_args(cron_support.READY_SCHEMA, cron_support.READY_SCHEMA['parameters'],
                                                   args if isinstance(args, dict) else None))
        except (PairingStateUnreadable, StateNotPrivate):
            return dumps({'ok': False, 'error': {'code': 'state_unavailable', 'message': 'Sidecar for Chrome could not read its local state.'}})
        except Exception:
            return json.dumps({'ok': False, 'error': {'code': 'failed', 'message': 'Sidecar for Chrome could not complete this tool call.'}})

    def cron_guidance(user_message='', platform='', is_first_turn=True, **kwargs):
        """pre_llm_call (0.3.0): on the first turn of a cron run whose prompt mentions the browser, add how to reach
        and use the chrome_* tools. Never in chats, never on later turns, never content from a page."""
        try:
            cron = platform == 'cron' or _caller(None) == 'cron'
            if cron and is_first_turn and cron_support.wants_guidance(user_message):
                return {'context': cron_support.CRON_GUIDANCE}
        except Exception:   # noqa: BLE001 - guidance is advisory; never break a run
            return None
        return None

    def visible(pairings):
        """Pairings this profile created or (per the broker's link set) may use."""
        return [p for p in pairings if p['profile'] == profile or profile in (p.get('allowed') or p.get('links') or ())]

    def legacy_lines():
        return [f'- "{e["label"]}": paired by an older Sidecar version; it cannot connect until you pair again '
                'with /sidecar-chrome pair (protocol 3).' for e in store.legacy_entries() if e['profile'] == profile]

    def status():
        lines = ['Sidecar for Chrome ' + VERSION + ' (profile ' + profile + ')']
        live = broker()
        try:
            legacy = legacy_lines()
        except StateNotPrivate as exc:
            return '\n'.join(lines + ['Sidecar state is not private: ' + exc.reason + '. Run /sidecar-chrome doctor.'])
        if live is None:
            mine = [e for e in store.entries() if e['profile'] == profile]
            if not store.paired():
                lines.append('Not paired: run /sidecar-chrome pair.')
            else:
                lines.append('Paired by this profile: ' + (_quoted(e['label'] for e in mine) or 'none') + '.')
                hub = owned['hub']
                if not _in_gateway_process():
                    lines.append('Connections and links are known only inside the running Hermes gateway.')
                else:
                    error = (hub.error if hub is not None else None) or 'is the port in use?'
                    lines.append('The broker is not running: ' + error
                                 + ('. Run /sidecar-chrome doctor.' if 'not private' in error else ''))
            return '\n'.join(lines + legacy)
        pairings = live.pairings()
        shown = visible(pairings)
        if not pairings and not legacy:
            lines.append('Not paired: run /sidecar-chrome pair.')
        elif not shown and not legacy:
            lines.append('No Chrome is linked to this profile. Ask with /sidecar-chrome link <label>.')
        for p in shown:
            if p['connected']:
                links = ', '.join(p['links']) or 'none'
                lines.append(f'- "{p["label"]}": Chrome connected; linked profiles: {links}')
            else:
                lines.append(f'- "{p["label"]}": Chrome not connected: open its Sidecar panel.')
        lines += legacy
        target = configured_target()
        if target is not None:
            lines.append(f'chrome_target: "{target}"')
        return '\n'.join(lines)

    def unpair(name):
        live = broker()
        pairings = live.pairings() if live else [dict(e, allowed=e['links']) for e in store.entries()]
        labels = [p['label'] for p in visible(pairings)]
        labels += [e['label'] for e in store.legacy_entries() if e['profile'] == profile]
        if not name:
            if len(labels) != 1:
                return ('No Chrome pairing belongs to this profile.' if not labels else
                        'Several Chrome pairings: name one with /sidecar-chrome unpair <label>. Labels: ' + _quoted(labels) + '.')
            label = labels[0]
        else:
            label = resolve_label(name, labels)
            if label is None:
                return 'No Chrome pairing of this profile has that label.'
        store.unpair(label)
        if live:
            live.disconnect(label)
        return f'Sidecar for Chrome unpaired "{label}". Its key is no longer valid.'

    def link(name):
        live = broker()
        if live is None:
            return 'Linking needs the running Hermes gateway with this plugin: send /sidecar-chrome link from a gateway chat.'
        state, label, _ = live.request_link(profile, name)
        if state == 'sent':
            return (f'Asked Chrome "{label}" to let Hermes profile {profile} use it. Click Allow in its Sidecar panel '
                    'within 2 minutes, then check /sidecar-chrome status.')
        if state == 'linked':
            return f'Hermes profile {profile} is already linked to Chrome "{label}".'
        if state == 'not_connected':
            return f'Chrome "{label}" is not connected: open its Sidecar panel and try again.'
        if state == 'busy':
            return 'Too many link requests are waiting: answer them in the Sidecar panel first.'
        # B12: never list other pairings' labels (by default they may be account names).
        return 'No paired Chrome has that label. Use the label shown in that Chrome\'s Sidecar panel.'

    def unlink(name):
        labels = [p['label'] for p in visible([dict(e, allowed=e['links']) for e in store.entries()])]
        label = resolve_label(name, labels)
        if label is None or not store.remove_links(label, [profile]):
            return 'No Chrome linked to this profile has that label.'
        return (f'Hermes profile {profile} no longer uses Chrome "{label}". Using it again needs /sidecar-chrome link '
                'and Allow in that Sidecar panel.')

    def listening_port():
        """R2 P4: the port of a broker this process can show is listening, else None. In the gateway:
        this process's broker is running. Elsewhere: a valid command-key challenge on the key file's port."""
        if _in_gateway_process():
            live = broker()
            return live.port if live is not None and live.running() else None
        return _broker_listening(key_dir, root, profile)

    def pair(label):
        port = listening_port()
        if port is None:
            hub = owned['hub']
            reason = (hub.error if hub is not None and hub.error else
                      'no Sidecar broker is running for this profile' if _in_gateway_process() else
                      'this process could not reach the Sidecar broker of the running Hermes gateway')
            if 'not private' in reason:
                return ('No pairing code was created: ' + reason.rstrip('.') + '. Run /sidecar-chrome doctor to see '
                        'which folder fails and why.')
            return ('No pairing code was created: ' + reason.rstrip('.') + '. Start the Hermes gateway with the '
                    'atlas-sidecar-chrome plugin enabled, then run /sidecar-chrome pair again. A code is issued only '
                    'while the broker is listening.')
        return ('Sidecar for Chrome pairing code: ' + store.create_code(profile, label)
                + '\nEnter it in the Chrome Sidecar panel within 10 minutes' + (f' (label "{label}")' if label else '')
                + ' (a restart of the Hermes gateway voids it; then run /sidecar-chrome pair again)'
                + f'. The broker is listening on 127.0.0.1:{port}: the panel\'s broker port (Settings) must be {port}'
                + ' (the pairing is bound to that port; a request sent to any other port fails).'
                + ' Never share the code with a web page, and keep it private after pairing too: the pairing'
                + ' key is derived from it.')

    def command(raw_args=''):
        action, _, rest = (raw_args or '').strip().partition(' ')
        action, rest = action.lower() or 'status', rest.strip()
        try:
            if action == 'pair':
                label = rest or None
                if label is not None and not valid_label(label):
                    return 'A Chrome label has 1-40 characters and no control characters.'
                return pair(label)
            if action == 'status' and not rest:
                return status()
            if action == 'unpair':
                return unpair(rest)
            if action in ('link', 'unlink') and rest:
                return link(rest) if action == 'link' else unlink(rest)
            if action == 'doctor' and not rest:
                live = broker()
                role = ('messaging gateway; broker hosted here' if live is not None else
                        'messaging gateway; broker not running here' if _in_gateway_process() else
                        'non-gateway client; never hosts the broker (uses per-profile command key remotely)')
                return (doctor_text(doctor_report(location)) + f'\nThis process: PID {os.getpid()} — {role}.'
                        + '\n' + scripts_text() + '\n' + connection_text() + '\n' + routes_text()
                        + '\n' + cron_support.cron_text(cron_support.cron_checks(home)))
        except PairingStateUnreadable as exc:
            return 'Sidecar for Chrome: ' + str(exc)
        except StateNotPrivate as exc:
            return ('Sidecar for Chrome refused to store secrets: ' + exc.reason
                    + '. Run /sidecar-chrome doctor for details.')
        return USAGE

    def routes_text():
        """0.4.0 doctor lines: what a localModelOnly grant would see for this profile; 0.4.6: every route by name with
        its host or why it has none, and the routes Hermes never calls (locality.doctor_text)."""
        return locality.doctor_text(routes.current())

    def connection_text():
        """0.3.0 doctor lines: the readiness verdict of this profile without waiting."""
        try:
            value = readiness({'waitSeconds': 0}, 'cron')
        except Exception:   # noqa: BLE001 - doctor never fails on this line
            return 'Readiness: could not be checked.'
        data = value.get('data') if isinstance(value, dict) else None
        if not isinstance(data, dict):
            code = value.get('error', {}).get('code') if isinstance(value, dict) else None
            return 'Readiness: unknown (' + str(code) + ').'
        return ('Readiness (chrome_ready): ' + ('PASS ' if data.get('ready') else 'FAIL ') + data['verdict'] + ' — '
                + data['fix'])

    def scripts_text():
        """0.2.0 doctor lines: how this profile's own scripts call Sidecar, and its upload folders."""
        checked = _check_upload_dirs(ctx, home)
        dirs, refused = checked['dirs'], checked['refused']
        ignored = len(refused)
        client_path = Path(__file__).resolve().parent / 'atlas_sidecar_chrome_client.py'
        lines = ['Scripts (no model): python3 "' + str(client_path) + '" call <tool> - [--session ID] < args.json',
                 '  or: hermes -p ' + profile + ' sidecar-chrome call <tool> - < args.json (\'-\' reads the JSON arguments',
                 '  from standard input, so typed text, URLs and file paths stay out of the process list). Scripts always follow the',
                 "  cron rules and need 'Scripts may use this Chrome' on for " + profile + ' in the Sidecar panel.',
                 'upload_dirs: ' + (', '.join(dirs) if dirs else 'none (uploads by filePath are refused)')
                 + (f' ({ignored} entr{"y" if ignored == 1 else "ies"} ignored: not an absolute folder path, a filesystem root, '
                    'or a folder that is or holds your home, the Hermes home or the Hermes root)' if ignored else '')
                 + ('. Restart the Hermes gateway after changing it.' if dirs or ignored else '.'),
                 '  folder set: ' + uploads.folder_digest(dirs)[:12] + f' ({len(dirs)} folder{"" if len(dirs) == 1 else "s"}).'
                 " The Sidecar panel shows the same code; a different set turns 'Allow unattended uploads' off."]
        if dirs:
            # 0.4.6: an unattended run cannot wait for an upload approval; the switch sits next to this folder set.
            lines.append("  Cron jobs, scripts and 'Unattended only' profiles cannot wait for upload approval: turn on 'Allow "
                         "unattended uploads' for " + profile + ' in Sidecar settings > Hermes profiles and cron jobs (off by '
                         'default; while off their uploads are refused with needs_approval).')
        return '\n'.join(lines)

    attach_lock = threading.Lock()

    def unload():
        with attach_lock:
            hub, attachment = owned['hub'], owned['attachment']
            owned['hub'] = owned['attachment'] = None
            owned['active'] = False
        try:
            if hub is not None and attachment is not None:
                hub_module.detach(hub, attachment)
        finally:
            api_key.clear()

    def activate():
        """Attach this profile to the process broker (only ever inside the gateway process)."""
        with attach_lock:
            if not owned['active'] or owned['hub'] is not None:
                return
            prefix = '/p/' + profile if profile != 'default' and re.fullmatch(r'[a-zA-Z0-9_-]+', profile) else ''
            # Panel chats run only while this registration's pre_tool_call fence is live.
            # Chat sends API_SERVER_KEY only to a listener proven to be this gateway's (A8).
            chat = ChromeChat(api_key, _port(ctx, 'api_server_port', 8642), prefix, fence_active=lambda: owned['active'])
            try:   # Windows (I3): a private pre-I3 pairing.json in the Hermes root is imported once, then deleted
                adopt_old_state(location, store)
            except (OSError, StateNotPrivate) as exc:
                log.warning('Sidecar for Chrome did not import its old state (%s).', type(exc).__name__)
            try:   # Windows (R3 B5 / R4 K1): old profile folders, under the B1 rules and only for an exact name
                adopt_old_profile_dir(location)
            except (OSError, StateNotPrivate) as exc:
                log.warning('Sidecar for Chrome did not take over its old profile folder (%s).', type(exc).__name__)
            # Protocol-1 profile-local pairings are converted from the profile's own old folder; on Windows
            # the default profile's old folder is the Hermes root's (protocol 3) state folder: never that one.
            legacy_dir = location.old_key_dir if location.old_key_dir is not None else key_dir
            if location.old_pairing_dir is not None and legacy_dir == location.old_pairing_dir:
                legacy_dir = None
            hub, attachment = hub_module.attach(store.directory, port, profile, chat, legacy_dir=legacy_dir,
                                                key_dir=key_dir, root=root, extension_ids=_extension_ids(ctx),
                                                legacy_root=location.hermes_root, upload_dirs=_upload_dirs(ctx, home),
                                                model_routes=routes.current)
            if attachment is None:
                chat.close()
                return
            owned['hub'], owned['attachment'] = hub, attachment

    def activate_when_gateway():
        end = time.monotonic() + GATEWAY_WAIT_SECONDS
        while owned['active'] and time.monotonic() < end:
            if _in_gateway_process():
                try:
                    activate()
                except Exception:
                    log.warning('Sidecar for Chrome could not attach to the gateway broker.', exc_info=False)
                return
            time.sleep(GATEWAY_POLL_SECONDS)

    try:
        toolset = _toolset(ctx)
        for tool in TOOLS:
            if toolset == 'mail' and tool['name'] not in MAIL_TOOLSET:
                continue
            ctx.register_tool(name=tool['name'], toolset='sidecar-chrome', schema=_schema(tool),
                handler=handler_for(tool), description=tool['description'], override=False)
        ready = cron_support.READY_SCHEMA
        ctx.register_tool(name=ready['name'], toolset='sidecar-chrome', schema=json.loads(json.dumps(ready)),
                          handler=ready_handler, description=ready['description'], override=False)
        if callable(getattr(ctx, 'register_command', None)):
            ctx.register_command('sidecar-chrome', command, description='Pair, link, inspect, or unpair Sidecar for Chrome.',
                                 args_hint='pair [label]|status|link <label>|unlink <label>|unpair [label]|doctor')
        if callable(getattr(ctx, 'register_cli_command', None)):
            # 0.2.0: `hermes -p <profile> sidecar-chrome call <tool> '<json>'` (the script client, cron rules).
            from . import client as script_client
            try:
                ctx.register_cli_command('sidecar-chrome', help='Call Sidecar for Chrome tools from scripts (cron rules).',
                                         setup_fn=script_client.setup_parser, handler_fn=script_client.handle_cli,
                                         description=script_client.CLI_DESCRIPTION)
            except Exception:   # a CLI name taken elsewhere never stops the tools from loading
                log.warning('Sidecar for Chrome could not register its CLI command.', exc_info=False)
        if callable(getattr(ctx, 'register_skill', None)):
            path = Path(__file__).parent / 'skills' / 'chrome-guidance' / 'SKILL.md'
            if path.is_file():
                ctx.register_skill('chrome-guidance', path, description='Use the paired Chrome tools safely, with local approvals.')
        if not (callable(getattr(ctx, 'register_hook', None)) and callable(getattr(ctx, 'on_unload', None))):
            return
        ctx.register_hook('pre_tool_call', _panel_fence)
        ctx.register_hook('pre_llm_call', cron_guidance)
        owned['active'] = True
        ctx.on_unload(unload)
        api_key.refresh()
        if _in_gateway_process():
            activate()
        elif _launched_as_gateway_run():
            threading.Thread(target=activate_when_gateway, name='sidecar-chrome-attach', daemon=True).start()
    except BaseException:
        unload()
        raise
