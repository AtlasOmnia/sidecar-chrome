# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Authenticated loopback broker shared by every Hermes profile in the process (protocol 3).

One socket per pairing (Chrome profile); commands are routed by the calling Hermes profile, the
broker-authoritative links of each pairing, and the profile's chosen target.

Protocol 3 (docs/SECURITY-DECISIONS-R1.md, A1-A7): the pairing token never travels after pairing.
Both sides hold K = HMAC(T, "sidecar-chrome/k1"); the extension socket runs hello/challenge/auth
(the broker proves itself first), panel HTTP requests carry a per-request MAC with a fresh nonce
and get a response proof, and non-gateway Hermes processes authenticate with a per-profile command
key in a same-connection challenge. Protocol 2 (bearer tokens, token auth frames) is refused.

Round 2 (docs/SECURITY-DECISIONS-R2.md): /v1/pair accepts only allowed extension ids, is limited by
time per origin and runs the PBKDF2-stretched protocol-3.1 pairing (P1-P3); signed requests older than
this broker's start are stale (T1); /v1/chat bodies are AES-256-GCM encrypted (T2); one pre-auth socket
slot is kept for a known pairing, pool-full answers say ``busy``, small endpoints read at most 64 KiB
before the MAC check, unknown command kids get a dummy challenge (T3); status shows only the caller's
own pairing (T4); and the broker keeps each (profile, session)'s read origins for the data-flow guard,
sending them as ``reads`` in every command frame and merging the extension's ``flow`` (G3).

Round 3 (docs/SECURITY-DECISIONS-R3.md): pairing is protocol 3.2 (P): the request MAC binds the port this
broker listens on, the answer carries the broker's nonce and a proof but no token, both sides derive T and
K, and a protocol-3.1 request is refused with 426 ``update_extension``; a /v1/pair request failing the
origin allowlist or the body checks never takes a rate-limit token (B2); the replay cache is partitioned
and bounded per pairing (B4).

Round 4 (docs/SECURITY-DECISIONS-R4.md K2): pairing is protocol 3.3: the request MAC also binds the label
and chromeProfile, the proof binds the answered profile and label, every nc is recorded with each live code
(persisted) so a request is never accepted twice for one code, and 3.1/3.2 requests get 426.
"""
from __future__ import annotations
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler
import hmac
import json
import secrets
import logging
import re
import socket
import threading
import time
from urllib.parse import parse_qs, urlsplit
import uuid

from . import proto3
from .catalog import validate
from .locality import REASON_TEXT as LOCALITY_REASON_TEXT, frame_value
from . import refusal_fixes
from .chat_bridge import (BoundedHTTPServer, ChatError, _DeadlineReader,
                          _refusal_response)
from .pairing import (EXTENSION_RE, PairProtocolOutdated, StateNotPrivate, drop_command_key, remove_file,
                      secure_dir, valid_chrome_profile, valid_label, valid_profile, write_command_key)
from .uploads import REASONS as UPLOAD_REASONS, UploadRefused, folder_digest, resolve as resolve_upload, valid_name as valid_upload_name
from .ws import WebSocket, WebSocketError, accept_key

VERSION = '0.4.6.2'
PROTOCOL = proto3.PROTOCOL
NOT_RUNNING = 'Sidecar for Chrome is not running: start the Hermes gateway with the atlas-sidecar-chrome plugin enabled.'
NOT_CONNECTED = 'Chrome is not connected: open Chrome and the Sidecar panel, or pair with /sidecar-chrome pair.'
NEEDS_APPROVAL = ('This Chrome action needs approval and nobody can give it now: add a site grant for this site '
                  'and Hermes profile in the Sidecar panel (Settings), or run the action from a chat.')
# Model-visible: never name pairing labels here (B12/F-15); /sidecar-chrome status shows the user's own.
ERROR_MESSAGES = {
    'denied': 'Chrome action denied or the approval prompt timed out.',
    'paused': 'Chrome actions are paused: resume in the Sidecar panel.',
    'not_enabled': 'This Chrome action is not available in this Sidecar version.',
    'invalid_args': 'Chrome rejected the tool arguments: check the tool schema.',
    'no_tab': 'Chrome could not find the requested tab.',
    'tab_restricted': 'Chrome does not allow this action on a restricted tab.',
    'failed': 'The Chrome action failed.',
    'window_settling': 'A tab in this window has not finished closing or activating. Wait for it to settle; you can close that tab yourself, or answer Leave in its page prompt.',
    'user_used_tab': "The user has used this tab. Unattended access is quarantined until it closes; approve once in attended chat to share it.",
    'tab_unverifiable': 'Sidecar cannot verify whether this tab is safe. No unattended access is allowed; use attended chat for explicit approval.',
    'action_delivered': 'The action was delivered to the page, but its result was withheld (the tab became quarantined or unverifiable, or the command was paused, cancelled or ran out of time). Do not retry automatically; the action may already have happened.',
    'cap_reached_user_used_tabs': 'Sidecar cannot close or navigate a user-activated agent tab, or a tab whose activation cannot be checked. Close those tabs yourself, or use attended chat for explicit approval. Automatic eviction selects only verified-inactive tabs.',
    'agent_tabs_full': 'The agent workspace has reached its 10-tab ceiling. Close agent tabs yourself before opening another; unknown tabs are never automatically closed.',
    'workspace_full': 'The agent workspace is at its hard tab ceiling; close a tab before opening another.',
    'not_dispatched': 'The close was not dispatched because its safety record could not be saved in time; nothing was closed by this attempt.',
    'close_not_completed': 'The page asked to stay open; closing did not complete. The browser action lock has been released.',
    'user_window_close': 'This would close a user window. Cron cannot close a user window; use an attended chat instead.',
    'timeout': 'Chrome did not answer before the command deadline. Check the page before repeating an action.',
    'not_connected': NOT_CONNECTED,
    'not_running': NOT_RUNNING,
    'replaced': 'The Chrome connection was replaced. Check the page before repeating an action.',
    'target_changed': 'The page or target changed while the action was running or waiting for approval. Earlier steps may already have taken effect; check the page before requesting another action.',
    'target_not_found': ('No matching element was found on the page for that target (or its nodeId no longer exists after '
                         'the page re-rendered); nothing was clicked or typed. Check the page and the target arguments, '
                         'or find the element again with chrome_find_element.'),
    # R28 (extension 0.2.3): a click target that exists but is hidden (for example a kept-alive copy of a page),
    # invisible, disabled or not clickable. Was reported as invalid_args.
    'target_not_usable': ('The click target is hidden, not visible, disabled or not a clickable element; nothing was '
                          'clicked. Pick a visible element with chrome_find_element (its rect has a size), or for a '
                          "link read its href and open it with chrome_navigate."),
    'target_ambiguous': ('The typing target contains more than one editable field; nothing was typed. Target one field '
                         'directly by nodeId (from chrome_find_element) or selector.'),
    'target_not_editable': ('The typing target is not a usable text field (hidden, disabled, read-only, a node inside an '
                            'editor rather than the editor itself, or a password, payment or one-time-code field); nothing was typed.'),
    'editor_rejected_text': ("The page's text editor did not accept the typed text, or changed it differently than "
                             'requested. Check the field (chrome_find_element or a snapshot) before typing again; do not retry blindly.'),
    'busy': 'Too many Chrome actions are waiting: answer the pending approvals in the Sidecar panel, then retry.',
    'forbidden': 'Chrome refused this control request: only the Sidecar panel can decide approvals or change browser control.',
    'needs_approval': NEEDS_APPROVAL,
    'not_linked': ('This Hermes profile is not linked to that Chrome: run /sidecar-chrome link <label>, then click '
                   'Allow in that Chrome\'s Sidecar panel. /sidecar-chrome status lists the Chromes this profile may use.'),
    'outside_workspace': ("Unattended runs may use only this Hermes profile's Sidecar agent workspace (its agent tabs "
                          "and the downloads started from them), not the user's own tabs or downloads: open the page "
                          "in a new agent tab first."),
    'no_target': ('Several Chrome pairings are linked to this Hermes profile: set the plugin setting chrome_target, '
                  'or pass target, to one label (see /sidecar-chrome status).'),
    'unknown_target': 'No Chrome linked to this Hermes profile has that label (see /sidecar-chrome status).',
    # 0.2.0 script client and approved-folder uploads.
    'scripts_disabled': ("Scripts may not use this Chrome for this Hermes profile: turn on 'Scripts may use this "
                         "Chrome' for the profile in the Sidecar panel (extension 0.2.0 or later)."),
    'file_not_allowed': ("Sidecar refused the file. Uploads by filePath accept only regular PNG, JPEG, WebP, GIF, MP4 "
                         "or MOV files of at most 10 MiB inside a folder listed in this profile's upload_dirs setting."),
    # 0.4.0 Mail Lane.
    'lane_refused': ('This tool is off on this site for this Hermes profile: its site grant has a draft or read lane, so '
                     'generic clicks, typing and keys are not used there. Use the chrome_mail_* tools (chrome_mail_list, '
                     'chrome_mail_search, chrome_mail_open, chrome_mail_draft_new/reply/update/save/readback); plain '
                     'folder and message-list clicks still work. Nothing was done.'),
    'account_mismatch': ('The page is signed in to a different account than this site grant expects; nothing was read. '
                         'Ask the user to sign in to the expected account in that Chrome.'),
    'account_unknown': ('Sidecar could not confirm which account the page is signed in to; nothing was read. Call '
                        'chrome_mail_ready: it opens the page\'s account menu once to check the account.'),
    'model_not_allowed': ('A model route of this Hermes profile is not on the allowed model endpoints of this site grant, '
                          'so page content stays in Chrome. Point that route at an allowed endpoint in the profile\'s '
                          'config.yaml (provider: auto is never allowed), or change the list in the Sidecar panel.'),
    'adapter_version_unknown': ('This mail page does not match a build Sidecar\'s mail adapter knows, so the chrome_mail_* tools '
                                'are off here. Generic tools still work only on a full-lane grant in an attended chat.'),
    'adapter_not_available': ('No Sidecar mail adapter serves this page. Call chrome_mail_open_tab {} (no arguments): it opens '
                              'this profile\'s mail tab; then call chrome_mail_ready {}.'),
    'mail_item_not_found': 'No message with that id is in the current list; run chrome_mail_list or chrome_mail_search first.',
    'mail_folder_not_found': 'No folder with that name is in the folder pane; check the folder name.',
    'draft_not_found': ('That draft is no longer open on the page (it may already be in Drafts). Start a new draft with '
                        'chrome_mail_draft_new or chrome_mail_draft_reply.'),
    'mail_op_failed': ('The mail page did not respond as expected; nothing was sent. Check the page with chrome_mail_ready '
                       'before repeating the step.'),
    'mail_not_supported': ('The connected Sidecar extension does not have this mail tool: update it (chrome_mail_* tools need '
                           '0.4.0 or later; chrome_mail_open_tab and chrome_mail_close_tab need 0.4.2 or later).'),
    # 0.4.2.
    'mail_list_not_ready': ('The mail page has not drawn its message list yet (Chrome may not render a background tab); nothing '
                            'was read. This is not an empty mailbox: wait about 5 seconds and call the same tool again.'),
    'mail_site_not_granted': ('This Hermes profile has no site grant on a mail site that the chrome_mail_* tools serve, so no '
                              'mail tab was opened. The person must add the mail site (for example https://outlook.cloud.microsoft) '
                              'under the profile\'s granted sites in the Chrome Sidecar panel.'),
}
# 0.4.0: the chrome_mail_* tool to use instead of a lane-refused generic tool (named in lane_refused).
LANE_HINTS = {'chrome.click': 'chrome_mail_open', 'chrome.clickByText': 'chrome_mail_open', 'chrome.clickAt': 'chrome_mail_open',
              'chrome.type': 'chrome_mail_draft_update', 'chrome.typeIntoField': 'chrome_mail_draft_update',
              'chrome.keypress': 'chrome_mail_draft_save', 'chrome.clipboard.pasteText': 'chrome_mail_draft_update',
              'chrome.uploadFile': 'chrome_mail_draft_update', 'chrome.selection.set': 'chrome_mail_open'}
_ROUTE_KEY_RE = re.compile(r'^[A-Za-z0-9_.:\[\]-]{1,80}$')
# 0.4.6: why a failing route failed (locality.REASONS plus the extension's own). 0.4.6 review: the model gets each route's
# key, reason and class ('local' = this computer, 'remote' = another host) only; full hosts go to the panel and doctor.
ROUTE_FAIL_TEXT = dict(LOCALITY_REASON_TEXT, not_listed="endpoint not on this site grant's allowed list",
                       unresolved='no endpoint', routes_unknown="the profile's route list is missing or incomplete")
ROUTE_CLASSES = ('local', 'remote')
ROUTE_CLASS_TEXT = {'local': 'an endpoint on this computer', 'remote': 'an endpoint on another host'}
MAX_FAILING_ROUTES = 32
_ORIGIN_CODES = frozenset({'needs_approval', 'model_not_allowed', 'lane_refused', 'account_mismatch', 'account_unknown'})
UNATTENDED_UPLOAD_MESSAGE = ("No one is available to approve this upload: turn on 'Allow unattended uploads' for this Hermes "
                             'profile in Sidecar settings > Hermes profiles and cron jobs. Nothing was uploaded.')


def _failing_routes(value):
    """The extension's failing-route list as the model may see it: [{key, reason, class}], at most 32. A route is never
    dropped: an unknown key becomes 'unnamed_route', an unknown reason 'unresolved', an unknown class None."""
    out = []
    for item in value[:MAX_FAILING_ROUTES] if isinstance(value, list) else []:
        item = item if isinstance(item, dict) else {}
        key, reason, where = item.get('key'), item.get('reason'), item.get('class')
        out.append({'key': key if isinstance(key, str) and _ROUTE_KEY_RE.fullmatch(key) else 'unnamed_route',
                    'reason': reason if reason in ROUTE_FAIL_TEXT else 'unresolved',
                    'class': where if where in ROUTE_CLASSES else None})
    return out


def _route_text(route):
    if route['class']:
        return '%s (%s: %s)' % (route['key'], ROUTE_CLASS_TEXT[route['class']], ROUTE_FAIL_TEXT[route['reason']])
    return '%s (no endpoint: %s)' % (route['key'], ROUTE_FAIL_TEXT[route['reason']])


# 0.4.1: mail codes that may report a draft left behind, and the extension's draft id shape.
MAIL_DRAFT_CODES = frozenset({'mail_op_failed', 'mail_item_not_found', 'draft_not_found', 'account_mismatch', 'account_unknown',
                              'adapter_version_unknown'})
_DRAFT_ID_RE = re.compile(r'^d-[0-9a-f]{24}$')
# Codes the extension may return; the rest are the broker's own.
EXTENSION_CODES = frozenset({'denied', 'paused', 'not_enabled', 'invalid_args', 'no_tab', 'tab_restricted', 'failed',
                             'target_changed', 'target_not_found', 'busy', 'forbidden', 'needs_approval', 'not_linked', 'outside_workspace',
                             'not_dispatched', 'close_not_completed', 'user_window_close', 'window_settling', 'workspace_full', 'agent_tabs_full', 'cap_reached_user_used_tabs', 'user_used_tab', 'tab_unverifiable', 'action_delivered',
                             'target_ambiguous', 'target_not_editable', 'editor_rejected_text', 'scripts_disabled', 'target_not_usable',
                             'lane_refused', 'account_mismatch', 'account_unknown', 'model_not_allowed', 'adapter_version_unknown',
                             'adapter_not_available', 'mail_item_not_found', 'mail_folder_not_found', 'draft_not_found', 'mail_op_failed',
                             'mail_list_not_ready', 'mail_site_not_granted'})
CALLERS = ('chat', 'cron', 'panel', 'cli', 'unknown')
# 0.2.0: who issued a command. 'script' = the shipped script client (always caller cron); set by the plugin
# from the code path, never from tool arguments. Anything else is refused at the broker.
CLIENTS = ('agent', 'script')
# What an extension's `links` frame may announce (0.2.0). Script commands need 'scripts-v1': an older
# extension would not know the per-profile scripts switch, so it never receives them.
FEATURES = frozenset({'scripts-v1', 'uploads-v1', 'ready-v1', 'mail-v1', 'mail-tab-v1', 'mail-attach-v1'})
# 0.4.2: the mail tab tools need an extension that announces 'mail-tab-v1'.
MAIL_TAB_TOOLS = frozenset({'chrome.mail.openTab', 'chrome.mail.closeTab'})
# 0.3.0: how long a command may wait for its Chrome to connect (an MV3 worker waking from its keepalive alarm,
# a reconnect after a gateway or browser restart). Bounded by the command deadline; 0 = answer at once.
MAX_CONNECT_WAIT_MS = 60000
READY_ANSWER_SECONDS = 5
ANNOUNCE_GRACE_SECONDS = 3   # 0.3.0: readiness waits this long after connect for the features (links) frame
READY_TOOL = 'sidecar.ready'
UPLOAD_FILE_FIELDS = ('fileBase64', 'fileName', 'mimeType', 'text', 'files')
# R27 (review F3): files held in memory at once (each up to 10 MiB, ~55 MB transient with base64 and JSON).
MAX_UPLOAD_READS = 2
MAX_PENDING = 64
CHALLENGE_PATH = '/v1/command/challenge'
SESSION_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
_ORIGIN_RE = re.compile(r'^https?://(?:\*\.)?[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?$')
_ACTION_RE = re.compile(r'^[a-z][A-Za-z0-9._-]{0,63}$')
MAX_LINKS = 64
MAX_LINK_REQUESTS = 16
MAX_HANDLERS = 24            # general HTTP pool (anything not yet authenticated)
MAX_AUTHENTICATED = 32       # authenticated extension sockets + panel chat streams (own pool)
MAX_PREAUTH_SOCKETS = 4      # upgraded sockets that have not finished the handshake (A7/F-10)
RESERVED_PREAUTH = 1         # R2 T3: extra pre-auth slot, only for a hello naming a known pairing
RESERVED_HELLO_SECONDS = 1   # how long the reserved slot waits for that hello
PREAUTH_BYTES = 4096         # all bytes a socket may send before it is authenticated
SMALL_BODY = 64 * 1024       # R2 T3: bytes read before the MAC check on small panel endpoints
CHAT_BODY = 1024 * 1024      # /v1/chat wire body (message <= 8000 chars + tab context, encrypted)
REQUEST_WINDOW_MS = 60000    # |now - ts| allowed for panel requests (A3)
NONCE_CACHE = 4096           # replay cache entries PER PAIRING (R3 B4; full -> refuse, never forget early)
PRE_AUTH_BODY = 4096         # /v1/pair body limit
CLOSE_AUTH_FAILED = 4401
CLOSE_PROTOCOL = 4426        # protocol 2 (or other) client: upgrade / re-pair needed
CLOSE_REPLACED = 4409
# R2 P3: the shipped extension id (extension/EXTENSION_ID.txt; tests check they match). Other ids may
# pair only when the plugin setting extra_extension_ids lists them.
SHIPPED_EXTENSION_ID = 'nfbkdhniconfbkmpoobkajfgncmpjcom'
PAIR_BURST = 3               # R2 P3: attempts per allowed origin: burst 3, then 1 per 2 s
PAIR_INTERVAL = 2.0
# R2 G3: broker-held read sets per (calling profile, session).
READ_TTL_SECONDS = 24 * 3600 # sliding: the set lives 24 h after its LAST recorded read
MAX_READ_SESSIONS = 1024     # least recently used set dropped beyond this
MAX_READ_ORIGINS = 256       # per set; the least recently read origin dropped beyond this
MAX_FLOW = 64                # origins accepted from one result frame
_FLOW_ORIGIN_RE = re.compile(r'^[a-z][a-z0-9+.-]{0,31}://[A-Za-z0-9._~%:\[\]-]{0,262}$')
# The extension's pseudo origins (src/tool-classes.mjs) and its "scheme:[opaque]" form for non-web pages.
FLOW_MORE = '[more sites]'
FLOW_PSEUDO = ('[clipboard]', '[unknown]', FLOW_MORE, '[unavailable]')
_FLOW_OPAQUE_RE = re.compile(r'^[a-z][a-z0-9+.-]{0,30}:\[opaque\]$')
BUSY = {'error': {'code': 'busy'}}
log = logging.getLogger(__name__)


def failure(code):
    message = ERROR_MESSAGES.get(code, ERROR_MESSAGES['failed'])
    return {'ok': False, 'error': {'code': code if code in ERROR_MESSAGES else 'failed', 'message': message}}


def _extension_failure(error):
    """Fixed text per code. needs_approval may name a validated origin and action (never page text)."""
    code = error.get('code') if isinstance(error, dict) else None
    if not isinstance(code, str) or code not in EXTENSION_CODES:
        return failure('failed')
    result = failure(code)
    if code == 'mail_op_failed':
        stages = {'unknown', 'open_tab', 'rows', 'open', 'readback', 'new_button', 'reply_button', 'compose_wait',
                  'draft_id', 'fields', 'save', 'attach_target', 'attach_button', 'attach_menu', 'file_input', 'upload', 'chip'}
        stage = error.get('stage')
        result['error']['stage'] = stage if isinstance(stage, str) and stage in stages else 'unknown'
        result['error']['pageVisible'] = error.get('pageVisible') is True
    closed = error.get('closedTabIds')
    if (isinstance(closed, list) and 0 < len(closed) <= 50
            and all(type(tab_id) is int and 0 <= tab_id <= 9007199254740991 for tab_id in closed)):
        closed = list(dict.fromkeys(closed))
        result['error']['closedTabIds'] = closed
        if code == 'not_dispatched':
            result['error']['message'] = 'The next close was not dispatched because its safety record could not be saved in time.'
        result['error']['message'] += ' Tabs already closed by this command: ' + ', '.join(map(str, closed)) + '.'
    tool, route = error.get('tool'), error.get('routeKey')
    if code == 'lane_refused' and isinstance(tool, str) and tool in LANE_HINTS:
        result['error']['tool'] = tool
        result['error']['hint'] = LANE_HINTS[tool]
        result['error']['message'] = 'Use ' + LANE_HINTS[tool] + '. ' + result['error']['message']
    if code == 'model_not_allowed' and isinstance(route, str) and _ROUTE_KEY_RE.fullmatch(route):
        result['error']['routeKey'] = route
        result['error']['message'] = 'Route ' + route + ' is not allowed. ' + result['error']['message']
    # 0.4.6: every failing route by name with its class (this computer or another host; never a host, path or key) or
    # why it has no endpoint. /sidecar-chrome doctor and the Sidecar panel show the hosts.
    routes = _failing_routes(error.get('routes')) if code == 'model_not_allowed' else []
    if routes:
        result['error']['routes'] = routes
        result['error']['message'] = ('Page content stays in Chrome: these model routes of this Hermes profile are not allowed '
                                      'by the site grant: ' + '; '.join(_route_text(r) for r in routes) + '. /sidecar-chrome doctor and the '
                                      'Sidecar panel show each host.')
    # 0.4.6: the extension may name a more specific fix (refusal_fixes.attach keeps only one allowed for the code) and
    # the target origin the fix sentence names.
    fix = refusal_fixes.fix_id(code, error.get('fixId'))
    if fix:
        result['error']['fix'] = {'fixId': fix}
    origin = error.get('origin')
    if code in _ORIGIN_CODES and isinstance(origin, str) and _ORIGIN_RE.fullmatch(origin):
        result['error']['origin'] = origin
    # 0.4.1: a failed mail draft operation that left a draft in Drafts (Outlook creates it when compose opens).
    if code in MAIL_DRAFT_CODES and error.get('draftLeftBehind') is True:
        draft_id = error.get('draftId')
        result['error']['draftLeftBehind'] = True
        # The code's usual text invites a retry; a retry would leave a second draft, so the text is replaced.
        if isinstance(draft_id, str) and _DRAFT_ID_RE.fullmatch(draft_id):
            result['error']['draftId'] = draft_id
            result['error']['message'] = ('The mail draft step did not finish; nothing was sent. A draft was left in Drafts '
                                          '(draftId ' + draft_id + '); it was not sent or discarded. Fix it with '
                                          'chrome_mail_draft_update or check it with chrome_mail_draft_readback; do not '
                                          'start another draft for the same message.')
        else:
            result['error']['message'] = ('The mail draft step did not finish; nothing was sent. A draft may have been left '
                                          'in Drafts; it was not sent or discarded. Ask the person to check Drafts; do not '
                                          'start another draft for the same message.')
    origin, action = error.get('origin'), error.get('action')
    if (code == 'needs_approval' and isinstance(origin, str) and _ORIGIN_RE.fullmatch(origin)
            and isinstance(action, str) and _ACTION_RE.fullmatch(action)):
        result['error']['message'] = (f'Chrome needs approval for {action} on {origin} and nobody can give it now: '
                                      'add a site grant for that site and this Hermes profile in the Sidecar panel '
                                      '(Settings), or run the action from a chat.')
    # 0.4.6: an unattended upload refused only because "Allow unattended uploads" is off says so (code unchanged).
    if code == 'needs_approval' and result['error'].get('fix', {}).get('fixId') == 'allow_unattended_uploads':
        result['error']['message'] = UNATTENDED_UPLOAD_MESSAGE
    return result


def file_failure(reason):
    """file_not_allowed with one fixed reason (uploads.REASONS); never path text."""
    result = failure('file_not_allowed')
    if reason in UPLOAD_REASONS:
        result['error']['reason'] = reason
        result['error']['message'] += ' Reason: ' + UPLOAD_REASONS[reason] + '.'
    return result


def resolve_label(name, labels):
    """Exact label, else the one label equal ignoring case; None if missing or ambiguous."""
    if not isinstance(name, str):
        return None
    if name in labels:
        return name
    folded = [label for label in labels if label.casefold() == name.strip().casefold()]
    return folded[0] if len(folded) == 1 else None


class _Session:
    def __init__(self, ws, pairing_id, k, label, extension_id):
        self.ws, self.pairing_id, self.k, self.label, self.extension_id = ws, pairing_id, k, label, extension_id
        self.features = frozenset()   # from the extension's links frames (0.2.0)
        self.announced = False        # 0.3.0: its first links frame arrived (features known)


class _Pending:
    def __init__(self, session, reads_key=None):
        self.session = session
        self.reads_key = reads_key   # (profile, session key) whose read set a result's ``flow`` extends
        self.ready = threading.Event()
        self.result = None


def reads_key(profile, caller, session):
    """The read-set key of a command. ``u-`` ids are fresh per command, so (like the extension) all of
    them share one set per profile and caller."""
    if not isinstance(session, str) or session.startswith('u-'):
        return (profile, 'u:' + (caller if caller in CALLERS else 'unknown'))
    return (profile, session)


def valid_flow_origin(value):
    return isinstance(value, str) and len(value) <= 300 and (
        value in FLOW_PSEUDO or bool(_FLOW_ORIGIN_RE.fullmatch(value)) or bool(_FLOW_OPAQUE_RE.fullmatch(value)))


class LinkRequest:
    """Outcome of one link_request: 'allowed', 'denied', 'timeout' or 'not_connected'."""

    def __init__(self, session, profile):
        self.session, self.profile = session, profile
        self.id = str(uuid.uuid4())
        self.done = threading.Event()
        self.result = None
        self.timer = None

    def settle(self, result):
        if not self.done.is_set():
            self.result = result
            self.done.set()
        if self.timer:
            self.timer.cancel()

    def wait(self, timeout=None):
        self.done.wait(timeout)
        return self.result


class Broker:
    auth_timeout = 5      # seconds for the whole hello/challenge/auth handshake
    idle_timeout = 60     # seconds of extension silence before the socket is dropped
    link_timeout = 120    # seconds a link_request waits for the panel
    command_challenge_seconds = 30

    def __init__(self, store, port=8670, hub=None, clock=time.time, extra_extension_ids=()):
        self.store, self.port, self.hub, self.clock = store, port, hub, clock
        self.monotonic = time.monotonic
        self._extra_ids = frozenset(i for i in extra_extension_ids if isinstance(i, str) and EXTENSION_RE.fullmatch(i))
        self.started_ms = None     # T1: signed requests with an earlier ts are stale
        self._pair_buckets = {}    # extension id -> (tokens, monotonic time of the last refill)
        self._reads = OrderedDict()   # (profile, session key) -> {'until': epoch s, 'origins': OrderedDict}
        self._dummy_key = secrets.token_urlsafe(32)   # T3: challenge answer for unknown kids
        self._lock = threading.RLock()
        self._sessions = {}        # label -> _Session
        self._pending = {}
        self._upload_slots = threading.BoundedSemaphore(MAX_UPLOAD_READS)
        self._link_requests = {}
        self._conversations = OrderedDict()  # panel conversationId -> pairing label
        self._nonces = {}          # pairing id -> {n: expiry (epoch ms)}: replay cache per pairing (R3 B4)
        self._command_keys = {}    # profile -> (key, profile state dir)
        self._preauth = threading.BoundedSemaphore(MAX_PREAUTH_SOCKETS)
        self._preauth_reserved = threading.BoundedSemaphore(RESERVED_PREAUTH)
        self._authenticated = threading.BoundedSemaphore(MAX_AUTHENTICATED)
        self._server = None
        self._closed = False
        self._changed = threading.Condition(self._lock)   # 0.3.0: a session connected or announced its links
        self._ready_waits = {}     # readiness frame id -> _Pending

    # -- lifecycle ---------------------------------------------------------------------------
    def start(self):
        with self._lock:
            if self._closed:
                raise RuntimeError('Broker is closed')
            if self._server:
                return self.port
            # Fail closed (A9): no broker without a private state directory.
            secure_dir(self.store.directory, self.store.root)
            server = BoundedHTTPServer(('127.0.0.1', self.port), _handler_for(self), max_handlers=MAX_HANDLERS,
                refusal=_refusal_response('HTTP/1.1', '503 Service Unavailable', BUSY))
            try:
                self.port = server.server_address[1]
                # T1: a request signed before this broker existed (e.g. collected by a listener that held
                # the port while the broker was down) is stale even inside the 60 s window.
                self.started_ms = int(self.clock() * 1000)
                # Pending pair codes are void once a broker starts (after the port is ours, before serving): a
                # pairing request captured while no broker listened can never be delivered to this one. If they
                # cannot be dropped, the broker does not start.
                if self.store.void_pending():
                    log.info('Sidecar for Chrome voided the pending pairing codes at broker start; '
                             'run /sidecar-chrome pair again.')
                # Protocol 2's root command.key is replaced by per-profile keys (A5).
                remove_file(self.store.directory / 'command.key')
                self._server = server
                threading.Thread(target=server.serve_forever, name='SidecarChromeBroker', daemon=True).start()
            except BaseException:
                server.server_close()
                self._server = None
                raise
            return self.port

    def close(self):
        with self._lock:
            self._closed = True
            self._changed.notify_all()
            server, self._server = self._server, None
            keys, self._command_keys = dict(self._command_keys), {}
        self.disconnect()
        if server:
            server.stop_serving(1.0)
        for profile, (key, directory) in keys.items():
            try:
                drop_command_key(directory, self.store.root, profile, key)
            except OSError:
                pass

    def profiles(self):
        return self.hub.profiles() if self.hub is not None else []

    def running(self):
        """True while this broker serves its port (R2 P4: a pair code is issued only then)."""
        return self._server is not None and not self._closed

    # -- /v1/pair admission (R2 P3) ---------------------------------------------------------
    def allowed_extension_ids(self):
        ids = {SHIPPED_EXTENSION_ID} | set(self._extra_ids)
        extra = getattr(self.hub, 'extension_ids', None)
        if callable(extra):
            ids |= {i for i in extra() if isinstance(i, str) and EXTENSION_RE.fullmatch(i)}
        return ids

    def pair_attempt(self, extension_id):
        """Token bucket per allowed origin: burst PAIR_BURST, one more every PAIR_INTERVAL seconds."""
        now = self.monotonic()
        with self._lock:
            tokens, last = self._pair_buckets.get(extension_id, (float(PAIR_BURST), now))
            tokens = min(float(PAIR_BURST), tokens + max(0.0, now - last) / PAIR_INTERVAL)
            if tokens < 1:
                self._pair_buckets[extension_id] = (tokens, now)
                return False
            self._pair_buckets[extension_id] = (tokens - 1, now)
            return True

    # -- read sets (R2 G3) -------------------------------------------------------------------
    def reads(self, key):
        """Sorted origins of the live read set of ``key`` ([] when none or expired)."""
        now = self.clock()
        with self._lock:
            entry = self._reads.get(key)
            if entry is None:
                return []
            if entry['until'] <= now:
                del self._reads[key]
                return []
            return sorted(entry['origins'])

    def record_reads(self, key, origins):
        """Merge read origins; any read slides the whole set's expiry to 24 h from now."""
        origins = [o for o in origins if valid_flow_origin(o)]
        if not origins or key is None:
            return
        now = self.clock()
        with self._lock:
            entry = self._reads.get(key)
            if entry is None or entry['until'] <= now:
                entry = self._reads[key] = {'until': 0, 'origins': OrderedDict()}
            self._reads.move_to_end(key)
            entry['until'] = now + READ_TTL_SECONDS
            for origin in origins:
                entry['origins'][origin] = now
                entry['origins'].move_to_end(origin)
            if len(entry['origins']) > MAX_READ_ORIGINS:
                # Fail closed like the extension: forgetting a read leaves "[more sites]" behind, and that
                # marker itself is never evicted (it makes every cross-origin write ask).
                entry['origins'].pop(FLOW_MORE, None)
                while len(entry['origins']) >= MAX_READ_ORIGINS:
                    entry['origins'].popitem(last=False)
                entry['origins'][FLOW_MORE] = now
            while len(self._reads) > MAX_READ_SESSIONS:
                self._reads.popitem(last=False)

    def chat(self, profile):
        return self.hub.chat(profile) if self.hub is not None else None

    # -- per-profile command keys (A5) --------------------------------------------------------
    def add_profile_key(self, profile, directory):
        """Write ``command-<profile>.key`` into the profile's own state dir. Raises StateNotPrivate."""
        if not valid_profile(profile):
            raise ValueError('invalid profile')
        key = write_command_key(directory, self.store.root, profile, self.port)
        with self._lock:
            self._command_keys[profile] = (key, directory)
        return key

    def remove_profile_key(self, profile):
        with self._lock:
            entry = self._command_keys.pop(profile, None)
        if entry:
            try:
                drop_command_key(entry[1], self.store.root, profile, entry[0])
            except OSError:
                pass

    def command_key(self, profile):
        with self._lock:
            entry = self._command_keys.get(profile)
        return entry[0] if entry else None

    # -- replay cache (A3) -------------------------------------------------------------------
    def remember_nonce(self, pairing_id, n, now_ms):
        """'ok' the first time (pairing, n) is seen within the window, 'replayed' on a replay, 'full' when this
        pairing's own partition holds NONCE_CACHE live entries (R3 B4: one pairing cannot evict or fill another's)."""
        with self._lock:
            # A partition whose newest entry has expired (its pairing went quiet, was unpaired or revoked)
            # is dropped whole, so the number of partitions stays bounded by the recently active pairings.
            for other in [p for p, (latest, _) in self._nonces.items() if p != pairing_id and latest <= now_ms]:
                del self._nonces[other]
            partition = self._nonces.setdefault(pairing_id, [0, {}])
            seen = partition[1]
            if n in seen:
                return 'replayed'
            if len(seen) >= NONCE_CACHE:
                for key in [k for k, expiry in seen.items() if expiry <= now_ms]:
                    del seen[key]
                if len(seen) >= NONCE_CACHE:
                    return 'full'   # full of live entries: refuse rather than forget one early
            seen[n] = expiry = now_ms + 2 * REQUEST_WINDOW_MS + 1000
            partition[0] = max(partition[0], expiry)
            return 'ok'

    # -- sessions ----------------------------------------------------------------------------
    def _live(self, session):
        """The session's pairing entry while its id, K, label and extension id still hold."""
        entry = self.store.get(session.pairing_id)
        if (entry and hmac.compare_digest(entry['k'], session.k) and entry['label'] == session.label
                and entry['extensionId'] == session.extension_id):
            return entry
        return None

    def connected(self, label=None):
        with self._lock:
            sessions = [self._sessions.get(label)] if label is not None else list(self._sessions.values())
        return any(session and self._live(session) for session in sessions)

    def _drop(self, session, code='not_connected'):
        with self._lock:
            if self._sessions.get(session.label) is session:
                del self._sessions[session.label]
            for pending in list(self._pending.values()) + list(self._ready_waits.values()):
                if pending.session is session and not pending.ready.is_set():
                    pending.result = failure(code)
                    pending.ready.set()
            requests = [r for r in self._link_requests.values() if r.session is session]
            for request in requests:
                self._link_requests.pop(request.id, None)
        for request in requests:
            request.settle('not_connected')

    def disconnect(self, label=None):
        with self._lock:
            sessions = list(self._sessions.values()) if label is None else [self._sessions.get(label)]
        for session in sessions:
            if session:
                self._drop(session)
                session.ws.close(CLOSE_AUTH_FAILED)

    def links(self, label):
        """The broker-authoritative links of a pairing (A6)."""
        return self.store.links(label)

    def pairing_state(self, label):
        """``{'connected': bool}`` of one pairing (T4: status shows only the caller's own)."""
        with self._lock:
            session = self._sessions.get(label)
        return {'connected': bool(session and self._live(session))}

    def pairings(self):
        """[{label, profile, connected, links}] for status; links is None while disconnected."""
        with self._lock:
            sessions = dict(self._sessions)
        result = []
        for entry in self.store.entries():
            session = sessions.get(entry['label'])
            live = bool(session and self._live(session))
            result.append({'label': entry['label'], 'profile': entry['profile'], 'connected': live,
                           'links': sorted(entry['links']) if live else None, 'allowed': sorted(entry['links'])})
        return result

    def note_conversation(self, conversation, label):
        with self._lock:
            self._conversations[conversation] = label
            self._conversations.move_to_end(conversation)
            while len(self._conversations) > 256:
                self._conversations.popitem(last=False)

    # -- routing -----------------------------------------------------------------------------
    def route(self, profile, target=None, configured=None, conversation=None):
        """The live session for ``profile``: explicit ``target`` label, else the panel conversation's own
        pairing, else ``configured`` (plugin setting chrome_target), else the single linked pairing.
        Returns ``(session, None)`` or ``(None, failure)``. Failures never name labels (B12)."""
        entries = {e['label']: e for e in self.store.entries()}
        with self._lock:
            sessions = dict(self._sessions)
            panel = self._conversations.get(conversation) if conversation else None
        live = {label: s for label, s in sessions.items() if label in entries and self._live(s)}
        wanted = target if target is not None else panel if panel is not None else configured
        # A missing/invalid profile is never in any links: it routes nowhere.
        if wanted is not None:
            label = resolve_label(wanted, list(entries))
            if label is None:
                return None, failure('unknown_target')
            if profile not in entries[label]['links']:
                return None, failure('not_linked')
            session = live.get(label)
            if session is None:
                return None, failure('not_connected')
            return session, None
        linked = [s for label, s in live.items() if profile in entries[label]['links']]
        if len(linked) == 1:
            return linked[0], None
        if linked:
            return None, failure('no_target')
        # 0.3.0 (R30 live finding): a profile whose own linked Chrome is down is not_connected (and may wait for
        # it) even while another pairing is live; only a profile no pairing links is not_linked.
        if any(profile in entry['links'] for entry in entries.values()):
            return None, failure('not_connected')
        if not live:
            return None, failure('not_connected')
        return None, failure('not_linked')

    def model_routes(self, profile):
        """0.4.0: the attached profile's resolved model routes (locality.py), re-read when its config changes."""
        routes = getattr(self.hub, 'model_routes', None)
        return frame_value(routes(profile)) if callable(routes) else {'complete': False, 'routes': []}

    def upload_dirs(self, profile):
        """The ``upload_dirs`` setting of an attached profile (snapshot at its plugin load)."""
        dirs = getattr(self.hub, 'upload_dirs', None)
        return tuple(dirs(profile)) if callable(dirs) else ()

    def upload_folders_frame(self, label, profiles):
        """R27 (review F2): which upload folder SET each linked, attached profile has (count + digest, never a
        path). The extension stores the digest with "Unattended uploads" and turns the switch off when it
        changes, so the panel switch approves one specific set. Profiles not attached here are omitted."""
        linked = self.store.links(label)
        listed = getattr(self.hub, 'profiles', None)
        attached = set(listed()) if callable(listed) else set()
        out = {}
        for profile in sorted(set(profiles) & linked & attached):
            dirs = self.upload_dirs(profile)
            out[profile] = {'count': len(dirs), 'digest': folder_digest(dirs)}
        return {'type': 'upload_folders', 'profiles': out}

    def linked_anywhere(self, profile):
        """True when some pairing's broker-held links include ``profile`` (connected or not)."""
        return any(profile in e['links'] for e in self.store.entries())

    def await_route(self, profile, target=None, configured=None, conversation=None, wait_ms=0, client='agent'):
        """0.3.0: ``route``, waiting up to ``wait_ms`` while the only problem is that the linked Chrome is not
        connected yet (an MV3 worker waking on its keepalive alarm, a reconnect after a gateway, browser or Mac
        restart). Returns ``(session, failure, waited_ms)``. Never waits when this profile is linked to no pairing
        (that needs the user), and a script waits until the session announced its features (links frame)."""
        start = time.monotonic()
        end = start + max(0, min(wait_ms, MAX_CONNECT_WAIT_MS)) / 1000
        while True:
            live, error = self.route(profile, target, configured, conversation)
            if error is None and live is not None and (client != 'script' or live.announced):
                return live, None, int((time.monotonic() - start) * 1000)
            remaining = end - time.monotonic()
            code = error['error']['code'] if error else None
            if (remaining <= 0 or self._closed or (error is not None and code != 'not_connected')
                    or (error is not None and not self.linked_anywhere(profile))):
                if error is None:   # connected, links frame still missing: the scripts check decides
                    return live, None, int((time.monotonic() - start) * 1000)
                if code == 'not_connected' and not self.linked_anywhere(profile):
                    error = failure('not_linked')
                return None, error, int((time.monotonic() - start) * 1000)
            with self._changed:
                self._changed.wait(min(remaining, 1.0))

    def command(self, tool, args, timeout_ms=90000, profile=None, caller='unknown', target=None, configured=None,
                conversation=None, session=None, client='agent', connect_wait_ms=0):
        try:
            if client not in CLIENTS or (client == 'script' and caller != 'cron'):
                raise ValueError()   # a script is unattended by construction: never chat/panel/cli
            validate(tool, args)
            if 'filePath' in args and ((tool not in ('chrome.uploadFile', 'chrome.mail.draftAttach')) or any(k in args for k in UPLOAD_FILE_FIELDS if not (tool == 'chrome.mail.draftAttach' and k == 'fileName'))):
                raise ValueError()
            if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, (int, float)) or not 0 < timeout_ms <= 90000:
                raise ValueError()
            timeout_ms = min(timeout_ms, args.get('timeoutMs', 90000))
            if session is not None and (not isinstance(session, str) or not SESSION_RE.fullmatch(session)):
                raise ValueError()
            if isinstance(connect_wait_ms, bool) or not isinstance(connect_wait_ms, int) or connect_wait_ms < 0:
                raise ValueError()
        except (ValueError, TypeError, OverflowError):
            return failure('invalid_args')
        if self._closed:
            return failure('not_connected')
        # Keep at least 5 s (or half the deadline) of the command's own time for Chrome to act.
        wait = min(connect_wait_ms, max(0, int(timeout_ms) - max(5000, int(timeout_ms) // 2)))
        started = time.monotonic()
        live, error, _ = self.await_route(profile, target, configured, conversation, wait, client)
        if error:
            return error
        timeout_ms -= int((time.monotonic() - started) * 1000)
        if client == 'script' and 'scripts-v1' not in live.features:
            return failure('scripts_disabled')
        if tool.startswith('chrome.mail.') and live.announced and 'mail-v1' not in live.features:
            return failure('mail_not_supported')
        if tool in MAIL_TAB_TOOLS and live.announced and 'mail-tab-v1' not in live.features:
            return failure('mail_not_supported')
        if tool == 'chrome.mail.draftAttach' and 'mail-attach-v1' not in live.features:
            return failure('mail_not_supported')
        caller = caller if caller in CALLERS else 'unknown'
        session = session or 'u-' + uuid.uuid4().hex
        key = reads_key(profile, caller, session)
        # R27 (review F3): the pending slot (and, for a file, an upload slot) is taken BEFORE any file is
        # read, so refused or excess requests cost no file I/O or memory.
        with self._lock:
            if len(self._pending) >= MAX_PENDING:
                return failure('busy')
            identity = str(uuid.uuid4())
            pending = self._pending[identity] = _Pending(live, key)
        deadline = time.monotonic() + timeout_ms / 1000
        upload = None
        try:
            if 'filePath' in args:
                if not self._upload_slots.acquire(blocking=False):
                    return failure('busy')
                try:
                    # The broker (never the model, the page or Chrome) picks the bytes: only from this profile's
                    # approved folders (uploads.resolve). Chrome learns the file name, size, type, hash and the
                    # digest of the configured folder SET (never a folder path).
                    dirs = self.upload_dirs(profile)
                    try:
                        found = resolve_upload(args['filePath'], dirs)
                    except UploadRefused as exc:
                        return file_failure(exc.reason)
                    except OSError:
                        return file_failure('unreadable')
                    if tool == 'chrome.mail.draftAttach':
                        name = args.get('fileName', found['name'])
                        if (found['type'] != 'application/pdf' or not isinstance(name, str) or not name
                                or len(name) > 255 or '/' in name or '\\' in name
                                or not valid_upload_name(name) or not name.lower().endswith('.pdf')):
                            return file_failure('type_not_allowed')
                        found['name'] = name
                    args = {k: v for k, v in args.items() if k != 'filePath'}
                    args.update(fileName=found['name'], mimeType=found['type'], fileBase64=found['base64'])
                    del found['base64']
                    upload = {'source': 'approved_dir', 'name': found['name'], 'size': found['size'], 'type': found['type'],
                              'sha256': found['sha256'], 'folders': folder_digest(dirs)}
                    frame = {'type': 'command', 'id': identity, 'tool': tool, 'args': args,
                             'deadlineMs': int(time.time() * 1000 + timeout_ms), 'profile': profile,
                             'caller': caller, 'client': client, 'session': session, 'reads': self.reads(key),
                             'modelRoutes': self.model_routes(profile),
                             'upload': upload}
                    del args
                    live.ws.send_json(frame)
                    del frame
                finally:
                    self._upload_slots.release()
            else:
                frame = {'type': 'command', 'id': identity, 'tool': tool, 'args': args,
                         'deadlineMs': int(time.time() * 1000 + timeout_ms), 'profile': profile,
                         'caller': caller, 'client': client, 'session': session, 'reads': self.reads(key),
                             'modelRoutes': self.model_routes(profile)}
                live.ws.send_json(frame)
            if not pending.ready.wait(max(0, deadline - time.monotonic())):
                return failure('timeout')
            return pending.result
        except (OSError, WebSocketError):
            self._drop(live)
            return failure('not_connected')
        finally:
            with self._lock:
                self._pending.pop(identity, None)

    # -- links -------------------------------------------------------------------------------
    def request_link(self, profile, name):
        """Ask the pairing labelled ``name`` to link ``profile``.

        Returns ``(status, label, request)``; status is 'sent' (wait on ``request``), 'linked'
        (already in the broker's link set), 'unknown_target', 'not_connected' or 'busy'.
        """
        labels = [e['label'] for e in self.store.entries()]
        label = resolve_label(name, labels)
        if label is None or not valid_profile(profile):
            return 'unknown_target', None, None
        if profile in self.store.links(label):
            return 'linked', label, None
        with self._lock:
            session = self._sessions.get(label)
        if session is None or not self._live(session) or self._closed:
            return 'not_connected', label, None
        request = LinkRequest(session, profile)
        with self._lock:
            if len(self._link_requests) >= MAX_LINK_REQUESTS:
                return 'busy', label, None
            self._link_requests[request.id] = request
        request.timer = threading.Timer(self.link_timeout, self._expire_link, (request.id,))
        request.timer.daemon = True
        request.timer.start()
        try:
            session.ws.send_json({'type': 'link_request', 'id': request.id, 'profile': profile})
        except (OSError, WebSocketError):
            self._drop(session)
            return 'not_connected', label, None
        return 'sent', label, request

    def _expire_link(self, identity):
        with self._lock:
            request = self._link_requests.pop(identity, None)
        if request:
            request.settle('timeout')

    def unlink(self, profile, name):
        """Hermes-side unlink: removes ``profile`` from the broker's link set (re-adding needs a new
        link request allowed in the panel). Only the pairing's own visible labels resolve."""
        label = resolve_label(name, [e['label'] for e in self.store.entries()])
        return label if label is not None and self.store.remove_links(label, [profile]) else None

    # -- extension socket --------------------------------------------------------------------
    def extension(self, ws, extension_id, admit=None, reserved=False):
        """Protocol 3 handshake, then the session loop.

        ``admit()`` is called once the client proved K; it moves the connection into the
        authenticated pool and returns False when that pool is full (close 1013). ``reserved``: the
        connection holds the reserved pre-auth slot (T3), so its hello must come within
        RESERVED_HELLO_SECONDS and name a known pairing of this extension id, else it is closed.
        """
        session = None
        close_code = 1000
        deadline = time.monotonic() + self.auth_timeout
        try:
            try:
                first = min(deadline, time.monotonic() + RESERVED_HELLO_SECONDS) if reserved else deadline
                hello = json.loads(ws.receive(timeout=max(0.01, first - time.monotonic())))
            except WebSocketError as exc:
                close_code = exc.code if exc.code in (1007, 1008, 1009) else CLOSE_AUTH_FAILED
                return
            except (ValueError, OSError):
                close_code = CLOSE_AUTH_FAILED
                return
            if not isinstance(hello, dict):
                close_code = CLOSE_AUTH_FAILED
                return
            protocol = hello.get('protocol')
            if hello.get('type') == 'auth' or type(protocol) is not int or protocol != PROTOCOL:
                close_code = CLOSE_PROTOCOL   # protocol 2 (token auth) or unknown: never looked up
                return
            pairing_id, nc = hello.get('pairing'), hello.get('nc')
            if (set(hello) != {'type', 'protocol', 'pairing', 'nc'} or hello.get('type') != 'hello'
                    or not proto3.valid_pairing_id(pairing_id) or not proto3.valid_nonce(nc)):
                close_code = CLOSE_AUTH_FAILED
                return
            entry = self.store.get(pairing_id)
            if not entry or entry['extensionId'] != extension_id:
                close_code = CLOSE_AUTH_FAILED
                return
            k = entry['k']
            ns = proto3.new_nonce()
            ws.send_json({'type': 'challenge', 'ns': ns, 'proof': proto3.ws_server_proof(k, nc, ns, self.port)})
            try:
                auth = json.loads(ws.receive(timeout=max(0.01, deadline - time.monotonic())))
            except WebSocketError as exc:
                close_code = exc.code if exc.code in (1007, 1008, 1009) else CLOSE_AUTH_FAILED
                return
            except (ValueError, OSError):
                close_code = CLOSE_AUTH_FAILED
                return
            if (not isinstance(auth, dict) or set(auth) != {'type', 'proof'} or auth.get('type') != 'auth'
                    or not proto3.equal(auth.get('proof'), proto3.ws_client_proof(k, nc, ns, self.port))):
                close_code = CLOSE_AUTH_FAILED
                return
            ws.budget = None
            if admit is not None and not admit():
                close_code = 1013
                return
            session = _Session(ws, pairing_id, k, entry['label'], extension_id)
            with self._lock:
                if self._closed:
                    close_code = 1001
                    return
                old = self._sessions.get(session.label)
                self._sessions[session.label] = session
            if old:
                self._drop(old, 'replaced')
                old.ws.close(CLOSE_REPLACED)
            ws.send_json({'type': 'ready', 'protocol': PROTOCOL, 'plugin': VERSION, 'profile': entry['profile'],
                          'label': entry['label'], 'links': sorted(entry['links'])})
            with self._changed:
                self._changed.notify_all()
            while not self._closed:
                message = json.loads(ws.receive(timeout=self.idle_timeout))
                if not self._live(session):
                    close_code = CLOSE_AUTH_FAILED
                    break
                if not isinstance(message, dict):
                    raise WebSocketError()
                kind = message.get('type')
                if kind == 'ping':
                    ws.send_json({'type': 'pong', 't': message.get('t')})
                elif kind == 'result':
                    self._result(session, message)
                elif kind == 'links':
                    profiles = message.get('profiles')
                    if (not isinstance(profiles, list) or len(profiles) > MAX_LINKS
                            or not all(valid_profile(p) for p in profiles)):
                        raise WebSocketError()
                    features = message.get('features', [])
                    if (not isinstance(features, list) or len(features) > 16
                            or not all(isinstance(f, str) and len(f) <= 32 for f in features)):
                        raise WebSocketError()
                    session.features = frozenset(features) & FEATURES
                    # A6/F-08: the extension may only REMOVE links; profiles it adds are ignored.
                    removed = self.store.links(session.label) - set(profiles)
                    if removed:
                        self.store.remove_links(session.label, removed, session.pairing_id)
                    with self._changed:
                        session.announced = True
                        self._changed.notify_all()
                    if 'uploads-v1' in session.features:
                        ws.send_json(self.upload_folders_frame(session.label, profiles))
                elif kind == 'link_result':
                    self._link_result(session, message)
                elif kind == 'readiness_result':
                    self._readiness_result(session, message)
                elif kind not in ('pong', 'event'):
                    raise WebSocketError()
        except WebSocketError as exc:
            close_code = exc.code
        except socket.timeout:
            close_code = 1001
        except (OSError, ValueError, TypeError, StateNotPrivate):
            close_code = 1002 if session else CLOSE_AUTH_FAILED
        finally:
            if session:
                self._drop(session)
            ws.close(close_code)

    # -- readiness (0.3.0 chrome_ready) -------------------------------------------------------
    def readiness(self, profile, target=None, configured=None, client='agent', origins=(), wait_ms=45000):
        """One readiness verdict for ``profile`` (cron_support.verdict shape). Waits up to ``wait_ms`` for the
        linked Chrome to connect, then asks a ready-v1 extension (no page content) whether Sidecar is paused, the
        profile is still linked, scripts are allowed and the given origins are granted to its cron jobs."""
        from .cron_support import verdict   # local: keeps the broker importable on its own
        mine = [e for e in self.store.entries() if e['profile'] == profile]
        if not self.linked_anywhere(profile):
            return verdict('not_paired' if not mine else 'not_linked')
        live, error, waited = self.await_route(profile, target, configured, None, wait_ms, client)
        if error is not None or live is None:
            code = error['error']['code'] if error is not None else 'not_connected'
            name = {'not_connected': 'extension_not_connected', 'no_target': 'several_chromes',
                    'unknown_target': 'unknown_target'}.get(code, 'not_linked')
            return verdict(name, waitedMs=waited)
        # R30 live finding: a just-woken worker connects first and announces its features a moment later.
        grace = time.monotonic() + ANNOUNCE_GRACE_SECONDS
        with self._changed:
            while not live.announced and not self._closed and time.monotonic() < grace:
                self._changed.wait(grace - time.monotonic())
        if 'ready-v1' not in live.features:
            if client == 'script' and 'scripts-v1' not in live.features:
                return verdict('scripts_disabled', waitedMs=waited)
            return verdict('ready', waitedMs=waited, extensionChecks='unavailable: the extension is older than 0.3.0',
                           connected=True)
        identity = str(uuid.uuid4())
        pending = _Pending(live)
        with self._lock:
            if len(self._ready_waits) >= MAX_PENDING:
                return failure('busy')
            self._ready_waits[identity] = pending
        try:
            live.ws.send_json({'type': 'readiness', 'id': identity, 'profile': profile, 'client': client,
                               'origins': list(origins)})
            if not pending.ready.wait(READY_ANSWER_SECONDS) or not isinstance(pending.result, dict):
                return verdict('extension_not_connected', waitedMs=waited)
            answer = pending.result
        except (OSError, WebSocketError):
            self._drop(live)
            return verdict('extension_not_connected', waitedMs=waited)
        finally:
            with self._lock:
                self._ready_waits.pop(identity, None)
        if answer.get('ok') is False:
            return verdict('extension_not_connected', waitedMs=waited)
        extension = answer.get('version') if isinstance(answer.get('version'), str) else None
        common = {'waitedMs': waited, 'connected': True, 'extension': extension, 'plugin': VERSION}
        if answer.get('linked') is not True:
            return verdict('not_linked', **common)
        if answer.get('paused') is not False:
            return verdict('paused', **common)
        if client == 'script' and answer.get('scripts') is not True:
            return verdict('scripts_disabled', **common)
        granted = answer.get('grants') if isinstance(answer.get('grants'), dict) else {}
        missing = [o for o in origins if granted.get(o) is not True]
        if missing:
            return verdict('origin_not_granted', missing=missing, **common)
        return verdict('ready', **common, **({'origins': list(origins)} if origins else {}))

    def _readiness_result(self, session, message):
        identity = message.get('id')
        if not isinstance(identity, str):
            raise WebSocketError()
        grants = message.get('grants', {})
        if not isinstance(grants, dict) or len(grants) > 10 or not all(isinstance(v, bool) for v in grants.values()):
            raise WebSocketError()
        version = message.get('version')
        answer = {'linked': message.get('linked') is True, 'paused': message.get('paused') if isinstance(message.get('paused'), bool) else True,
                  'scripts': message.get('scripts') is True, 'grants': {k: v for k, v in grants.items() if isinstance(k, str)},
                  'version': version if isinstance(version, str) and re.fullmatch(r'[0-9]{1,4}(\.[0-9]{1,4}){1,3}', version) else None}
        with self._lock:
            pending = self._ready_waits.get(identity)
            if pending and pending.session is session and not pending.ready.is_set():
                pending.result = answer
                pending.ready.set()

    def _result(self, session, message):
        identity = message.get('id')
        if not isinstance(identity, str):
            raise WebSocketError()
        flow = message.get('flow', [])
        if not isinstance(flow, list) or len(flow) > MAX_FLOW:
            raise WebSocketError()
        with self._lock:
            pending = self._pending.get(identity)
            if pending and pending.session is session and not pending.ready.is_set():
                # G3: origins this command read join its (profile, session) read set, ok or not.
                self.record_reads(pending.reads_key, flow)
                if message.get('ok') is True:
                    pending.result = {'ok': True, 'data': message.get('data')}
                elif message.get('ok') is False:
                    pending.result = _extension_failure(message.get('error'))
                else:
                    raise WebSocketError()
                pending.ready.set()

    def _link_result(self, session, message):
        identity, profile, allowed = message.get('id'), message.get('profile'), message.get('allowed')
        if not isinstance(identity, str) or not isinstance(profile, str) or not isinstance(allowed, bool):
            raise WebSocketError()
        with self._lock:
            request = self._link_requests.get(identity)
            if not request or request.session is not session or request.profile != profile:
                return  # late (after the 120 s timeout) or not ours: ignored
            del self._link_requests[identity]
        if allowed:
            # The only way a link is added (A6): a broker-issued request that the panel allowed.
            self.store.add_link(session.label, profile, session.pairing_id)
        request.settle('allowed' if allowed else 'denied')


class RequestError(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def _wire_shaped(raw):
    """True when ``raw`` is a JSON object with exactly the encrypted chat keys (v, iv, ct)."""
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeError):
        return False
    return isinstance(value, dict) and set(value) == {'v', 'iv', 'ct'}


def _handler_for(broker):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        server_version = 'SidecarChrome/' + VERSION
        sys_version = ''
        rbufsize = 0

        def setup(self):
            super().setup()
            plain = self.rfile
            # Unbuffered: no WebSocket frame bytes are lost to HTTP header read-ahead.
            self.rfile = _DeadlineReader(self.connection, time.monotonic() + 5)
            plain.close()
            self.connection.settimeout(5)
            self.command_challenge = None   # (kid, key, nc, ns, expiry) issued on THIS connection (A5)

        def log_message(self, *args):
            pass  # Never log paths, tokens, messages, page content or upstream failures.

        def _host(self):
            hosts = self.headers.get_all('Host')
            if hosts not in ([f'127.0.0.1:{broker.port}'], [f'localhost:{broker.port}']):
                raise RequestError(421, 'bad_host')

        def _origin(self, pair=False, optional=False):
            """The caller's extension id. /v1/pair: only allowed ids (shipped + extra_extension_ids, R2 P3);
            other endpoints: ids of known (live, legacy or recently revoked) pairings."""
            origins = self.headers.get_all('Origin')
            if optional and origins is None:
                # Chrome sends no Origin on an extension page's GET to a host the extension has
                # permission for (observed on Chrome for Testing 145 and 156). A missing Origin is NOT
                # proof the caller is not a web page (a no-cors GET from a page, e.g. an image or a
                # script tag, sends none either); the per-request MAC checked next is the authority,
                # and such a request can neither set Authorization nor read the response.
                return None
            if not origins or len(origins) != 1:
                raise RequestError(403, 'bad_origin')
            origin = origins[0]
            prefix = 'chrome-extension://'
            extension_id = origin[len(prefix):] if origin.startswith(prefix) else ''
            if not EXTENSION_RE.fullmatch(extension_id):
                raise RequestError(403, 'bad_origin')
            if extension_id not in (broker.allowed_extension_ids() if pair else broker.store.extension_ids()):
                raise RequestError(403, 'bad_origin')
            self.cors = origin
            return extension_id

        def _headers(self, status, content_type, length=None, proof=None, keep_alive=False):
            if not keep_alive:
                self.close_connection = True
            self.connection.settimeout(10)
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Cache-Control', 'no-store')
            if not keep_alive:
                self.send_header('Connection', 'close')
            self.send_header('X-Content-Type-Options', 'nosniff')
            if length is not None:
                self.send_header('Content-Length', str(length))
            if proof is not None:
                self.send_header('X-Sidecar-Proof', proof)
            if self.cors:
                self.send_header('Access-Control-Allow-Origin', self.cors)
                self.send_header('Vary', 'Origin')
                self.send_header('Access-Control-Allow-Headers', 'Authorization, Content-Type')
                self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
                self.send_header('Access-Control-Expose-Headers', 'X-Sidecar-Proof')
            self.end_headers()

        def _json(self, status, value, keep_alive=False):
            raw = json.dumps(value, separators=(',', ':'), allow_nan=False).encode()
            proof = self.signer(status, raw) if self.signer else None
            self._headers(status, 'application/json', len(raw), proof, keep_alive)
            self.wfile.write(raw)

        def _raw_body(self, limit=8 * 1024 * 1024):
            if self.headers.get_all('Transfer-Encoding') or len(self.headers.get_all('Content-Length') or []) != 1:
                raise RequestError(400, 'invalid_body')
            if self.headers.get('Content-Type', '').split(';')[0].strip().lower() != 'application/json':
                raise RequestError(415, 'invalid_content_type')
            try:
                size = int(self.headers.get('Content-Length', ''))
            except ValueError:
                raise RequestError(400, 'invalid_body') from None
            if not 0 < size <= limit:
                raise RequestError(413, 'body_too_large')
            raw = bytearray()
            while len(raw) < size:
                part = self.rfile.read(size - len(raw))
                if not part:
                    raise RequestError(400, 'invalid_body')
                raw.extend(part)
            return bytes(raw)

        @staticmethod
        def _parse(raw):
            try:
                value = json.loads(raw, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, UnicodeError):
                raise RequestError(400, 'invalid_body') from None
            if not isinstance(value, dict):
                raise RequestError(400, 'invalid_body')
            return value

        def _no_body(self):
            lengths = self.headers.get_all('Content-Length') or []
            if self.headers.get_all('Transfer-Encoding') or lengths not in ([], ['0']):
                raise RequestError(400, 'invalid_body')

        def _emit(self, event, value):
            if not self.streaming:
                self._headers(200, 'text/event-stream')
                self.streaming = True
            self.wfile.write(('event: ' + event + '\ndata: ' + json.dumps(value, separators=(',', ':')) + '\n\n').encode())
            self.wfile.flush()

        # -- A3: panel request authentication --------------------------------------------------
        def _panel_auth(self, path, query, extension_id):
            values = self.headers.get_all('Authorization')
            if not values or len(values) != 1:
                raise RequestError(401, 'unauthorized')
            if values[0].startswith('Bearer '):
                raise RequestError(401, 'repair_required')   # protocol 2 panel: nothing is looked up
            parsed = proto3.parse_authorization(values[0])
            if not parsed:
                raise RequestError(401, 'unauthorized')
            pairing_id, ts, n, mac = parsed
            entry = broker.store.get(pairing_id)
            # A pairing unpaired or replaced in Hermes: its K still verifies the request and signs a
            # "pair again" answer (401 revoked), so the panel never mistakes it for an impostor.
            revoked = None if entry else broker.store.revoked(pairing_id)
            if not entry and not revoked:
                raise RequestError(401, 'unauthorized')
            if extension_id is not None and (entry or revoked)['extensionId'] != extension_id:
                raise RequestError(403, 'bad_origin')
            now = int(broker.clock() * 1000)
            if abs(now - ts) > REQUEST_WINDOW_MS or (broker.started_ms is not None and ts < broker.started_ms):
                raise RequestError(401, 'stale_request')   # T1: older than this broker = stale too
            if self.command == 'POST':
                # T3: nothing larger than the endpoint needs is read before the MAC verified.
                body = self._raw_body(CHAT_BODY if path == '/v1/chat' else SMALL_BODY)
            else:
                self._no_body()
                body = b''
            k = entry['k'] if entry else revoked['k']
            expected = proto3.request_mac(k, self.command, path, query, ts, n, body, broker.port)
            if not proto3.equal(mac, expected):
                raise RequestError(401, 'unauthorized')
            remembered = broker.remember_nonce(pairing_id, n, now)
            if remembered == 'full':
                raise RequestError(503, 'busy')       # this pairing's own partition is full: retry shortly
            if remembered != 'ok':
                raise RequestError(401, 'replayed')
            self.signer = lambda status, raw: proto3.response_proof(k, n, status, raw)
            if not entry:
                raise RequestError(401, 'revoked')
            self.auth = (k, n, ts)
            return entry, body

        # -- A5: command endpoint ---------------------------------------------------------------
        def _command_challenge(self, query):
            if self.headers.get_all('Origin') is not None:
                raise RequestError(403, 'bad_origin')
            if self.command != 'GET':
                raise RequestError(404, 'not_found')
            self._no_body()
            try:
                fields = parse_qs(query, keep_blank_values=True, max_num_fields=3, strict_parsing=True)
            except ValueError:
                raise RequestError(400, 'invalid_challenge') from None
            kid, nc = fields.get('kid', []), fields.get('nc', [])
            if set(fields) != {'kid', 'nc'} or len(kid) != 1 or len(nc) != 1 or not proto3.valid_nonce(nc[0]):
                raise RequestError(400, 'invalid_challenge')
            if not valid_profile(kid[0]):
                raise RequestError(400, 'invalid_challenge')
            # T3: an unknown or detached profile gets the same 200 answer with a proof made with a
            # random per-broker key (it verifies under no key file), so profile names cannot be listed.
            key = broker.command_key(kid[0]) or broker._dummy_key
            ns = proto3.new_nonce()
            self.command_challenge = (kid[0], key, nc[0], ns, time.monotonic() + broker.command_challenge_seconds)
            # Kept alive: the command must follow on this same connection.
            self._json(200, {'ns': ns, 'proof': proto3.cmd_challenge_proof(key.encode(), nc[0], ns, broker.port)},
                       keep_alive=True)

        def _command(self):
            if self.headers.get_all('Origin') is not None:
                raise RequestError(403, 'bad_origin')
            if self.command != 'POST':
                raise RequestError(404, 'not_found')
            challenge, self.command_challenge = self.command_challenge, None   # single use
            values = self.headers.get_all('Authorization')
            parsed = proto3.parse_command_authorization(values[0]) if values and len(values) == 1 else None
            if not parsed or challenge is None or time.monotonic() > challenge[4]:
                raise RequestError(401, 'unauthorized')
            kid, nc, ns, mac = parsed
            ckid, key, cnc, cns, _ = challenge
            if not (proto3.equal(kid, ckid) and proto3.equal(nc, cnc) and proto3.equal(ns, cns)):
                raise RequestError(401, 'unauthorized')
            current = broker.command_key(kid)
            if not current or not hmac.compare_digest(current.encode(), key.encode()):
                raise RequestError(401, 'unauthorized')   # the profile detached or its key rotated
            raw = self._raw_body()
            if not proto3.equal(mac, proto3.cmd_request_mac(key.encode(), nc, ns, broker.port, raw)):
                raise RequestError(401, 'unauthorized')
            self.signer = lambda status, body: proto3.cmd_response_proof(key.encode(), nc, status, body)
            body = self._parse(raw)
            # ``profile`` comes from the key (kid -> key -> profile), never from the body.
            if not {'tool', 'args', 'session'} <= set(body) <= {'tool', 'args', 'timeoutMs', 'caller', 'target', 'session',
                                                             'client', 'connectWaitMs'}:
                raise RequestError(400, 'invalid_args')
            wait = body.get('connectWaitMs', 0)
            if isinstance(wait, bool) or not isinstance(wait, int) or not 0 <= wait <= MAX_CONNECT_WAIT_MS:
                raise RequestError(400, 'invalid_args')
            caller, target, session = body.get('caller', 'unknown'), body.get('target'), body.get('session')
            client = body.get('client', 'agent')
            if (caller not in CALLERS or (target is not None and not valid_label(target))
                    or not isinstance(session, str) or not SESSION_RE.fullmatch(session)
                    or client not in CLIENTS or (client == 'script' and caller != 'cron')):
                raise RequestError(400, 'invalid_args')
            if body['tool'] == READY_TOOL:
                from .cron_support import normalize_origins
                args = body['args']
                try:
                    if not isinstance(args, dict) or not set(args) <= {'origins'}:
                        raise ValueError()
                    origins = normalize_origins(args.get('origins'))
                except ValueError:
                    raise RequestError(400, 'invalid_args') from None
                self._json(200, broker.readiness(kid, target=target, client=client, origins=origins, wait_ms=wait))
                return
            self._json(200, broker.command(body['tool'], body['args'], body.get('timeoutMs', 90000),
                                           profile=kid, caller=caller, target=target, session=session, client=client,
                                           connect_wait_ms=wait))

        # -- extension endpoints ----------------------------------------------------------------
        def _pair(self, extension_id):
            # R3 B2: the origin allowlist (checked by the caller) and the body's size and shape come first;
            # a request failing them never takes a rate-limit token (and costs no PBKDF2 work: its shape is
            # public, so answering it at once tells nothing about any code).
            body = self._parse(self._raw_body(PRE_AUTH_BODY))
            chrome_profile = body.get('chromeProfile')
            # R2 P1: no codeId; a body naming one (round-1 panel) is malformed.
            if not (body.get('extensionId') == extension_id
                    and {'extensionId', 'nc', 'mac'} <= set(body) <= {'extensionId', 'nc', 'mac', 'label', 'chromeProfile'}
                    and proto3.valid_nonce(body['nc'])
                    and isinstance(body['mac'], str) and proto3.HEX64_RE.fullmatch(body['mac'])
                    and (body.get('label') is None or valid_label(body['label']))
                    and (chrome_profile is None or valid_chrome_profile(chrome_profile))):
                raise RequestError(401, 'pair_failed')
            # R2 P3: limited by time per allowed origin before any key is derived.
            if not broker.pair_attempt(extension_id):
                raise RequestError(429, 'rate_limited')
            try:
                # R4 K2: protocol 3.3, the MAC binds this broker's port, the label and the Chrome profile; the
                # proof binds the answered profile and label; each nc is seen once per code; no token.
                result = broker.store.pair(extension_id, body['nc'], body['mac'], body.get('label'), chrome_profile,
                                           port=broker.port)
            except PairProtocolOutdated:
                raise RequestError(426, 'update_extension') from None   # a 3.1/3.2 panel: no pairing stored
            if not result:
                raise RequestError(401, 'pair_failed')
            broker.disconnect(result['label'])  # a replaced pairing's socket must re-authenticate
            self._json(200, result)

        def _socket(self, extension_id):
            if (self.command != 'GET' or self.headers.get('Upgrade', '').lower() != 'websocket'
                    or 'upgrade' not in [x.strip().lower() for x in self.headers.get('Connection', '').split(',')]
                    or self.headers.get_all('Sec-WebSocket-Version') != ['13']
                    or len(self.headers.get_all('Sec-WebSocket-Key') or []) != 1):
                raise RequestError(400, 'invalid_upgrade')
            try:
                key = accept_key(self.headers.get('Sec-WebSocket-Key'))
            except WebSocketError:
                raise RequestError(400, 'invalid_upgrade') from None
            # A7: at most 4 sockets may be unauthenticated at once, plus one reserved slot (T3) whose
            # hello must name a known pairing of this extension within a second.
            if broker._preauth.acquire(blocking=False):
                held = {'preauth': broker._preauth, 'authenticated': False}
            elif broker._preauth_reserved.acquire(blocking=False):
                held = {'preauth': broker._preauth_reserved, 'authenticated': False}
            else:
                raise RequestError(503, 'busy')
            reserved = held['preauth'] is broker._preauth_reserved

            def admit():
                held['preauth'].release()
                held['preauth'] = None
                if not broker._authenticated.acquire(blocking=False):
                    return False
                held['authenticated'] = True
                self.server.detach_slot(self.request)   # off the general (unauthenticated) pool
                return True
            try:
                self.send_response(101)
                self.send_header('Upgrade', 'websocket')
                self.send_header('Connection', 'Upgrade')
                self.send_header('Sec-WebSocket-Accept', key)
                self.end_headers()
                self.wfile.flush()
                self.close_connection = True
                # Bounded blocking writes; receive() enforces absolute read deadlines.
                self.connection.settimeout(5)
                ws = WebSocket(self.connection)
                ws.budget = PREAUTH_BYTES
                broker.extension(ws, extension_id, admit, reserved)
            finally:
                if held['preauth'] is not None:
                    held['preauth'].release()
                if held['authenticated']:
                    broker._authenticated.release()

        def _panel(self, path, query, extension_id):
            entry, body = self._panel_auth(path, query, extension_id)
            if self.command == 'GET' and path == '/v1/status':
                chat = broker.chat(entry['profile'])
                reason = (chat.unavailable_reason() if chat
                          else 'The Hermes profile that paired this Chrome is not loaded in the gateway.')
                # T4: only the calling pairing's own label and links; other pairings are never listed.
                mine = broker.pairing_state(entry['label'])
                self._json(200, {'plugin': VERSION, 'protocol': PROTOCOL, 'profile': entry['profile'],
                                 'label': entry['label'], 'links': sorted(entry['links']),
                                 'extensionConnected': mine['connected'],
                                 'pairings': [{'label': entry['label'], 'connected': mine['connected']}],
                                 'chat': {'available': reason is None, 'reason': reason}})
            elif self.command == 'POST' and path == '/v1/chat':
                # T2: the body is the AES-256-GCM wire body; plaintext is refused before anything else.
                k, n, ts = self.auth
                plain = proto3.chat_decrypt(k, ts, n, body)
                if plain is None:
                    raise RequestError(400, 'bad_ciphertext' if _wire_shaped(body) else 'encryption_required')
                chat = broker.chat(entry['profile'])
                if chat is None:
                    raise ChatError(503, 'The Hermes profile that paired this Chrome is not loaded in the gateway.')
                value = self._parse(plain)
                if not broker._authenticated.acquire(blocking=False):
                    raise RequestError(503, 'busy')
                label = entry['label']

                def emit(event, item):
                    if event == 'meta':  # tools of this conversation use this pairing's Chrome
                        broker.note_conversation(item.get('conversationId'), label)
                        item = dict(item, proof=proto3.sse_proof(k, n))   # A3: the stream's proof
                    self._emit(event, item)
                try:
                    self.server.detach_slot(self.request)   # chat streams have their own pool
                    chat.stream(value, emit)
                finally:
                    broker._authenticated.release()
            elif self.command == 'POST' and path == '/v1/chat/stop':
                value = self._parse(body)
                conversation = value.get('conversationId')
                if set(value) != {'conversationId'} or not isinstance(conversation, str):
                    raise RequestError(400, 'invalid_args')
                chat = broker.chat(entry['profile'])
                self._json(200, {'ok': True, 'stopped': bool(chat and chat.stop_conversation(conversation))})
            else:
                raise RequestError(404, 'not_found')

        def _run(self):
            self.cors = None
            self.streaming = False
            self.signer = None
            self.auth = None
            try:
                self._host()
                if broker._closed:
                    raise RequestError(503, 'unavailable')
                url = urlsplit(self.path)
                path, query = url.path, url.query
                if path == CHALLENGE_PATH:
                    self._command_challenge(query)
                    return
                if path == '/v1/command':
                    self._command()
                    return
                if path == '/v1/pair':
                    extension_id = self._origin(pair=True)
                elif path == '/v1/extension/socket':
                    extension_id = self._origin()
                else:
                    extension_id = self._origin(optional=self.command == 'GET' and path == '/v1/status')
                if self.command == 'OPTIONS':
                    self._headers(204, 'application/json', 0)
                    return
                if path == '/v1/pair':
                    if self.command != 'POST':
                        raise RequestError(404, 'not_found')
                    self._pair(extension_id)
                elif path == '/v1/extension/socket':
                    self._socket(extension_id)
                else:
                    self._panel(path, query, extension_id)
            except RequestError as exc:
                if self.streaming:
                    self._emit('error', {'code': exc.code, 'message': 'Sidecar could not complete this request.'})
                else:
                    self._json(exc.status, {'error': {'code': exc.code}})
            except StateNotPrivate:
                if self.streaming:
                    self._emit('error', {'code': 'state_not_private', 'message': 'Sidecar state files are not private.'})
                else:
                    self._json(503, {'error': {'code': 'state_not_private'}})
            except ChatError as exc:
                if self.streaming:
                    self._emit('error', {'code': 'chat_failed', 'message': str(exc)})
                else:
                    self._json(exc.status, {'error': {'code': 'chat_failed', 'message': str(exc)}})
            except (OSError, WebSocketError):
                self.close_connection = True
            except Exception:
                if self.streaming:
                    self._emit('error', {'code': 'internal', 'message': 'Sidecar could not complete this request.'})
                else:
                    self._json(500, {'error': {'code': 'internal'}})
            finally:
                if self.close_connection is False and self.command_challenge is None:
                    self.close_connection = True   # only a fresh command challenge keeps a connection open

        do_GET = do_POST = do_OPTIONS = do_HEAD = do_DELETE = do_PUT = do_PATCH = _run

    return Handler
