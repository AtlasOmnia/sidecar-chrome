# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""0.3.0 cron reliability: argument hints, retry/remediation metadata, readiness verdicts, cron guidance
and the cron checks of ``/sidecar-chrome doctor``.

Nothing here reads page content or widens what a caller may do. Argument hints are computed from the tool
schema and the call's own argument NAMES (never values sent anywhere); the only automatic fixes are
spelling aliases with exactly the same meaning (``tab_id`` -> ``tabId``, ``"42"`` -> ``42`` for a numeric
field). Anything that would change what a call does (``index``/``exact``/``button`` on ``chrome_click``)
is refused with a hint instead, and nothing is sent to Chrome.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

TOOLSET = 'sidecar-chrome'
READY_TOOL = 'chrome_ready'

# -- retry semantics (failure codes -> retryable, wait, remediation) ------------------------------------
# retryable: repeating the SAME call later can succeed without the user doing anything, and the failed call
# had no effect on any page. retryAfterMs: a sensible wait before that repeat. Everything else is not
# retryable and says what fixes it. action_delivered: never retry (the action may already have happened).
RETRY = {
    'not_connected': (True, 15000),
    'not_running': (True, 30000),
    'replaced': (True, 2000),
    'busy': (True, 5000),
    'window_settling': (True, 3000),
    'not_dispatched': (True, 2000),
    'target_not_found': (True, 2000),
    'account_unknown': (True, 5000),   # 0.4.0: the page may still be loading its account control
    'mail_list_not_ready': (True, 5000),   # 0.4.2: a background tab's virtualised list has not drawn its rows yet
}
REMEDIATION = {
    'not_connected': ("Sidecar waited for Chrome and it did not connect. Make sure Chrome is running with the Sidecar for "
                      "Chrome extension installed and enabled (chrome://extensions); it reconnects by itself within about "
                      "30 seconds. Call chrome_ready for the exact cause."),
    'not_running': ("The Hermes gateway (which hosts the Sidecar broker) is not running or is restarting. Start it with "
                    "`hermes gateway run` (or your gateway service) with the atlas-sidecar-chrome plugin enabled."),
    'replaced': 'Another Chrome connection took over. Check the page, then repeat the call once.',
    'busy': 'Too many Chrome actions are queued. Wait a few seconds and repeat once.',
    'window_settling': 'A tab is still closing or activating. Wait a few seconds and repeat once.',
    'not_dispatched': 'Nothing was closed. Repeat the close once after a short wait.',
    'target_not_found': ('Nothing was clicked or typed. The page may still be rendering: wait, re-read it '
                         '(chrome_find_element or a snapshot) and use a target you observed.'),
    'timeout': ('Chrome did not answer in time. Reads may be repeated; for clicks, typing and navigation inspect the page '
                'first, because the action may have happened.'),
    'action_delivered': 'Never retry automatically: inspect the page to see whether the action happened.',
    'target_changed': 'Re-read the page before any new action; earlier steps may already have happened.',
    'tab_unverifiable': ("This tab's history cannot be verified (Sidecar was updated, reloaded or restarted since it opened). "
                         'Ignore it: open a fresh agent tab with chrome_navigate {url} (no tabId) or chrome_tabs_create '
                         '{url, active:false} and continue there. Never reuse the old tab id.'),
    'user_used_tab': ('The person has used this tab, so unattended runs may not touch it. Open a fresh agent tab with '
                      'chrome_navigate {url} (no tabId) and continue there.'),
    'outside_workspace': ("That tab is not one of this profile's agent tabs. Open the page in a new agent tab with "
                          'chrome_navigate {url} (no tabId) or chrome_tabs_create {url, active:false}.'),
    'needs_approval': ("Unattended runs need a site grant: in the Chrome Sidecar panel open Settings, find this Hermes "
                       "profile's card and add the site under 'Sites that run without asking'. Then run the job again."),
    'paused': 'The person paused Sidecar: they must press Resume in the Chrome Sidecar panel.',
    'scripts_disabled': ("Turn on 'Scripts may use this Chrome' for this Hermes profile in the Chrome Sidecar panel "
                         '(Settings, profile card).'),
    'not_linked': ('Link this Hermes profile to the paired Chrome: run /sidecar-chrome link <label> from a chat of this '
                   'profile and click Allow in that Chrome\'s Sidecar panel (or pair it with /sidecar-chrome pair).'),
    'no_target': 'Several Chromes are linked: set the plugin setting chrome_target (or pass target) to one label.',
    'unknown_target': 'Use a label shown by /sidecar-chrome status.',
    'agent_tabs_full': ("This profile's agent workspace holds too many tabs. Close the old tabs in the "
                        "'Sidecar · <profile>' window (or tab group) and run the job again."),
    'workspace_full': ("Close a tab in this profile's 'Sidecar · <profile>' workspace, then run the job again."),
    'cap_reached_user_used_tabs': ("The workspace is full of tabs the person used or that cannot be verified. Close "
                                   "some tabs in the 'Sidecar · <profile>' window, then run the job again."),
    'invalid_args': 'Fix the arguments as the message says (tool_describe shows the schema); nothing was sent to Chrome.',
    'denied': 'The action was refused or its approval timed out. Do not repeat it unattended.',
    'not_enabled': 'This action is not available in the installed Sidecar version.',
    'tab_restricted': 'Chrome does not allow extensions on this page (chrome://, the Web Store, PDF viewer). Use a normal web page.',
    'no_tab': 'The tab no longer exists. List the agent tabs with chrome_tabs_list, or open a new one.',
    'failed': 'The action failed. Re-read the page and decide whether to try a different approach.',
    'forbidden': 'Only the Sidecar panel can do that.',
    'user_window_close': 'Cron cannot close a user window.',
    'close_not_completed': 'The page asked to stay open. Check the tab before trying again.',
    'target_not_usable': ('Pick a visible, enabled element (chrome_find_element; its rect has a size), or open a link with '
                          'chrome_navigate {url: href}.'),
    'target_ambiguous': 'Target one field directly by nodeId (from chrome_find_element) or selector.',
    'target_not_editable': 'Target a usable text field (chrome_find_element role:textbox), not a node inside it.',
    'editor_rejected_text': 'Read the field back before typing again; do not retry blindly.',
    'file_not_allowed': "Use a file inside this profile's upload_dirs folders (see /sidecar-chrome doctor).",
    'state_unavailable': 'Run `hermes -p <profile> sidecar-chrome doctor` (or /sidecar-chrome doctor) and fix what it reports.',
    # 0.4.0 Mail Lane.
    'lane_refused': ('Use the chrome_mail_* tools on this site (list, search, open, draft_new, draft_reply, draft_update, '
                     'draft_save, draft_readback). Do not try other generic tools to get around it.'),
    'account_mismatch': 'Stop: the mail page is signed in to another account. Tell the person; do not retry.',
    'account_unknown': ('Call chrome_mail_ready (it opens the page\'s account menu once to check the account); if it still '
                        'says account_unknown after a few seconds, tell the person.'),
    'model_not_allowed': ("Stop: this profile's model routes are not all on the site grant's allowed endpoints. The person "
                          "must fix the named route in config.yaml or the grant in the Sidecar panel."),
    'adapter_version_unknown': 'Stop and tell the person: the mail page changed and the Sidecar mail adapter needs an update.',
    'adapter_not_available': 'Call chrome_mail_open_tab {} (no arguments), then chrome_mail_ready {}.',
    'mail_item_not_found': 'List or search again (chrome_mail_list / chrome_mail_search) and use an id from that answer.',
    'mail_folder_not_found': 'Use a folder name shown in the folder pane (for example inbox, drafts, sentitems).',
    'draft_not_found': 'Start the draft again with chrome_mail_draft_new or chrome_mail_draft_reply.',
    'mail_op_failed': 'Call chrome_mail_ready, then repeat the step once; if it fails again, tell the person.',
    'mail_not_supported': ('The person must update the Sidecar for Chrome extension (0.4.0 or later; 0.4.2 or later for '
                           'chrome_mail_open_tab and chrome_mail_close_tab).'),
    'mail_list_not_ready': ('Wait about 5 seconds and call the same tool again (up to 3 times). It is not an empty mailbox: never '
                            'report "no mail" for this error. If it stays, tell the person the mail page is not drawing its list.'),
    'mail_site_not_granted': ('Stop and tell the person: add the mail site to this profile\'s granted sites in the Chrome Sidecar '
                              'panel. Do not try other tools to open it.'),
}


DRAFT_LEFT_BEHIND = ('Do not repeat the step: a draft is already in Drafts. Fix that draft with chrome_mail_draft_update '
                     '{draftId} (or check it with chrome_mail_draft_readback); without a draftId, tell the person to check Drafts.')
UNATTENDED_UPLOAD_REMEDIATION = ("Stop and tell the person: no one can approve this upload while the job runs unattended. They must "
                                 "turn on 'Allow unattended uploads' for this profile in the Chrome Sidecar panel (Settings > Hermes "
                                 'profiles and cron jobs); do not retry until they do.')


def annotate(value):
    """Add ``retryable``, ``retryAfterMs`` (when retryable), ``remediation`` and, for action_delivered,
    ``neverRetry`` to a failure value in place; returns it. Success values are untouched."""
    if not isinstance(value, dict) or value.get('ok') is not False or not isinstance(value.get('error'), dict):
        return value
    error = value['error']
    code = error.get('code')
    retryable, wait = RETRY.get(code, (False, None))
    error['retryable'] = retryable
    if retryable:
        error['retryAfterMs'] = wait
    if error.get('draftLeftBehind') is True:
        # 0.4.1: repeating the step would leave a second draft; never retry it automatically.
        error['retryable'] = False
        error.pop('retryAfterMs', None)
        error.setdefault('remediation', DRAFT_LEFT_BEHIND)
    if code == 'needs_approval' and isinstance(error.get('fix'), dict) and error['fix'].get('fixId') == 'allow_unattended_uploads':
        # 0.4.6: a site grant would not help an unattended upload; only the person's switch does.
        error.setdefault('remediation', UNATTENDED_UPLOAD_REMEDIATION)
    error.setdefault('remediation', REMEDIATION.get(code, REMEDIATION['failed']))
    if code == 'action_delivered':
        error['neverRetry'] = True
    return value


# -- argument hints -------------------------------------------------------------------------------------
_CAMEL = re.compile(r'_([a-z])')
_DIGITS = re.compile(r'^(0|[1-9][0-9]{0,15})$')
FIND_FIRST = ('chrome_find_element {tabId, selector | role+name | text, index} returns element.nodeId; then pass '
              'that nodeId to this tool')
# Argument names models often send that are NOT parameters of a tool, with what to do instead.
WRONG_ARGS = {
    'chrome.click': {
        'index': 'chrome_click has no index: ' + FIND_FIRST + ' (or use chrome_click_by_text, which takes index).',
        'exact': 'chrome_click has no exact: ' + FIND_FIRST + ' (or use chrome_click_by_text, which takes exact).',
        'button': "chrome_click has no button option (Sidecar always left-clicks once); remove 'button'.",
        'clickCount': "chrome_click clicks once; for a double click use chrome_click_at {x, y, clickCount:2}.",
        'url': 'chrome_click does not open URLs: use chrome_navigate {tabId, url}.',
    },
    'chrome.clickByText': {
        'button': "chrome_click_by_text has no button option (Sidecar always left-clicks once); remove 'button'.",
    },
}
GENERIC_WRONG = {
    'id': "use 'nodeId' (from chrome_find_element) or 'tabId', not 'id'",
    'element': "use 'nodeId' (from chrome_find_element) or 'selector'",
    'elementId': "use 'nodeId' (from chrome_find_element)",
    'ref': "use 'nodeId' (from chrome_find_element)",
    'query': "use 'text' (visible text), 'name' (accessible name) or 'selector'",
    'value': "use 'text' for the text to type",
    'content': "use 'text' for the text to type",
    'tab': "use 'tabId' (a number from chrome_tabs_list or chrome_tabs_create)",
    'css': "use 'selector'",
    'xpath': "XPath is not supported: use a CSS 'selector', or role+name",
    'ariaLabel': "use 'name' (the accessible name, e.g. a button's aria-label)",
    'aria_label': "use 'name' (the accessible name, e.g. a button's aria-label)",
    'approved': 'approval flags are not supported: grants and approvals live in the Chrome Sidecar panel',
    'approval': 'approval flags are not supported: grants and approvals live in the Chrome Sidecar panel',
}


def _props(parameters):
    return parameters.get('properties', {}) if isinstance(parameters, dict) else {}


def fix_aliases(parameters, args):
    """Safe spelling fixes only: snake_case keys whose camelCase form is a parameter (and is not also given),
    and digit strings for numeric parameters. Returns ``(args, fixes)``; ``fixes`` lists what changed."""
    props, out, fixes = _props(parameters), {}, []
    for key, value in args.items():
        camel = _CAMEL.sub(lambda m: m.group(1).upper(), key) if isinstance(key, str) else key
        if key not in props and camel in props and camel not in args:
            fixes.append(f'{key} -> {camel}')
            key = camel
        spec = props.get(key) if isinstance(key, str) else None
        kinds = spec.get('type') if isinstance(spec, dict) else None
        kinds = kinds if isinstance(kinds, list) else [kinds]
        if (isinstance(value, str) and _DIGITS.fullmatch(value) and ('integer' in kinds or 'number' in kinds)
                and 'string' not in kinds):
            fixes.append(f'{key}: "{value}" -> {int(value)}')
            value = int(value)
        out[key] = value
    return out, fixes


def explain(tool, parameters, args):
    """A one-line reason why ``args`` do not fit ``tool``'s schema (names only, never values)."""
    name = tool['name'] if isinstance(tool, dict) else str(tool)
    canonical = tool.get('canonical') if isinstance(tool, dict) else None
    props = _props(parameters)
    if not isinstance(args, dict):
        return f'{name} takes a JSON object of arguments.'
    parts = []
    strict = isinstance(parameters, dict) and parameters.get('additionalProperties') is False
    unknown = [k for k in args if k not in props] if strict else []
    for key in unknown:
        hint = (WRONG_ARGS.get(canonical or '', {}).get(key) or GENERIC_WRONG.get(key)
                or f"'{key}' is not a parameter of {name}")
        parts.append(hint)
    missing = [k for k in parameters.get('required', []) if k not in args] if isinstance(parameters, dict) else []
    if missing:
        parts.append('missing required ' + ', '.join(missing))
    for key, value in args.items():
        spec = props.get(key)
        if isinstance(spec, dict) and key not in unknown:
            kinds = spec.get('type')
            kinds = kinds if isinstance(kinds, list) else [kinds]
            if 'integer' in kinds and (isinstance(value, bool) or not isinstance(value, int)) and 'string' not in kinds:
                parts.append(f'{key} must be an integer')
            elif 'number' in kinds and (isinstance(value, bool) or not isinstance(value, (int, float))) and 'string' not in kinds:
                parts.append(f'{key} must be a number')
            elif kinds == ['string'] and not isinstance(value, str):
                parts.append(f'{key} must be a string')
            elif kinds == ['boolean'] and not isinstance(value, bool):
                parts.append(f'{key} must be true or false')
    if not parts:
        parts.append('check value types and limits (tool_describe ' + name + ' shows the schema)')
    valid = ', '.join(sorted(props))
    return f'Invalid arguments for {name}: ' + '; '.join(parts) + f'. Valid parameters: {valid}. Nothing was sent to Chrome.'


def invalid_args(tool, parameters, args):
    value = {'ok': False, 'error': {'code': 'invalid_args', 'message': explain(tool, parameters, args)}}
    return annotate(value)


# -- readiness (chrome_ready) ---------------------------------------------------------------------------
READY_SCHEMA = {
    'name': READY_TOOL,
    'description': (
        'Sidecar for Chrome readiness check: call this FIRST in a cron job or script before any other chrome_* '
        'tool. Returns one verdict for this Hermes profile with an exact fix: ready, broker_not_running, '
        'not_paired, not_linked, extension_not_connected, paused, scripts_disabled, origin_not_granted, '
        'several_chromes. It waits (up to waitSeconds, default 45) for Chrome to connect or wake up, so a '
        'sleeping extension or a gateway restart does not fail the job. Pass origins (the sites the job will '
        "use) to check this profile's cron site grants. Reads no page content. If ready is false, stop the "
        "browser part of the job and report data.fix verbatim."),
    'parameters': {
        'type': 'object', 'additionalProperties': False,
        'properties': {
            'origins': {'type': 'array', 'items': {'type': 'string'},
                        'description': 'Up to 10 site URLs or origins the job will use, e.g. ["https://x.com"].'},
            'waitSeconds': {'type': 'number', 'exclusiveMinimum': -1, 'maximum': 60,
                            'description': 'How long to wait for Chrome to connect (0-60, default 45).'},
            'target': {'type': 'string', 'description': 'Optional label of the paired Chrome (when several are linked).'},
        },
    },
}
VERDICT_FIX = {
    'ready': 'Sidecar for Chrome is ready for this profile.',
    'broker_not_running': ('The Sidecar broker is not running: start the Hermes gateway (`hermes gateway run`, or its '
                           'service) with the atlas-sidecar-chrome plugin enabled for this profile.'),
    'not_paired': ('No Chrome is paired with this Hermes profile: run /sidecar-chrome pair from a chat of this profile and '
                   'enter the code in the Chrome Sidecar panel (or link an already-paired Chrome with /sidecar-chrome '
                   'link <label>).'),
    'not_linked': ('This Hermes profile is not linked to a paired Chrome: run /sidecar-chrome link <label> from a chat of '
                   "this profile and click Allow in that Chrome's Sidecar panel."),
    'several_chromes': 'Several Chromes are linked: set the plugin setting chrome_target (or pass target) to one label.',
    'unknown_target': 'No Chrome linked to this profile has that label (see /sidecar-chrome status).',
    'extension_not_connected': ('Chrome is not connected: open Chrome with the Sidecar for Chrome extension installed and '
                                'enabled (chrome://extensions). It reconnects by itself within about 30 seconds; if it '
                                'does not, open the Sidecar panel once.'),
    'paused': 'Sidecar is paused in Chrome: press Resume in the Sidecar panel.',
    'scripts_disabled': ("Scripts may not use this Chrome: turn on 'Scripts may use this Chrome' for this profile in the "
                         'Sidecar panel (Settings, profile card).'),
    'origin_not_granted': ("These sites are not granted to this profile's cron jobs: {origins}. In the Chrome Sidecar "
                           "panel open Settings, find this profile's card and add each site."),
}
_ORIGIN = re.compile(r'^(https?)://([A-Za-z0-9.-]{1,253}|\[::1\])(?::([0-9]{1,5}))?$')


def normalize_origins(values):
    """URLs or origins -> sorted unique ``scheme://host[:port]`` (lower-case host); ValueError on anything else."""
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > 10:
        raise ValueError()
    out = set()
    for value in values:
        if not isinstance(value, str) or not 0 < len(value) <= 2048:
            raise ValueError()
        match = re.match(r'^(https?)://([^/?#]+)', value.strip(), re.I)
        if not match:
            raise ValueError()
        origin = match.group(1).lower() + '://' + match.group(2).lower()
        if '@' in origin or not _ORIGIN.fullmatch(origin):
            raise ValueError()
        out.add(origin)
    return sorted(out)


def verdict(code, **extra):
    fix = VERDICT_FIX[code]
    if code == 'origin_not_granted':
        fix = fix.format(origins=', '.join(extra.get('missing', [])))
    return {'ok': True, 'data': {'ready': code == 'ready', 'verdict': code, 'fix': fix, **extra}}


# -- cron guidance (pre_llm_call context for cron runs) -------------------------------------------------
CRON_GUIDANCE = (
    '[Sidecar for Chrome — cron guidance from the atlas-sidecar-chrome plugin]\n'
    "Browser work in this job uses this profile's paired Chrome through the native chrome_* tools of the "
    "'sidecar-chrome' toolset (not other browser or MCP tools named like hermes_chrome). If chrome_* tools are not "
    'listed directly, find them with tool_search (query "sidecar chrome"), load schemas with tool_describe and run them '
    'with tool_call. Steps: 1) call chrome_ready {origins:[sites this job uses]} first; if data.ready is false, skip the '
    'browser work and report data.fix verbatim. 2) Open pages with chrome_navigate {url} without tabId (a fresh agent '
    'tab in this profile\'s workspace) or chrome_tabs_create {url, active:false}; reuse a tabId only from this run. '
    '3) Find elements with chrome_find_element (selector | role+name | text, index) and act on the returned nodeId with '
    'chrome_click / chrome_type_into_field; chrome_click takes no index, exact or button. 4) On an error, follow '
    'error.remediation: retry only when error.retryable is true (after error.retryAfterMs); never retry '
    'action_delivered; on tab_unverifiable or user_used_tab open a fresh tab instead of reusing that one. '
    "If no chrome_* tools exist in this session, the job's enabled_toolsets lacks 'sidecar-chrome': report that.")
_BROWSER_WORDS = re.compile(r'\b(?:chrome_[a-z_]+|sidecar|chrome|browser)\b', re.I)


def wants_guidance(user_message):
    return isinstance(user_message, str) and bool(_BROWSER_WORDS.search(user_message))


# -- doctor: cron checks --------------------------------------------------------------------------------
_MENTIONS = re.compile(r'\b(?:chrome_[a-z_]+|sidecar[- ]?chrome|sidecar for chrome)\b', re.I)


def _load_yaml(path):
    try:
        import yaml  # Hermes ships PyYAML
    except ImportError:
        return None
    try:
        with open(path, encoding='utf-8') as handle:
            value = yaml.safe_load(handle)
    except (OSError, ValueError):
        return None
    except Exception:   # noqa: BLE001 - any YAML error: unreadable, reported as such
        return None
    return value if isinstance(value, dict) else None


def _jobs(home):
    path = Path(home) / 'cron' / 'jobs.json'
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    jobs = value.get('jobs') if isinstance(value, dict) else value
    return [j for j in jobs if isinstance(j, dict)] if isinstance(jobs, list) else None


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    return value if isinstance(value, list) else []


def cron_checks(home, plugin_name='atlas-sidecar-chrome'):
    """Read-only cron findings for this profile: ``[(ok, line)]``. Reads config.yaml and cron/jobs.json only."""
    home = Path(home)
    lines = []
    config = _load_yaml(home / 'config.yaml')
    if config is None:
        lines.append((False, 'config.yaml could not be read: cron toolset checks skipped.'))
        config = {}
    plugins = _dict(config.get('plugins'))
    enabled = _list(plugins.get('enabled'))
    disabled = _list(plugins.get('disabled'))
    if plugin_name in disabled or plugin_name not in enabled:
        lines.append((False, f'{plugin_name} is not in plugins.enabled of this profile: no job of this profile can use '
                             f'Sidecar. Fix: hermes -p <profile> plugins enable {plugin_name}'))
    agent = _dict(config.get('agent'))
    off = _list(agent.get('disabled_toolsets'))
    if TOOLSET in off:
        lines.append((False, f"agent.disabled_toolsets lists {TOOLSET}: every session, cron included, loses the chrome_* "
                             'tools. Fix: remove it from agent.disabled_toolsets (hermes tools).'))
    platform = _dict(config.get('platform_toolsets'))
    known = _dict(config.get('known_plugin_toolsets'))
    saved = platform.get('cron')
    if isinstance(saved, list) and TOOLSET not in saved and TOOLSET in _list(known.get('cron')):
        lines.append((False, f'platform_toolsets.cron was saved without {TOOLSET}: cron jobs without their own toolset list '
                             f"get no chrome_* tools. Fix: hermes tools (platform cron) and enable '{TOOLSET}'."))
    else:
        lines.append((True, f'Cron jobs without their own toolset list get {TOOLSET} (plugin toolsets are on by default).'))
    tool_search = (((config.get('tools') or {}) if isinstance(config.get('tools'), dict) else {}).get('tool_search'))
    mode = tool_search.get('enabled', 'auto') if isinstance(tool_search, dict) else ('off' if tool_search is False else 'auto')
    if str(mode).lower() != 'off':
        lines.append((True, 'Tool search is on: agents reach chrome_* through tool_search "sidecar chrome" / tool_describe / '
                            'tool_call (the plugin adds cron guidance that says so).'))
    jobs = _jobs(home)
    if jobs is None:
        lines.append((True, 'No cron jobs file for this profile.'))
        return lines
    missing, script_jobs = [], 0
    for job in jobs:
        prompt = str(job.get('prompt') or '')
        toolsets = job.get('enabled_toolsets')
        name = str(job.get('name') or job.get('id') or '?')[:60]
        if job.get('enabled', True) is False:
            continue
        if job.get('no_agent'):
            script_jobs += 1
            continue
        if _MENTIONS.search(prompt) and isinstance(toolsets, list) and TOOLSET not in toolsets:
            missing.append((str(job.get('id') or '?'), name, toolsets))
    for job_id, name, toolsets in missing:
        listed = ','.join(map(str, toolsets + [TOOLSET]))
        lines.append((False, f'Cron job {job_id} ("{name}") mentions Sidecar/chrome_* tools but its enabled_toolsets '
                             f'{toolsets} omit {TOOLSET}, so it has no chrome_* tools. Fix: in a chat of this profile ask '
                             f'Hermes to update cron job {job_id} with enabled_toolsets [{listed}] (cronjob action=update).'))
    if not missing:
        lines.append((True, 'Every enabled agent cron job that mentions Sidecar can reach the chrome_* tools.'))
    if script_jobs:
        lines.append((True, f"{script_jobs} script-only (no_agent) job(s): they need 'Scripts may use this Chrome' on for "
                            'this profile in the Sidecar panel to call Sidecar.'))
    return lines


def cron_text(lines):
    return '\n'.join(['Cron jobs:'] + [('  PASS ' if ok else '  FAIL ') + line for ok, line in lines])
