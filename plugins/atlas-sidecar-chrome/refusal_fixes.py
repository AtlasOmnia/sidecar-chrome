# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""0.4.6: the exact fix for each refusal, as a stable ``fixId`` plus one sentence naming the panel location or command.

Every refusal a tool returns keeps its ``code`` (unchanged for compatibility) and gains ``error.fix``:
``{"fixId": "<id>", "text": "<sentence>"}``. The extension may choose a more specific fix for a few codes (an unattended
upload with the switch off, a model route without an endpoint); it can only pick an id allowed for that code here.

The sentences name only the calling profile and the target site's origin, both of which the caller already knows. They
never contain page content, file names or paths. The same table lives in ``extension/src/refusal-fixes.mjs`` (the panel's
decision log shows the same sentence); a test keeps the two identical.
"""
from __future__ import annotations

import re

SETTINGS = 'Sidecar settings > Hermes profiles and cron jobs'
OPTIONS = SETTINGS + ' > {profile} > {site} > Lane and mail options'

FIXES = {
    'add_site_grant': ("Nobody is available to approve this: add {site} for {profile} under 'Sites that run without asking' "
                       'in ' + SETTINGS + ', or run the action from an attended chat.'),
    'allow_unattended_uploads': ("No one is available to approve this upload: turn on 'Allow unattended uploads' for {profile} "
                                 'in ' + SETTINGS + '.'),
    'allow_my_tabs': ("Cron jobs use your own tabs and downloads only when 'May use my tabs' is on for {profile} in "
                      + SETTINGS + '; otherwise run this from an attended chat.'),
    'open_agent_tab': ("Open the page in a new agent tab (chrome_navigate with a url and no tabId); to let unattended runs use "
                       "your own tabs, turn on 'May use my tabs' for {profile} in " + SETTINGS + '.'),
    'run_attended': 'Run this from an attended chat; unattended runs cannot do it.',
    'allow_model_endpoint': ("Ask the person to check, in /sidecar-chrome doctor or the Sidecar panel, that each refused route's "
                             'host is where mail and page content from {site} may go; only then can they allow that endpoint '
                             'in ' + OPTIONS + " (a host outside this computer needs a second confirmation). A route "
                             'without an endpoint (an alias, a disabled or conflicting provider entry, automatic selection) '
                             "is fixed in this profile's config.yaml as doctor says; any route can also be pointed at an "
                             'allowed endpoint there.'),
    'pin_model_route': ("Fix each listed route in this profile's config.yaml so Sidecar can tell where it goes: provider: "
                        'custom with a base_url, provider: custom:<name> with one providers: entry, or a built-in provider '
                        'under its canonical name (for example openai-codex or anthropic) whose endpoint the site grant '
                        'lists. Aliases, automatic provider selection, provider: main without a named main provider, '
                        'disabled or conflicting provider entries, and providers whose endpoint depends on the account are '
                        'refused. /sidecar-chrome doctor lists each route and its fix.'),
    'use_mail_tools': ('Use the chrome_mail_* tools here, or set the lane to Full in ' + OPTIONS + '.'),
    'sign_in_expected_account': ("Sign in to the expected account in that Chrome, or change 'Expected account' in " + OPTIONS + '.'),
    'check_account': ("Call chrome_mail_ready first; if the account stays unknown, check 'Expected account' in " + OPTIONS + '.'),
    'allow_scripts': ("Turn on 'Scripts may use this Chrome' for {profile} in " + SETTINGS + '.'),
    'approve_upload_dir': ("Use a file inside a folder listed in this profile's upload_dirs plugin setting; "
                           '/sidecar-chrome doctor lists the approved folders.'),
    'add_mail_site_grant': ("Add the mail site (for example https://outlook.cloud.microsoft) for {profile} under 'Sites that "
                            "run without asking' in " + SETTINGS + '.'),
    'link_profile': "Run /sidecar-chrome link <label> from {profile}, then click Allow in that Chrome's Sidecar panel.",
    'connect_chrome': ('Open Chrome and its Sidecar side panel until it shows Connected (pair first with /sidecar-chrome pair); '
                       '/sidecar-chrome status shows the pairing.'),
    'start_gateway': ('Start the Hermes gateway (hermes gateway run) with the atlas-sidecar-chrome plugin enabled; '
                      '/sidecar-chrome doctor shows where the broker runs.'),
    'choose_chrome_target': 'Set the plugin setting chrome_target (or pass target) to one label from /sidecar-chrome status.',
    'resume': "Click Resume in the Sidecar panel's Browser safety menu.",
    'fresh_agent_tab': 'Open a fresh agent tab (chrome_navigate with a url and no tabId) and continue there.',
    'close_agent_tabs': "Close tabs in {profile}'s Sidecar agent window or tab group, then try again.",
    'update_extension': 'Update the Sidecar for Chrome extension; this page or tool needs a newer version.',
    'open_mail_tab': 'Call chrome_mail_open_tab {} and then chrome_mail_ready {}.',
}

# The refusal codes (a setting, link or state the person controls) and their default fix.
CODE_FIXES = {
    'needs_approval': 'add_site_grant',
    'user_window_close': 'run_attended',
    'model_not_allowed': 'allow_model_endpoint',
    'lane_refused': 'use_mail_tools',
    'account_mismatch': 'sign_in_expected_account',
    'account_unknown': 'check_account',
    'scripts_disabled': 'allow_scripts',
    'outside_workspace': 'open_agent_tab',
    'file_not_allowed': 'approve_upload_dir',
    'mail_site_not_granted': 'add_mail_site_grant',
    'not_linked': 'link_profile',
    'not_connected': 'connect_chrome',
    'replaced': 'connect_chrome',
    'not_running': 'start_gateway',
    'no_target': 'choose_chrome_target',
    'unknown_target': 'choose_chrome_target',
    'paused': 'resume',
    'user_used_tab': 'fresh_agent_tab',
    'tab_unverifiable': 'fresh_agent_tab',
    'agent_tabs_full': 'close_agent_tabs',
    'workspace_full': 'close_agent_tabs',
    'cap_reached_user_used_tabs': 'close_agent_tabs',
    'adapter_version_unknown': 'update_extension',
    'mail_not_supported': 'update_extension',
    'adapter_not_available': 'open_mail_tab',
}
# A more specific fix the extension may choose for a code (anything else falls back to the default).
ALT_FIXES = {
    'needs_approval': ('allow_unattended_uploads', 'allow_my_tabs', 'run_attended'),
    'model_not_allowed': ('pin_model_route',),
}

_PROFILE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
_ORIGIN_RE = re.compile(r'^https?://(?:\*\.)?[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?$')


def fix_id(code, requested=None):
    """The fixId for a refusal code: the requested one when it is allowed for that code, else the default (None if not a
    refusal code)."""
    default = CODE_FIXES.get(code)
    if default is None:
        return None
    if isinstance(requested, str) and (requested == default or requested in ALT_FIXES.get(code, ())):
        return requested
    return default


def text(fix, profile=None, site=None):
    """The sentence of a fixId with only a valid profile name and site origin filled in."""
    template = FIXES[fix]
    name = profile if isinstance(profile, str) and _PROFILE_RE.fullmatch(profile) else 'this Hermes profile'
    where = site if isinstance(site, str) and _ORIGIN_RE.fullmatch(site) else 'the site'
    return template.replace('{profile}', name).replace('{site}', where)


def attach(value, profile=None):
    """Add ``error.fix`` to a refusal in place (idempotent); returns the value. Other values are untouched."""
    if not isinstance(value, dict) or value.get('ok') is not False or not isinstance(value.get('error'), dict):
        return value
    error = value['error']
    previous = error.get('fix')
    requested = previous.get('fixId') if isinstance(previous, dict) else None
    chosen = fix_id(error.get('code'), requested)
    if chosen is None:
        error.pop('fix', None)
        return value
    error['fix'] = {'fixId': chosen, 'text': text(chosen, profile, error.get('origin'))}
    return value
