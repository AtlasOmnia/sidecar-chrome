// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
// 0.4.6: the exact fix for each refusal, as a stable fixId plus one sentence naming the panel location or command.
// The plugin keeps the same table (plugins/atlas-sidecar-chrome/refusal_fixes.py; a test keeps them identical) and adds
// `error.fix` to what the model sees; the panel's decision log shows the same sentence. Sentences name only the profile
// and the site origin, never page content, file names or paths. Codes stay unchanged.
const SETTINGS = 'Sidecar settings > Hermes profiles and cron jobs'
const OPTIONS = `${SETTINGS} > {profile} > {site} > Lane and mail options`

export const FIXES = Object.freeze({
  add_site_grant: `Nobody is available to approve this: add {site} for {profile} under 'Sites that run without asking' in ${SETTINGS}, or run the action from an attended chat.`,
  allow_unattended_uploads: `No one is available to approve this upload: turn on 'Allow unattended uploads' for {profile} in ${SETTINGS}.`,
  allow_my_tabs: `Cron jobs use your own tabs and downloads only when 'May use my tabs' is on for {profile} in ${SETTINGS}; otherwise run this from an attended chat.`,
  open_agent_tab: `Open the page in a new agent tab (chrome_navigate with a url and no tabId); to let unattended runs use your own tabs, turn on 'May use my tabs' for {profile} in ${SETTINGS}.`,
  run_attended: 'Run this from an attended chat; unattended runs cannot do it.',
  allow_model_endpoint: `Ask the person to check, in /sidecar-chrome doctor or the Sidecar panel, that each refused route's host is where mail and page content from {site} may go; only then can they allow that endpoint in ${OPTIONS} (a host outside this computer needs a second confirmation). A route without an endpoint (an alias, a disabled or conflicting provider entry, automatic selection) is fixed in this profile's config.yaml as doctor says; any route can also be pointed at an allowed endpoint there.`,
  pin_model_route: "Fix each listed route in this profile's config.yaml so Sidecar can tell where it goes: provider: custom with a base_url, provider: custom:<name> with one providers: entry, or a built-in provider under its canonical name (for example openai-codex or anthropic) whose endpoint the site grant lists. Aliases, automatic provider selection, provider: main without a named main provider, disabled or conflicting provider entries, and providers whose endpoint depends on the account are refused. /sidecar-chrome doctor lists each route and its fix.",
  use_mail_tools: `Use the chrome_mail_* tools here, or set the lane to Full in ${OPTIONS}.`,
  sign_in_expected_account: `Sign in to the expected account in that Chrome, or change 'Expected account' in ${OPTIONS}.`,
  check_account: `Call chrome_mail_ready first; if the account stays unknown, check 'Expected account' in ${OPTIONS}.`,
  allow_scripts: `Turn on 'Scripts may use this Chrome' for {profile} in ${SETTINGS}.`,
  approve_upload_dir: "Use a file inside a folder listed in this profile's upload_dirs plugin setting; /sidecar-chrome doctor lists the approved folders.",
  add_mail_site_grant: `Add the mail site (for example https://outlook.cloud.microsoft) for {profile} under 'Sites that run without asking' in ${SETTINGS}.`,
  link_profile: "Run /sidecar-chrome link <label> from {profile}, then click Allow in that Chrome's Sidecar panel.",
  connect_chrome: 'Open Chrome and its Sidecar side panel until it shows Connected (pair first with /sidecar-chrome pair); /sidecar-chrome status shows the pairing.',
  start_gateway: 'Start the Hermes gateway (hermes gateway run) with the atlas-sidecar-chrome plugin enabled; /sidecar-chrome doctor shows where the broker runs.',
  choose_chrome_target: 'Set the plugin setting chrome_target (or pass target) to one label from /sidecar-chrome status.',
  resume: "Click Resume in the Sidecar panel's Browser safety menu.",
  fresh_agent_tab: 'Open a fresh agent tab (chrome_navigate with a url and no tabId) and continue there.',
  close_agent_tabs: "Close tabs in {profile}'s Sidecar agent window or tab group, then try again.",
  update_extension: 'Update the Sidecar for Chrome extension; this page or tool needs a newer version.',
  open_mail_tab: 'Call chrome_mail_open_tab {} and then chrome_mail_ready {}.'
})

// Refusal codes (broker codes) and their default fix.
export const CODE_FIXES = Object.freeze({
  needs_approval: 'add_site_grant',
  user_window_close: 'run_attended',
  model_not_allowed: 'allow_model_endpoint',
  lane_refused: 'use_mail_tools',
  account_mismatch: 'sign_in_expected_account',
  account_unknown: 'check_account',
  scripts_disabled: 'allow_scripts',
  outside_workspace: 'open_agent_tab',
  file_not_allowed: 'approve_upload_dir',
  mail_site_not_granted: 'add_mail_site_grant',
  not_linked: 'link_profile',
  not_connected: 'connect_chrome',
  replaced: 'connect_chrome',
  not_running: 'start_gateway',
  no_target: 'choose_chrome_target',
  unknown_target: 'choose_chrome_target',
  paused: 'resume',
  user_used_tab: 'fresh_agent_tab',
  tab_unverifiable: 'fresh_agent_tab',
  agent_tabs_full: 'close_agent_tabs',
  workspace_full: 'close_agent_tabs',
  cap_reached_user_used_tabs: 'close_agent_tabs',
  adapter_version_unknown: 'update_extension',
  mail_not_supported: 'update_extension',
  adapter_not_available: 'open_mail_tab'
})
// A more specific fix the worker may choose for a code.
export const ALT_FIXES = Object.freeze({
  needs_approval: Object.freeze(['allow_unattended_uploads', 'allow_my_tabs', 'run_attended']),
  model_not_allowed: Object.freeze(['pin_model_route'])
})

const PROFILE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
const ORIGIN = /^https?:\/\/(?:\*\.)?[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?$/
export const isFixId = value => typeof value === 'string' && Object.hasOwn(FIXES, value)

// The fixId for a broker code: the requested one when allowed for that code, else the default (null: not a refusal).
export function fixIdFor(code, requested) {
  const fallback = Object.hasOwn(CODE_FIXES, code) ? CODE_FIXES[code] : null
  if (!fallback) return null
  return typeof requested === 'string' && (requested === fallback || (ALT_FIXES[code] || []).includes(requested)) ? requested : fallback
}

// The sentence of a fixId with only a valid profile name and site origin filled in.
export function fixText(fixId, { profile, site } = {}) {
  if (!isFixId(fixId)) return null
  const name = typeof profile === 'string' && PROFILE.test(profile) ? profile : 'this Hermes profile'
  const where = typeof site === 'string' && ORIGIN.test(site) ? site : 'the site'
  return FIXES[fixId].replaceAll('{profile}', name).replaceAll('{site}', where)
}
