// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
// Hermes profile links, per-profile site grants, "may use my tabs" and agent tab placement
// (docs/CONTRACT-cron-mode.md sections 2-4). Runs only in the trusted side panel and talks to the
// worker over the same Chrome-authenticated local-control port as approvals; the worker re-checks
// the sender. Every change needs a trusted user event. Remote strings use textContent only.
(() => {
  const $ = id => document.getElementById(id)
  const requests = $('linkRequests'), list = $('linkedProfiles'), empty = $('noLinkedProfiles'), status = $('accessStatus')
  if (!requests || !list) return
  const placementRadios = [...document.querySelectorAll('input[name="agentTabs"]')]
  let port = null, reconnectTimer = null, access = null, available = false, requestSignature = ''
  const cards = new Map()
  let sequence = 0, lastAdd = null, lastOrigin = null

  function say(text, state = '') { status.textContent = text; status.dataset.state = state }
  function send(message) {
    if (!port) { say('Local controls unavailable; nothing changed.', 'error'); return false }
    try { port.postMessage({ type: 'access', ...message }); return true } catch { unavailable(); return false }
  }
  const trusted = handler => event => { if (event.isTrusted) handler(event); else render() }
  // F-19: a script's radio.click()/checkbox.click() produces a TRUSTED change event. A change counts only
  // after a trusted pointer/key press on that control (its label, or a same-group radio for arrow keys)
  // within 2 s, with live user activation.
  let press = { target: null, at: 0 }
  const remember = event => { if (event.isTrusted) press = { target: event.target, at: performance.now() } }
  document.addEventListener('pointerdown', remember, true)
  document.addEventListener('keydown', remember, true)
  function intended(control) {
    if (navigator.userActivation && !navigator.userActivation.isActive) return false
    const target = press.target
    if (!target || performance.now() - press.at > 2000) return false
    if (target === control || control.contains(target)) return true
    if ([...(control.labels || [])].some(label => label === target || label.contains(target))) return true
    return control.type === 'radio' && target.type === 'radio' && target.name === control.name
  }
  const trustedChange = (control, handler) => event => { if (event.isTrusted && intended(control)) handler(event); else render() }

  for (const radio of placementRadios) radio.addEventListener('change', trustedChange(radio, () => send({ action: 'tab-placement', value: radio.value })))

  function makeCard(profile) {
    const n = ++sequence
    const item = document.createElement('li')
    item.className = 'profile-card'
    const head = document.createElement('div')
    head.className = 'profile-head'
    const name = document.createElement('h5')
    name.className = 'profile-name'
    name.id = `profileName${n}`
    name.textContent = profile
    const remove = document.createElement('button')
    remove.type = 'button'
    remove.className = 'secondary-button danger compact'
    remove.textContent = 'Remove'
    remove.setAttribute('aria-label', `Remove link for ${profile}`)
    remove.addEventListener('click', trusted(() => {
      if (!window.confirm(`Remove ${profile}? It loses access to this Chrome and its site grants are deleted.`)) return
      send({ action: 'link-remove', profile })
    }))
    head.append(name, remove)

    const toggleLabel = document.createElement('label')
    toggleLabel.className = 'switch-row'
    const toggle = document.createElement('input')
    toggle.type = 'checkbox'
    toggle.setAttribute('role', 'switch')
    const toggleText = document.createElement('span')
    toggleText.textContent = 'May use my tabs'
    const toggleHint = document.createElement('small')
    toggleHint.textContent = 'Off: its cron jobs see and act only on its own agent tabs.'
    toggleText.append(toggleHint)
    toggleLabel.append(toggle, toggleText)
    toggle.addEventListener('change', trustedChange(toggle, () => send({ action: 'my-tabs', profile, value: toggle.checked })))

    // SECURITY-DECISIONS-R2 G5: every request from this profile follows the cron rules.
    const unattendedLabel = document.createElement('label')
    unattendedLabel.className = 'switch-row unattended-row'
    const unattended = document.createElement('input')
    unattended.type = 'checkbox'
    unattended.setAttribute('role', 'switch')
    const unattendedText = document.createElement('span')
    unattendedText.textContent = 'Unattended only'
    const unattendedHint = document.createElement('small')
    unattendedHint.textContent = 'On: everything it asks for follows the cron rules (granted sites only, never waits for you), even if it says it is a chat.'
    unattendedText.append(unattendedHint)
    unattendedLabel.append(unattended, unattendedText)
    unattended.addEventListener('change', trustedChange(unattended, () => send({ action: 'unattended-only', profile, value: unattended.checked })))

    // 0.2.0 (both default off): the profile's own scripts, and unattended uploads from its approved folders.
    const switchRow = (className, title, hintText, action) => {
      const label = document.createElement('label')
      label.className = `switch-row ${className}`
      const input = document.createElement('input')
      input.type = 'checkbox'
      input.setAttribute('role', 'switch')
      const text = document.createElement('span')
      text.textContent = title
      const hint = document.createElement('small')
      hint.textContent = hintText
      text.append(hint)
      label.append(input, text)
      input.addEventListener('change', trustedChange(input, () => send({ action, profile, value: input.checked })))
      return { label, input }
    }
    const scripts = switchRow('scripts-row', 'Scripts may use this Chrome',
      "On: this profile's own scripts (no AI model) may run browser tools here, always under the cron rules: granted sites and its own agent tabs only, never waiting for you.", 'scripts')
    const uploads = switchRow('uploads-row', 'Allow unattended uploads',
      "On: its cron jobs and scripts may attach files from the folders in its upload_dirs setting to its own agent tabs on granted sites without asking. Off (default): their uploads are refused, since no one is there to approve them.", 'unattended-uploads')
    // R27 (review F2): the switch approves this folder set; /sidecar-chrome doctor shows the same code. A
    // different set (upload_dirs changed) turns the switch off.
    const folderSet = document.createElement('small')
    folderSet.className = 'folder-set'
    uploads.label.querySelector('span')?.append(folderSet)
    // 0.4.6: upload folders and the switch belong together. With folders configured and the switch off, say right here
    // that no one can approve an unattended upload. The panel never turns the switch on itself.
    const uploadsNote = document.createElement('p')
    uploadsNote.className = 'note uploads-coupling'
    uploadsNote.hidden = true

    const grantsTitle = document.createElement('p')
    grantsTitle.className = 'grant-title'
    grantsTitle.id = `grantTitle${n}`
    grantsTitle.textContent = 'Sites that run without asking'
    const grants = document.createElement('ul')
    grants.className = 'grant-list'
    grants.setAttribute('aria-labelledby', grantsTitle.id)
    const none = document.createElement('p')
    none.className = 'note empty-note'
    none.textContent = 'No sites. Risky actions ask (cron jobs fail fast).'

    const form = document.createElement('form')
    form.className = 'grant-form'
    const inputLabel = document.createElement('label')
    inputLabel.className = 'visually-hidden'
    inputLabel.htmlFor = `grantInput${n}`
    inputLabel.textContent = `Add a site for ${profile}`
    const input = document.createElement('input')
    input.id = `grantInput${n}`
    input.placeholder = 'https://*.example.com'
    input.autocomplete = 'off'
    input.spellcheck = false
    input.maxLength = 300
    input.setAttribute('aria-describedby', `grantHint${n} grantError${n}`)
    const add = document.createElement('button')
    add.type = 'submit'
    add.className = 'secondary-button compact'
    add.textContent = 'Add site'
    const hint = document.createElement('p')
    hint.id = `grantHint${n}`
    hint.className = 'field-hint'
    hint.textContent = 'Scheme and host, optional *. for subdomains. No paths.'
    const error = document.createElement('p')
    error.id = `grantError${n}`
    error.className = 'error'
    error.setAttribute('role', 'status')
    // R4 X5: a wildcard over a multi-tenant host (e.g. *.sharepoint.com) is refused once with a warning; only a
    // second, trusted click on this button (for exactly that origin, unchanged since) sends the confirmation.
    const confirm = document.createElement('button')
    confirm.type = 'button'
    confirm.className = 'secondary-button compact grant-confirm'
    confirm.hidden = true
    let confirmOrigin = null
    confirm.addEventListener('click', event => {
      if (!event.isTrusted || !confirmOrigin || input.value.trim() !== confirmOrigin) { render(); return }
      const origin = confirmOrigin
      confirmOrigin = null; confirm.hidden = true
      lastAdd = profile
      if (!send({ action: 'grant-add', profile, origin, confirmMultiTenant: true })) lastAdd = null
    })
    form.append(inputLabel, input, add)
    // requestSubmit() fires a TRUSTED submit event, so also require that the text came from trusted
    // typing/paste (like the composer's reserved commands), that the Add button was the submitter, and a
    // fresh one-shot intent: a trusted Enter in the field or a trusted press on Add, used by one submit.
    let typedValue = null, intentAt = 0
    input.addEventListener('keydown', event => { if (event.isTrusted && event.key === 'Enter') intentAt = performance.now() })
    add.addEventListener('pointerdown', event => { if (event.isTrusted) intentAt = performance.now() })
    add.addEventListener('keydown', event => { if (event.isTrusted && ['Enter', ' '].includes(event.key)) intentAt = performance.now() })
    form.addEventListener('submit', event => {
      event.preventDefault()
      const fresh = intentAt && performance.now() - intentAt <= 2000
      intentAt = 0
      if (!event.isTrusted || event.submitter !== add || typedValue !== input.value || !fresh) return
      const origin = input.value.trim()
      if (!origin) { input.focus(); return }
      lastAdd = profile; lastOrigin = origin
      if (!send({ action: 'grant-add', profile, origin })) lastAdd = null
    })
    input.addEventListener('input', event => { typedValue = event.isTrusted ? input.value : null; input.removeAttribute('aria-invalid'); error.textContent = ''; confirmOrigin = null; confirm.hidden = true })

    item.append(head, toggleLabel, unattendedLabel, scripts.label, uploads.label, uploadsNote, grantsTitle, grants, none, form, error, confirm, hint)
    const card = { item, toggle, unattended, scripts: scripts.input, uploads: uploads.input, folderSet, uploadsNote, grants, none, input, remove, add, error, profile, signature: '', issueViews: new Map(),
      askConfirm(origin) { confirmOrigin = origin; confirm.textContent = `Grant ${origin.replace(/^https?:\/\//, '')} anyway`; confirm.setAttribute('aria-describedby', error.id); confirm.hidden = false },
      clearConfirm() { confirmOrigin = null; confirm.hidden = true } }
    cards.set(profile, card)
    return card
  }

  // 0.4.0 Mail Lane: a grant's lane and mail options. Saved only by a trusted click on Save (after a trusted press on
  // it); the worker validates everything again and revokes pending approvals of the profile on any change.
  function grantOptionsEditor(card, origin, saved = {}) {
    const box = document.createElement('details')
    box.className = 'grant-options'
    const summary = document.createElement('summary')
    const lane = saved.invalid ? 'read (stored options unreadable)' : saved.lane || 'full'
    summary.textContent = `Lane: ${lane}${saved.expectAccount ? ', account checked' : ''}${saved.localModelOnly ? ', local model only' : ''}`
    summary.setAttribute('aria-label', `Lane and mail options for ${origin}: ${summary.textContent}`)
    const field = (labelText, control) => { const label = document.createElement('label'); label.className = 'grant-option'; label.append(labelText, control); return label }
    const select = document.createElement('select')
    for (const [value, text] of [['full', 'Full (every tool, as before)'], ['draft', 'Draft (read, navigate, mail drafts; no clicks or typing)'], ['read', 'Read (read and navigate only)']]) {
      const option = document.createElement('option'); option.value = value; option.textContent = text; option.selected = value === (saved.lane || 'full'); select.append(option)
    }
    const account = document.createElement('input')
    account.type = 'email'; account.autocomplete = 'off'; account.spellcheck = false; account.value = saved.expectAccount || ''; account.placeholder = 'name@example.com'
    const local = document.createElement('input')
    local.type = 'checkbox'; local.checked = saved.localModelOnly === true
    const endpoints = document.createElement('textarea')
    endpoints.rows = 2; endpoints.spellcheck = false; endpoints.value = (saved.allowedModelEndpoints || []).join('\n'); endpoints.placeholder = 'http://127.0.0.1:18080/v1'
    const save = document.createElement('button')
    save.type = 'button'; save.className = 'secondary-button compact grant-options-save'; save.textContent = 'Save options'
    save.setAttribute('aria-label', `Save lane and mail options for ${origin}`)
    save.addEventListener('click', event => {
      if (!event.isTrusted || !intended(save)) { render(); return }
      const list = endpoints.value.split(/\s+/).map(value => value.trim()).filter(Boolean)
      send({ action: 'grant-options', profile: card.profile, origin, options: { lane: select.value, ...(account.value.trim() ? { expectAccount: account.value.trim() } : {}),
        localModelOnly: local.checked, allowedModelEndpoints: list } })
    })
    const note = document.createElement('p')
    note.className = 'hint'
    note.textContent = 'Draft and read lanes turn generic clicks, typing and keys off on this site for this profile; it uses the mail tools instead and never sends. Local model only: page content goes only to a profile whose every model route is one of these exact endpoints.'
    box.append(summary, field('Lane', select), field('Expected account', account), field('Local model only', local), field('Allowed model endpoints (one per line)', endpoints), save, note)
    return box
  }

  // 0.4.6: the model routes a local-model-only refusal named on this site, in their own box under the grant (outside the
  // lane and mail options, which a refusal never rebuilds or opens). 0.4.6 review: each refused endpoint has its own row
  // and button whose text names the exact host and endpoint; buttons are keyed by endpoint, so a button never changes
  // meaning, and presses that start within 500 ms of a list change are ignored. A trusted press and click allows a
  // loopback endpoint; any other host first shows a second confirmation naming it (the worker refuses without it). A
  // route without an endpoint can only be fixed in the profile's config.yaml.
  const ROUTE_REASONS = { auto: 'automatic provider selection, which can fall back to other providers', bare_model: 'a model name without a provider',
    no_provider: 'no provider', unknown_provider: 'a virtual or plugin provider, or a name neither Hermes nor providers: knows', no_url: 'a provider without a base URL',
    invalid_url: 'a base URL that is not plain http(s)', external_memory: 'an external memory provider', unresolved: 'not resolvable',
    routes_unknown: 'the route list is missing or incomplete', conflicting_url: 'a base_url Hermes may or may not use for this provider',
    main_not_pinned: 'provider: main without a named main provider', unsupported: 'a setting Sidecar cannot resolve',
    dynamic_endpoint: 'a provider whose endpoint depends on the account, region or key',
    provider_alias: 'a provider alias; use the canonical provider name',
    conflicting_provider: 'a custom entry that matches a built-in provider name; rename it or use custom:<entry>',
    disabled_provider: 'a providers: entry for this name is disabled',
    vision_fallback: 'a vision route without its own base_url; Hermes can fall back to other vision backends' }
  const LIST_SETTLE_MS = 500
  const reasonText = reason => (Object.hasOwn(ROUTE_REASONS, reason) ? ROUTE_REASONS[reason] : 'not resolvable')
  function issueView(card, origin) {
    let view = card.issueViews.get(origin)
    if (view) return view
    const wrap = document.createElement('div')
    wrap.className = 'model-route-issues'
    wrap.hidden = true
    const title = document.createElement('p')
    title.className = 'hint'
    const list = document.createElement('ul')
    wrap.append(title, list)
    view = { wrap, title, list, rows: new Map(), signature: '' }
    card.issueViews.set(origin, view)
    return view
  }
  // Re-review N7: one page-wide time of the last layout change (any profile's issue list, or a confirmation shown), so a
  // box appearing above a button arms that button's guard too.
  let layoutChangedAt = -Infinity
  const layoutChanged = () => { layoutChangedAt = performance.now() }
  const settled = () => performance.now() - layoutChangedAt >= LIST_SETTLE_MS && press.at - layoutChangedAt >= LIST_SETTLE_MS
  function endpointRow(card, origin, view, endpoint, host, local) {
    const site = origin.replace(/^https?:\/\//, '')
    const row = document.createElement('li')
    row.className = 'model-route-endpoint'
    const text = document.createElement('span')
    const allow = document.createElement('button')
    allow.type = 'button'
    allow.className = 'secondary-button compact model-endpoint-allow'
    allow.dataset.endpoint = endpoint
    allow.textContent = `Allow ${host} (${endpoint}) for ${site}`
    allow.setAttribute('aria-label', `Allow ${endpoint} for ${origin} (${card.profile})`)
    const warning = document.createElement('p')
    warning.className = 'local-warning model-endpoint-warning'
    warning.hidden = true
    const confirm = document.createElement('button')
    confirm.type = 'button'
    confirm.className = 'secondary-button compact model-endpoint-confirm'
    confirm.hidden = true
    confirm.textContent = `Send ${site} content to ${host}`
    confirm.setAttribute('aria-label', `Confirm: send mail and page content from ${origin} to ${host} (${card.profile})`)
    const item = { row, text, warning, confirm, token: null }
    allow.addEventListener('click', event => {
      if (!event.isTrusted || !intended(allow) || !settled()) { render(); return }
      // A remote host: the worker answers with a one-time confirmation token (re-review N8), shown by showConfirm.
      send({ action: 'grant-allow-endpoint', profile: card.profile, origin, endpoint })
    })
    confirm.addEventListener('click', event => {
      if (!event.isTrusted || !intended(confirm) || !settled() || confirm.hidden || !item.token) { render(); return }
      const confirmToken = item.token
      item.token = null; warning.hidden = true; confirm.hidden = true
      layoutChanged()
      send({ action: 'grant-allow-endpoint', profile: card.profile, origin, endpoint, confirmHost: host, confirmToken })
    })
    item.showConfirm = token => {
      item.token = token
      warning.textContent = `Mail and page content from ${site} will be sent to ${host}, which is not this computer. Confirm only if ${host} is where that content may go.`
      warning.hidden = false; confirm.hidden = false
      layoutChanged()   // the confirm button gets its own 500 ms settle after it appears (#6a)
    }
    row.append(text, allow, warning, confirm)
    return item
  }
  function updateIssues(card, origin, list) {
    const view = issueView(card, origin)
    const routes = Array.isArray(list) ? list.slice(0, 32) : []
    // Re-review N7: the refusal time is not part of the signature; a repeated identical refusal only updates the time.
    const at = routes.find(route => Number.isFinite(route?.at))?.at
    view.title.textContent = `Model routes refused at ${Number.isFinite(at) ? new Date(at).toLocaleTimeString() : 'an unknown time'} on this site (page content stayed in Chrome):`
    const signature = JSON.stringify(routes.map(({ at: _at, ...route }) => route))
    if (signature === view.signature) return view
    view.signature = signature
    layoutChanged()
    const groups = new Map(), rows = []
    for (const route of routes) {
      if (typeof route?.endpoint === 'string') {
        if (!groups.has(route.endpoint)) groups.set(route.endpoint, { host: String(route.host || ''), local: route.class === 'local', keys: [] })
        groups.get(route.endpoint).keys.push(String(route.key))
      }
    }
    for (const endpoint of [...view.rows.keys()]) if (!groups.has(endpoint)) view.rows.delete(endpoint)
    for (const route of routes) {
      if (typeof route?.endpoint === 'string') {
        if (rows.some(row => row.dataset?.endpoint === route.endpoint)) continue
        const group = groups.get(route.endpoint)
        let item = view.rows.get(route.endpoint)
        if (!item || item.local !== group.local || item.host !== group.host) {
          item = Object.assign(endpointRow(card, origin, view, route.endpoint, group.host, group.local), { local: group.local, host: group.host })
          view.rows.set(route.endpoint, item)
        }
        item.row.dataset.endpoint = route.endpoint
        item.text.textContent = `${group.keys.join(', ')}: ${group.host} (${route.endpoint}) is not on this list. `
        item.warning.hidden = true; item.confirm.hidden = true; item.token = null
        rows.push(item.row)
      } else {
        const row = document.createElement('li')
        row.textContent = `${route?.key}: no endpoint (${reasonText(route?.reason)}). Set it in this profile's config.yaml; it cannot be allowed here.`
        rows.push(row)
      }
    }
    view.list.replaceChildren(...rows)
    view.wrap.hidden = rows.length === 0
    return view
  }

  function renderGrants(card, entry) {
    // 0.4.6 review: a refusal only updates the issue boxes; the rows and option editors are rebuilt on grant changes.
    const signature = JSON.stringify([entry.grants, entry.grantOptions || {}])
    for (const origin of [...card.issueViews.keys()]) if (!entry.grants.includes(origin)) card.issueViews.delete(origin)
    if (card.signature !== signature) {
      layoutChanged()
      const hadFocus = card.grants.contains(document.activeElement)
      card.grants.replaceChildren(...entry.grants.map(origin => {
        const row = document.createElement('li')
        const text = document.createElement('span')
        text.className = 'grant-origin'
        text.textContent = origin
        const button = document.createElement('button')
        button.type = 'button'
        button.className = 'link-button'
        button.textContent = 'Remove'
        button.setAttribute('aria-label', `Remove ${origin} for ${card.profile}`)
        button.addEventListener('click', trusted(() => send({ action: 'grant-remove', profile: card.profile, origin })))
        row.append(text, button, grantOptionsEditor(card, origin, entry.grantOptions?.[origin]), issueView(card, origin).wrap)
        return row
      }))
      card.none.hidden = entry.grants.length > 0
      card.signature = signature
      if (hadFocus) card.input.focus()
    }
    for (const origin of entry.grants) updateIssues(card, origin, entry.modelRouteIssues?.[origin])
  }

  function renderRequests() {
    const pending = available ? access?.linkRequests || [] : []
    const signature = JSON.stringify(pending)
    if (signature === requestSignature) return
    requestSignature = signature
    layoutChanged()   // final check F3: link-request cards sit above the settings and move them
    // F-23: a re-render never leaves keyboard focus on Allow. Focus returns to the same card's Deny
    // (or the first card's Deny), so an Enter meant for an earlier card cannot allow a new request.
    const focusedCard = requests.contains(document.activeElement) ? document.activeElement.closest('[data-request-id]')?.dataset.requestId : null
    const hadFocus = requests.contains(document.activeElement)
    requests.replaceChildren(...pending.map(request => {
      const card = document.createElement('section')
      card.className = 'local-request link-request'
      card.dataset.requestId = request.id
      card.setAttribute('aria-label', `Link request from Hermes profile ${request.profile}`)
      const heading = document.createElement('h3')
      heading.append('Hermes profile ')
      const name = document.createElement('code')
      name.textContent = request.profile
      heading.append(name, ' wants to use this Chrome')
      const body = document.createElement('p')
      body.textContent = 'It could then run browser tools here, within your approval settings. Allow only if you ran /sidecar-chrome link from that profile.'
      const expiry = document.createElement('p')
      expiry.className = 'local-warning'
      expiry.textContent = `Expires at ${new Date(request.expiresAt).toLocaleTimeString()}; no answer = not linked.`
      const buttons = document.createElement('div')
      buttons.className = 'local-buttons'
      for (const [label, allowed] of [['Allow', true], ['Deny', false]]) {
        const button = document.createElement('button')
        button.type = 'button'
        button.textContent = label
        button.setAttribute('aria-label', `${label} ${request.profile}`)
        button.dataset.decision = allowed ? 'allow' : 'deny'
        button.addEventListener('click', event => {
          if (!event.isTrusted) return
          for (const child of buttons.children) child.disabled = true
          send({ action: 'link-decision', id: request.id, allowed })
        })
        buttons.append(button)
      }
      card.append(heading, body, expiry, buttons)
      return card
    }))
    requests.hidden = pending.length === 0
    if (hadFocus) {
      const cards = [...requests.querySelectorAll('[data-request-id]')]
      const card = cards.find(item => item.dataset.requestId === focusedCard) || cards[0]
      ;(card?.querySelector('button[data-decision="deny"]') || document.getElementById('chatInput'))?.focus()
    }
  }

  function render() {
    const disabled = !available || !access || access.storageFailed
    for (const radio of placementRadios) {
      radio.checked = radio.value === (access?.tabPlacement || 'window')
      radio.disabled = disabled
    }
    const links = access?.links || []
    for (const [profile, card] of cards) if (!links.includes(profile)) { card.item.remove(); cards.delete(profile); layoutChanged() }
    links.forEach((profile, index) => {
      const card = cards.get(profile) || makeCard(profile)
      if (list.children[index] !== card.item) { list.insertBefore(card.item, list.children[index] || null); layoutChanged() }
      const entry = access.profiles?.[profile] || { grants: [], mayUseMyTabs: false, unattendedOnly: true }
      card.toggle.checked = entry.mayUseMyTabs === true
      card.unattended.checked = entry.unattendedOnly !== false
      card.scripts.checked = entry.scriptsAllowed === true
      card.uploads.checked = entry.unattendedUploads === true
      const set = entry.uploadFolders
      card.folderSet.textContent = set && Number.isSafeInteger(set.count) && typeof set.digest === 'string'
        ? `Folder set ${set.digest.slice(0, 12)} (${set.count} folder${set.count === 1 ? '' : 's'}). If upload_dirs changes, this turns off.`
        : 'Folder set unknown until Hermes (plugin 0.2.1 or later) is connected.'
      const folders = set && Number.isSafeInteger(set.count) && set.count > 0 ? `${set.count} folder${set.count === 1 ? '' : 's'}` : null
      card.uploadsNote.hidden = !folders || entry.unattendedUploads === true
      card.uploadsNote.textContent = !folders ? '' : entry.unattendedOnly !== false
        ? `${profile} runs unattended only, so no one can approve its uploads. To let it attach files from these ${folders} on granted sites, turn on 'Allow unattended uploads' above (off by default).`
        : `Its cron jobs and scripts cannot wait for approval, so no one can approve their uploads. To let them attach files from these ${folders} on granted sites, turn on 'Allow unattended uploads' above (off by default).`
      for (const control of [card.toggle, card.unattended, card.scripts, card.uploads, card.input, card.remove, card.add]) control.disabled = disabled
      renderGrants(card, entry)
      // 0.4.6 review: the grant rows' own controls (Remove, Save options, Allow, Confirm) follow the same state.
      for (const control of card.grants.querySelectorAll('button, input, select, textarea')) control.disabled = disabled
    })
    empty.hidden = links.length > 0
    renderRequests()
  }

  function unavailable() {
    port = null; available = false
    render()
  }

  const messages = {
    'link-decision': r => `${r.profile} ${r.allowed ? 'linked' : 'not linked'}.`,
    'link-remove': r => `${r.profile} removed.`,
    'grant-add': r => `${r.origin} added for ${r.profile}.`,
    'grant-remove': r => `${r.origin} removed for ${r.profile}.`,
    'grant-options': r => `${r.origin} for ${r.profile}: ${r.lane} lane saved.`,
    'grant-allow-endpoint': r => `${r.endpoint} allowed for ${r.origin} (${r.profile}).`,
    'my-tabs': r => `${r.profile} ${r.value ? 'may use your tabs' : 'uses only its agent tabs'}.`,
    'unattended-only': r => `${r.profile}: ${r.value ? 'unattended only (cron rules for every request)' : 'chats may ask you for approval'}.`,
    'scripts': r => `${r.profile}: ${r.value ? 'its scripts may use this Chrome (cron rules)' : 'scripts refused'}.`,
    'unattended-uploads': r => `${r.profile}: ${r.value ? 'unattended uploads from its approved folders on granted sites' : 'uploads ask again'}.`,
    'tab-placement': r => r.value === 'group' ? 'Agent tabs: shared-window group (visibility is shared).' : 'Agent tabs: separate window per Hermes profile.'
  }

  function connect() {
    try {
      port = chrome.runtime.connect({ name: 'hermes-local-control' })
      port.onMessage.addListener(message => {
        if (message?.type === 'local-control-state') {
          access = message.access || null
          available = !!access
          render()
        } else if (message?.type === 'local-access-result') {
          if (message.action === 'grant-add' && cards.has(message.profile)) { cards.get(message.profile).input.value = ''; cards.get(message.profile).clearConfirm() }
          if (message.action === 'grant-add') lastAdd = null
          say(messages[message.action]?.(message) || 'Saved.')
        } else if (message?.type === 'local-control-error' && message.scope === 'access' && message.code === 'LOCAL_ENDPOINT_CONFIRM_REQUIRED') {
          // The worker's challenge for a remote model endpoint: show that row's confirmation with its one-time token.
          const item = cards.get(message.profile)?.issueViews.get(message.origin)?.rows.get(message.endpoint)
          if (item && item.host === message.host && /^[0-9a-f]{32}$/.test(String(message.confirmToken || ''))) item.showConfirm(message.confirmToken)
          else say(message.message || `Not changed: ${message.code}.`, 'error')
        } else if (message?.type === 'local-control-error' && message.scope === 'access') {
          say(message.message || `Not changed: ${message.code}.`, 'error')
          if (lastAdd && cards.has(lastAdd)) {
            // Show the reason next to the field it belongs to (also announced via role=status).
            const card = cards.get(lastAdd)
            card.input.setAttribute('aria-invalid', 'true')
            card.error.textContent = message.message || 'That site was not added.'
            if (message.code === 'LOCAL_GRANT_CONFIRM_REQUIRED' && lastOrigin) card.askConfirm(lastOrigin)
            else card.clearConfirm()
          }
          lastAdd = null
          render()
        }
      })
      port.onDisconnect.addListener(() => {
        unavailable()
        clearTimeout(reconnectTimer)
        reconnectTimer = setTimeout(connect, 1000)
      })
      port.postMessage({ type: 'state' })
    } catch { unavailable() }
  }
  render()
  connect()
})()
