// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// This script runs only in the trusted side panel. Agent tool results are never
// interpreted as decisions, and all untrusted display data uses textContent.
(() => {
  const root = document.getElementById('localControl')
  if (!root) return
  const toggle = document.getElementById('localSafetyToggle')
  const popover = document.getElementById('localSafetyPopover')
  const modeLabel = document.getElementById('localModeLabel')
  const safetyState = document.getElementById('localSafetyState')
  const pause = document.getElementById('localControlPause')
  const status = document.getElementById('localControlStatus')
  const requests = document.getElementById('localControlRequests')
  const log = document.getElementById('localControlLog')
  const details = document.getElementById('localDecisionDetails')
  const radios = [...document.querySelectorAll('input[name="agentApprovals"], input[name="localAgentApprovals"]')]
  const composer = document.getElementById('chatInput')
  const labels = { everything: 'Ask for everything', risky: 'Ask for risky actions', yolo: 'YOLO' }
  const shortLabels = { everything: 'Ask all', risky: 'Risky', yolo: 'YOLO' }
  const sendButton = document.getElementById('chatSendBtn')
  let localInput = null, modeNoticePending = false
  let port, current = { paused: true, pending: [], log: [] }, reconnectTimer
  let pendingSignature = ''

  composer?.addEventListener('input', event => { localInput = event.isTrusted ? composer.value : null })

  // F-19 / B11: a script's radio.click() yields a TRUSTED change event, and requestSubmit() a trusted
  // submit. A control change counts only after a trusted pointer/key press on that control (or its
  // label, or a radio of the same group for arrow keys) within the last 2 s, with live user activation.
  let press = { target: null, at: 0 }, sendIntentAt = 0
  const remember = event => {
    if (!event.isTrusted) return
    press = { target: event.target, at: performance.now() }
    if (sendButton && (event.target === sendButton || sendButton.contains(event.target)) && (event.type === 'pointerdown' || ['Enter', ' '].includes(event.key))) sendIntentAt = press.at
  }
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
  // One-shot intent for composer submissions: a fresh trusted Enter, or a fresh press on Send, used once.
  function consumeSendIntent(event) {
    if (event?.type === 'keydown') return event.isTrusted === true && event.key === 'Enter'
    const fresh = sendIntentAt && performance.now() - sendIntentAt <= 2000
    sendIntentAt = 0
    return !!fresh
  }

  function localNotice(text) {
    const area = document.getElementById('messageHistory')
    if (!area) return
    const item = document.createElement('p')
    item.className = 'local-control-message'
    item.setAttribute('role', 'status')
    item.textContent = `Local browser control: ${text}`
    area.append(item)
    window.HermesCalmView?.syncEmpty()
    area.scrollTop = area.scrollHeight
  }

  function chooseMode(value) {
    if (!current.mode || current.storageFailed || current.unavailable || current.modeChanging || !port) {
      localNotice('Controls unavailable; mode unchanged.')
      return
    }
    let confirmed = false
    if (value === 'yolo' && !current.yoloConfirmed) {
      confirmed = window.confirm('The agent will click, type and navigate without ordinary prompts, and cross-site read-to-write checks are off. Downloaded-file opens still need approval for each file: OS handlers may run code outside the browser. User-tab sharing warnings and Pause still apply. Continue?')
      if (!confirmed) { render(current); localNotice('YOLO cancelled; mode unchanged.'); return }
    }
    modeNoticePending = true
    send({ type: 'mode', mode: value, confirmed })
  }

  for (const radio of radios) radio.addEventListener('change', event => {
    if (!event.isTrusted || !intended(radio)) { render(current); return }
    chooseMode(radio.value)
  })

  function closePopover(restoreFocus = false) {
    if (!popover || popover.hidden) return
    popover.hidden = true
    toggle?.setAttribute('aria-expanded', 'false')
    if (restoreFocus) toggle?.focus()
  }
  function openPopover() {
    if (!popover) return
    popover.hidden = false
    toggle?.setAttribute('aria-expanded', 'true')
    const selected = radios.find(radio => radio.name === 'localAgentApprovals' && !radio.disabled && radio.checked)
    ;(selected || radios.find(radio => radio.name === 'localAgentApprovals' && !radio.disabled) || popover).focus()
  }
  toggle?.addEventListener('click', event => {
    if (!event.isTrusted) return
    if (popover.hidden) openPopover()
    else closePopover(true)
  })
  document.addEventListener('click', event => {
    if (popover && !popover.hidden && !root.contains(event.target)) closePopover()
  })
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && popover && !popover.hidden) {
      event.preventDefault()
      closePopover(true)
    }
  })

  root.addEventListener('focusout', event => {
    if (event.relatedTarget && !root.contains(event.relatedTarget)) closePopover()
  })
  function placeStrip() {
    const sheet = ['settingsPanel', 'historyPanel'].map(id => document.getElementById(id)).find(el => el && !el.hidden)
    const anchor = sheet?.querySelector('.phdr') || document.querySelector('#panel > header')
    if (anchor && anchor.nextElementSibling !== status) anchor.after(status)
  }
  for (const id of ['settingsPanel', 'historyPanel']) {
    const sheet = document.getElementById(id)
    if (sheet) new MutationObserver(() => { placeStrip(); closePopover() }).observe(sheet, { attributes: true, attributeFilter: ['hidden'] })
  }

  // Called only on a composer submission, before any agent/network dispatch.
  // Reserved commands are swallowed even for untrusted/synthetic events.
  window.HermesLocalApprovals = Object.freeze({ interceptComposer(event) {
    const command = window.HermesApprovalCommands?.parseApprovalCommand(composer?.value)
    if (!command) return false
    if (!event?.isTrusted || localInput !== composer.value || !consumeSendIntent(event)) return true
    composer.value = ''; localInput = null
    if (command.type === 'status') localNotice(`Agent approvals: ${labels[current.mode] || 'unavailable'}${current.paused ? ' (paused)' : ''}.`)
    else if (command.type === 'invalid') localNotice('Use /yolo, /yolo on, /yolo off or /approvals.')
    else chooseMode(command.mode)
    return true
  } })

  function send(message) { try { port?.postMessage(message) } catch { unavailable() } }

  function unavailable() {
    port = null
    current = { ...current, mode: null, unavailable: true, pending: [] }
    render(current)
  }

  function strip(text, state, actionLabel, action) {
    status.replaceChildren()
    status.dataset.state = state
    const message = document.createElement('span')
    message.className = 'local-strip-text'
    message.textContent = text
    status.append(message)
    if (actionLabel && action) {
      const button = document.createElement('button')
      button.type = 'button'
      button.className = 'local-strip-action'
      button.textContent = actionLabel
      button.addEventListener('click', event => { if (event.isTrusted) action() })
      status.append(button)
    }
    status.hidden = false
  }

  function renderStrip(state) {
    if (state.storageFailed || state.unavailable || !state.mode) {
      strip(state.storageFailed ? 'Local log unavailable · Browser control paused' : 'Local controls unavailable · Approvals blocked', 'error')
    } else if (state.paused) {
      strip('Agent control paused', 'paused', 'Resume', () => send({ type: 'pause', paused: false }))
    } else if (state.mode === 'yolo') {
      status.replaceChildren()
      status.dataset.state = 'yolo'
      const banner = document.createElement('span')
      banner.id = 'localYoloBanner'
      banner.className = 'local-strip-text'
      banner.textContent = 'YOLO: ordinary and cross-site read-to-write prompts off; downloaded-file opens and user-tab sharing warnings still ask'
      status.append(banner)
      const off = document.createElement('button')
      off.id = 'localYoloOff'
      off.type = 'button'
      off.className = 'local-strip-action'
      off.textContent = 'Turn off'
      off.addEventListener('click', event => { if (event.isTrusted) chooseMode('previous') })
      status.append(off)
      status.hidden = false
    } else {
      status.hidden = true
      status.removeAttribute('data-state')
      status.replaceChildren()
    }
  }

  function renderRequest(request) {
    const card = document.createElement('section')
    card.className = 'local-request'
    card.setAttribute('aria-label', `Pending approval for ${request.tool}`)
    const heading = document.createElement('h3')
    heading.textContent = request.tool
    const site = document.createElement('p')
    site.textContent = request.downloads?.length ? `Downloads: ${request.downloads.map(item => `${item.id} · ${item.filename} · ${item.site}`).join(', ')}` : request.targets?.length ? `Tabs: ${request.targets.map(item => `${item.tabId} · ${item.site}`).join(', ')}` : `Target: ${request.tabId == null ? 'browser / download' : `tab ${request.tabId}`} · ${request.site}`
    const requester = document.createElement('p')
    requester.textContent = request.profile ? `Requested by Hermes profile ${request.profile}${request.caller ? ` (${request.caller})` : ''}` : ''
    requester.hidden = !request.profile
    const preview = document.createElement('p')
    preview.className = 'local-preview'
    preview.textContent = `Preview: ${request.summary}`
    // B3: data this conversation read on other sites could leave through this action.
    const flow = document.createElement('p')
    flow.className = 'local-data-flow'
    if (request.dataFlow && Array.isArray(request.dataFlow.from)) flow.textContent = `Data flow: this chat already read ${request.dataFlow.from.join(', ')}; this action sends to ${request.dataFlow.to}.`
    flow.hidden = !flow.textContent
    // R4 X1: older agent tabs this action closes to stay within the workspace cap (never a visible tab).
    const closes = document.createElement('p')
    closes.className = 'local-closes'
    if (Array.isArray(request.closes) && request.closes.length) closes.textContent = `Also closes ${request.closes.length === 1 ? 'an older agent tab' : `${request.closes.length} older agent tabs`}: ${request.closes.map(item => `tab ${item.tabId} · ${item.site}`).join(', ')}.`
    closes.hidden = !closes.textContent
    const warning = document.createElement('p')
    warning.className = 'local-warning'
    warning.textContent = request.warning
    const expiry = document.createElement('p')
    expiry.className = 'local-expiry'
    expiry.textContent = `Expires at ${new Date(request.expiresAt).toLocaleTimeString()}. No answer means Deny.`
    const buttons = document.createElement('div')
    buttons.className = 'local-buttons'
    for (const [label, decision] of [['Approve once', 'approve'], ['Deny', 'deny']]) {
      const button = document.createElement('button')
      button.type = 'button'
      button.textContent = label
      button.addEventListener('click', event => {
        if (!event.isTrusted) return
        for (const child of buttons.children) child.disabled = true
        send({ type: 'decision', id: request.id, decision })
      })
      buttons.append(button)
    }
    card.append(warning, buttons, heading, site, requester, preview, flow, closes, expiry)
    const details = document.createElement('details')
    const detailLabel = document.createElement('summary')
    detailLabel.textContent = 'Redacted details'
    const args = document.createElement('pre')
    args.textContent = JSON.stringify({ ...request.arguments, ...(request.targets?.length ? { targets: request.targets } : {}) }, null, 2)
    details.append(detailLabel, args)
    card.append(details)
    return card
  }

  pause?.addEventListener('click', event => {
    if (!event.isTrusted) return
    // Resume is a separate, deliberate local click; no caller parameter can resume.
    send({ type: 'pause', paused: !current.paused })
  })

  function render(state) {
    current = { pending: [], log: [], ...state }
    const unavailableState = !!current.storageFailed || !!current.unavailable || !current.mode
    const mode = unavailableState ? null : current.mode
    const modeText = shortLabels[mode] || 'Unavailable'
    if (modeLabel) modeLabel.textContent = modeText
    if (toggle) {
      toggle.dataset.mode = mode || 'error'
      toggle.dataset.paused = String(!!current.paused)
      toggle.dataset.error = String(unavailableState)
      toggle.setAttribute('aria-label', unavailableState ? 'Agent approvals: unavailable' : `Agent approvals: ${labels[mode]}`)
      toggle.title = unavailableState ? 'Agent approvals unavailable' : `Agent approvals: ${labels[mode]}`
    }
    if (safetyState) safetyState.textContent = current.storageFailed ? 'Unavailable' : current.unavailable ? 'Unavailable' : current.paused ? 'Paused' : modeText
    if (pause) {
      // Pause must remain available during a policy transition; it always wins.
      pause.disabled = unavailableState
      pause.textContent = current.paused ? 'Resume agent control' : 'Pause agent control'
      pause.setAttribute('aria-pressed', String(!!current.paused))
      pause.dataset.paused = String(!!current.paused)
    }
    for (const radio of radios) {
      radio.checked = radio.value === mode
      radio.disabled = unavailableState || !!current.storageFailed || !!current.modeChanging
    }
    renderStrip(current)
    placeStrip()
    const nextSignature = JSON.stringify(current.pending)
    if (nextSignature !== pendingSignature) {
      const hadFocus = requests.contains(document.activeElement)
      requests.replaceChildren(...current.pending.map(renderRequest))
      pendingSignature = nextSignature
      if (hadFocus) composer?.focus()
    }
    const emptyState = document.getElementById('emptyState')
    if (current.pending.length) emptyState?.setAttribute('hidden', '')
    else window.HermesCalmView?.syncEmpty()
    const lines = current.log.slice().reverse().map(entry => `${entry.time} | ${entry.decision} | ${entry.tool} | tab ${entry.tabId ?? '—'} | ${entry.site}${entry.source ? ` (from ${entry.source})` : ''}${entry.profile ? ` | ${entry.profile}${entry.caller ? ` (${entry.caller})` : ''}` : ''}${entry.targets?.length ? ' | targets ' + JSON.stringify(entry.targets) : ''}${entry.file ? ` | file ${entry.file.name} (${entry.file.size} bytes)` : ''}${typeof entry.endpointHost === 'string' ? ` | endpoint host ${entry.endpointHost}` : ''}${Number.isSafeInteger(entry.count) && entry.count > 1 ? ` | ${entry.count} times` : ''}${typeof entry.fix === 'string' ? ` | fix: ${entry.fix}` : ''}`)
    // B10 / R2 G8: routine entries keep the newest 200; your approvals, denials and setting changes keep
    // their own newest 200, so routine entries never push them out. Say how many of each were dropped.
    const count = value => (Number.isSafeInteger(value) && value > 0 ? value : 0)
    const dropped = count(current.logDropped), decisionsDropped = count(current.decisionsDropped)
    const quiet = count(current.notificationsSuppressed)
    if (dropped) lines.push(`${dropped} older routine ${dropped === 1 ? 'entry was' : 'entries were'} dropped (the newest 200 are kept; your own decisions are kept separately).`)
    if (decisionsDropped) lines.push(`${decisionsDropped} older ${decisionsDropped === 1 ? 'decision was' : 'decisions were'} dropped (the newest 200 of your decisions are kept).`)
    if (current.dataFlowDegraded) lines.unshift('Sidecar could not save which sites agents read. Affected chats count as having read an unknown site, so their writes ask.')
    if (quiet) lines.unshift(`${quiet} cron ${quiet === 1 ? 'notification was' : 'notifications were'} not shown (at most 3 per profile every 10 minutes).`)
    log.textContent = lines.join('\n') || 'No local decisions yet.'
    // Keep the decision log collapsed unless the user explicitly opened it.
    if (!details?.open) details?.removeAttribute('open')
  }

  function connect() {
    try {
      port = chrome.runtime.connect({ name: 'hermes-local-control' })
      port.onMessage.addListener(message => {
        if (message?.type === 'local-control-state') render(message)
        else if (message?.type === 'local-mode-result') {
          if (modeNoticePending) localNotice(`Agent approvals: ${labels[message.mode]}.`)
          modeNoticePending = false
        } else if (message?.type === 'local-control-error') {
          strip(`Local control: ${message.code}`, 'error')
          if (modeNoticePending) localNotice(`Mode unchanged: ${message.code}.`)
          modeNoticePending = false
        }
      })
      port.onDisconnect.addListener(() => {
        unavailable()
        clearTimeout(reconnectTimer)
        reconnectTimer = setTimeout(connect, 1000)
      })
      send({ type: 'state' })
    } catch { unavailable() }
  }
  connect()
})()