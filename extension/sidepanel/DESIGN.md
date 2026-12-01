---
name: Sidecar for Chrome — Omnia Calm
colors:
  primary: '#78d6c2'
  on-primary: '#0c1117'
  surface: '#101923'
  on-surface: '#eef2f6'
  ground: '#0c1117'
  muted: '#aeb9c5'
  ring: '#78d6c2'
typography:
  body: '-apple-system, Segoe UI, system-ui, sans-serif'
spacing:
  unit: 4px
rounded:
  control: 6px
components:
  send:
    background: '{colors.primary}'
    color: '{colors.on-primary}'
---
## Overview
A compact Chrome side panel for users working with their Hermes agent. Calm, legible, local-first. Match the supplied Omnia Calm Sidecar reference, not an editorial or generic dashboard aesthetic. Implementation owner W3; background W2; broker W1.
## Signature Element
S tile alongside Sidecar for Chrome / by Atlas Omnia; local approvals shield stays visible and exposes the genuine local action gate.
## Colors
Use byte-identical omnia-tokens.css and omnia-pane.css. Dark is default; Light is persisted explicitly. Light ground #f4f7f9, surface #ffffff, text #0c1117, accent #1b7563, muted #4a5b6b. Semantic errors/caution/running inherit upstream tokens. Accent is limited to actions, focus and safety status.
## Typography
Native system stack, 15px body, 16px/650 title, 12px secondary status. Chat preserves whitespace and wraps arbitrary Unicode/URLs; no truncation of message content. Native system CJK fallbacks, 1.62 chat line height.
## Layout
4px rhythm; 12–20px shell gutters. Header is two rows; transcript owns scroll; composer stays at bottom. Pair and Settings scroll independently. Target Chrome 116+, narrow 320/375/440px panels and wider standalone previews. No horizontal body scroll.
## Elevation & Depth
Flat token surfaces and fine borders; only the ported approvals popover has its original shadow.
## Shapes
6px controls, 6px composer and bubbles. Keep upstream Omnia geometry unchanged.
## Components
Header, S mark, theme button, connection status, approvals popover, pairing form, message bubbles, tab chip, composer, settings page. Native labelled inputs and radios. Pending pairing disables duplicate submissions; error keeps draft and announces actionable summary. Chat has idle/streaming/stopping/error/unavailable states; interrupted text remains readable. Approval controls fail closed and preserve trusted-input checks. New chat/unpair/port changes cannot race a running reply. Hover/focus/disabled styles inherit Omnia tokens.
## Motion & Interaction
No decorative motion or smooth scrolling. Enter sends only outside IME composition, Shift+Enter inserts newline. Escape closes settings/popover and restores focus. All primary tasks have visible buttons. No inline style mutation or remote script.
## Do's and Don'ts
Use original Omnia tokens, understated borders and transcript prominence. Do not introduce gradients, giant cards, remote fonts, direct Hermes credentials or model selectors. Use textContent for remote strings.
## Accessibility Constraints & Accepted Debt
Preserve source local-control protocol, trusted-event guards, live regions, focus restoration and native confirmation. Settings is a replacement page, not a falsely labelled modal. Buttons at least 32px; primary actions 36px. Screen reader and real IME verification are not observed. Lab performance budget: no external resources and <200KB UI source excluding test fixtures; no field CWV claim.
## Research Log
Read supplied LibreOffice index, Omnia CSS/provenance, and original Chrome sidepanel/local-control/calm-view/approval-command sources. Use their exact tokens and safety behavior. Design lint not run; no network dependency installation. Standalone browser evidence is separate from installed extension/broker integration.
