// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Exact composer-only commands. Never run this parser on agent/tool/history text.
;(() => {
  function parseApprovalCommand(text) {
    const value = String(text || '').trim()
    if (value === '/yolo' || value === '/yolo on') return { type: 'mode', mode: 'yolo' }
    if (value === '/yolo off') return { type: 'mode', mode: 'previous' }
    if (value === '/approvals') return { type: 'status' }
    if (/^\/(?:yolo|approvals)(?:\s|$)/.test(value)) return { type: 'invalid' }
    return null
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = { parseApprovalCommand }
  if (typeof window !== 'undefined') window.HermesApprovalCommands = Object.freeze({ parseApprovalCommand })
})()
