// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const test = require('node:test'), assert = require('node:assert/strict')
const sortedClone = value => JSON.parse(JSON.stringify(value, (_, v) => v && !Array.isArray(v) && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v))

for (const change of ['unchanged', 'own navigate', 'own reload', 'child replaced', 'parent changed', 'frame omitted', 'malformed', 'inconsistent top']) test('R17e Chrome storage dictionary order: ' + change, async () => {
  const {beginTabWorker, tabUseState} = await import('../src/agent-workspace.mjs')
  const tab = {id: 17, windowId: 3}, stored = {}
  let results = [{frameId: 0, documentId: 'top', result: {active: false, children: 1, path: []}}, {frameId: 2, documentId: 'child', result: {active: false, children: 0, path: [0]}}]
  const chrome = {runtime: {}, storage: {local: {get: async () => ({})}, session: {get: async () => sortedClone(stored), set: async v => Object.assign(stored, sortedClone(v))}}, scripting: {executeScript: (_, cb) => cb(results)}}
  beginTabWorker(chrome)
  assert.equal(await tabUseState(chrome, tab, {created: true}), 'unused')
  if (change.startsWith('own ')) {
    results = results.map(r => ({...r, documentId: r.documentId + '-new'}))
    const frames = results.map(r => ({frameId: r.frameId, documentId: r.documentId, parentFrameId: r.frameId === 0 ? -1 : 0}))
    assert.equal(await tabUseState(chrome, tab, {verifiedFrames: frames}), 'unused')
  }
  if (change === 'child replaced') results[1].documentId = 'different'
  if (change === 'parent changed') stored['sidecarTab:17:3'].frames[1].parentFrameId = 999
  if (change === 'frame omitted') results = results.slice(0, 1)
  if (change === 'inconsistent top') stored['sidecarTab:17:3'].documentId = 'stale-top'
  if (change === 'malformed') stored['sidecarTab:17:3'].frames[1] = null
  beginTabWorker(chrome)
  assert.equal(await tabUseState(chrome, tab), ['unchanged', 'own navigate', 'own reload'].includes(change) ? 'unused' : 'unknown')
})
