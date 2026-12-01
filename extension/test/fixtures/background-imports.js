// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Everything background.js imports, for tests that run it in a vm with the import lines stripped.
const path = require('node:path')
const { pathToFileURL } = require('node:url')
const ext = path.resolve(__dirname, '../..')
const load = name => import(pathToFileURL(path.join(ext, name)).href)
module.exports = async function backgroundImports() {
  return {
    ...(await load('action-policy.mjs')),
    ...(await load('local-action-confirmation.mjs')),
    ...(await load('src/validate-tool-args.js')),
    ...(await load('src/agent-workspace.mjs')),
    ...(await load('src/access-controls.mjs')),
    ...(await load('src/site-grants.mjs')),
    ...(await load('src/tool-classes.mjs')),
    // 0.4.6: the refusal fix table (fixIdFor).
    ...(await load('src/refusal-fixes.mjs')),
    // Only the pure record parser: tests inject their own createBrokerClient.
    pairingRecord: (await load('src/broker-client.js')).pairingRecord,
    // 0.4.0: the worker maps mail result codes for its decision log with the broker's own mapper.
    brokerError: (await load('src/broker-client.js')).brokerError
  }
}
// Command frames from the broker carry the calling profile; tests link this one locally. It is the
// pairing's creator (initialLink), so "Unattended only" is off for it by default (R2 G5).
module.exports.TEST_PROFILE = 'test'
module.exports.LINKED = { sidecarAgentAccess: { version: 1, links: ['test'], profiles: {}, tabPlacement: 'window', initialLink: 'test|fixture' } }
