// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
// Node 24 resolves an explicit directory argument through index.js.
// Keep the requested `node --test extension/test/` entrypoint usable.
const fs = require('node:fs')
const path = require('node:path')
for (const name of fs.readdirSync(__dirname).filter(name => /\.test\.js$/.test(name)).sort()) require(path.join(__dirname, name))
