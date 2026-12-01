// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
const fs = require('node:fs')
const path = require('node:path')
// Execute the actual manifest scripts in their production isolated-world order.
module.exports = function readContentScript(sourcePath = path.resolve(__dirname, '../../content-script.js')) {
  const read = name => fs.readFileSync(path.resolve(__dirname, '../..', name), 'utf8')
  return [read('redaction-policy.js'), read('src/adapters/index.js'), read('src/adapters/outlook-web.js'), fs.readFileSync(sourcePath, 'utf8')].join('\n;\n')
}
