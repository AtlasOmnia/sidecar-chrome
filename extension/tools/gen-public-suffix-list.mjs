#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0; Copyright 2026 Atlas Omnia
// DEV-ONLY generator (not shipped in the extension archive). SECURITY-DECISIONS-R2 G7.
//
// Builds extension/src/public-suffix-list.mjs from a downloaded copy of the Public Suffix List
// (ICANN and PRIVATE sections), so site grants can refuse wildcards on any public suffix.
//
//   curl -sSfL -o public_suffix_list.dat https://publicsuffix.org/list/public_suffix_list.dat
//   node extension/tools/gen-public-suffix-list.mjs public_suffix_list.dat --retrieved 2026-11-25T00:47:14Z
//   node extension/tools/gen-public-suffix-list.mjs public_suffix_list.dat --retrieved <same> --check
//
// The generated module records the source URL, retrieval time, sha256 of the exact bytes used, the
// list's own VERSION/COMMIT lines, and the MPL-2.0 notice. Rules are converted to punycode
// (url.domainToASCII), the same form Chrome's URL parser gives grant hosts.
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { domainToASCII } from 'node:url'

export const SOURCE_URL = 'https://publicsuffix.org/list/public_suffix_list.dat'
const TARGET = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'public-suffix-list.mjs')

// Local additions (stricter only): shared-hosting suffixes that left the PSL or were in Sidecar's
// earlier hand list, where a wildcard would still cover sites of many different owners
// (for example the legacy country blogspot domains, which still serve per-user subdomains).
export const LOCAL_ADDITIONS = Object.freeze([
  'blogspot.ae', 'blogspot.al', 'blogspot.am', 'blogspot.ba', 'blogspot.be', 'blogspot.bg', 'blogspot.bj', 'blogspot.ca',
  'blogspot.cf', 'blogspot.ch', 'blogspot.cl', 'blogspot.co.at', 'blogspot.co.id', 'blogspot.co.il', 'blogspot.co.ke',
  'blogspot.co.nz', 'blogspot.co.uk', 'blogspot.co.za', 'blogspot.com.ar', 'blogspot.com.au', 'blogspot.com.br',
  'blogspot.com.by', 'blogspot.com.co', 'blogspot.com.cy', 'blogspot.com.ee', 'blogspot.com.eg', 'blogspot.com.es',
  'blogspot.com.mt', 'blogspot.com.ng', 'blogspot.com.tr', 'blogspot.com.uy', 'blogspot.cv', 'blogspot.cz', 'blogspot.de',
  'blogspot.dk', 'blogspot.fi', 'blogspot.fr', 'blogspot.gr', 'blogspot.hk', 'blogspot.hr', 'blogspot.hu', 'blogspot.ie',
  'blogspot.in', 'blogspot.is', 'blogspot.it', 'blogspot.jp', 'blogspot.kr', 'blogspot.li', 'blogspot.lt', 'blogspot.lu',
  'blogspot.md', 'blogspot.mk', 'blogspot.mr', 'blogspot.mx', 'blogspot.my', 'blogspot.nl', 'blogspot.no', 'blogspot.pe',
  'blogspot.pt', 'blogspot.qa', 'blogspot.re', 'blogspot.ro', 'blogspot.rs', 'blogspot.ru', 'blogspot.se', 'blogspot.sg',
  'blogspot.si', 'blogspot.sk', 'blogspot.sn', 'blogspot.td', 'blogspot.tw', 'blogspot.ug', 'blogspot.vn',
  // Sidecar's round-1 hand list entries that the current PSL no longer carries.
  'sch.uk', 'per.sg', 'netlify.com', 'herokussl.com', 'glitch.me', 'wordpress.com', 'railway.app'
])

function toAscii(name) {
  const ascii = domainToASCII(name)
  if (!ascii || !/^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(ascii)) throw new Error(`cannot convert rule ${JSON.stringify(name)}`)
  return ascii
}

export function parseList(text) {
  let section = null, icann = 0, privateCount = 0
  const rules = new Set()
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (line.includes('===BEGIN ICANN DOMAINS===')) { section = 'icann'; continue }
    if (line.includes('===BEGIN PRIVATE DOMAINS===')) { section = 'private'; continue }
    if (line.includes('===END')) { section = null; continue }
    if (!line || line.startsWith('//')) continue
    if (!section) throw new Error(`rule outside a section: ${line}`)
    const rule = line.split(/\s/)[0].toLowerCase()
    let ascii
    if (rule.startsWith('!')) ascii = '!' + toAscii(rule.slice(1))
    else if (rule.startsWith('*.')) ascii = '*.' + toAscii(rule.slice(2))
    else if (rule.includes('*')) throw new Error(`unsupported wildcard: ${rule}`)
    else ascii = toAscii(rule)
    if (!rules.has(ascii)) { rules.add(ascii); if (section === 'icann') icann++; else privateCount++ }
  }
  if (icann < 5000 || privateCount < 1000) throw new Error(`list looks incomplete (icann ${icann}, private ${privateCount})`)
  const header = name => (text.match(new RegExp(`^// ${name}: (.+)$`, 'm')) || [])[1]?.trim() || 'unknown'
  return { rules, icann, private: privateCount, version: header('VERSION'), commit: header('COMMIT') }
}

// Compact form: one line per top-level label, "tld:rest1 rest2 ..." where each rest is the rule with
// ".tld" removed ("" = the tld itself, "*" = "*.tld"). Exceptions keep their "!" prefix.
export function encode(rules) {
  const groups = new Map()
  for (const rule of rules) {
    const prefix = rule.startsWith('!') ? '!' : ''
    const body = prefix ? rule.slice(1) : rule
    const labels = body.split('.')
    const tld = labels.pop()
    const rest = labels.join('.')
    if (!groups.has(tld)) groups.set(tld, [])
    groups.get(tld).push(prefix + rest)
  }
  return [...groups.keys()].sort().map(tld => `${tld}:${groups.get(tld).sort().join(' ')}`).join('\n')
}

export function render(bytes, retrieved) {
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  const parsed = parseList(bytes.toString('utf8'))
  const data = encode(parsed.rules)
  if (/[`\\$]/.test(data)) throw new Error('unexpected character in encoded data')
  const local = [...new Set(LOCAL_ADDITIONS.map(toAscii))].sort()
  return `// GENERATED by extension/tools/gen-public-suffix-list.mjs. Do not edit by hand; regenerate instead.
// SECURITY-DECISIONS-R2 G7: the full Public Suffix List (ICANN and PRIVATE sections) for site grants.
// Source URL: ${SOURCE_URL}
// Retrieved: ${retrieved}
// SHA-256 of the source file: ${sha256}
// List VERSION: ${parsed.version}
// List COMMIT: ${parsed.commit}
// Rules: ${parsed.rules.size} (ICANN ${parsed.icann}, PRIVATE ${parsed.private}), punycode.
//
// The Public Suffix List is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, you can obtain one at https://mozilla.org/MPL/2.0/.
// This file is a mechanical re-encoding of that list; see NOTICE.
//
// Encoding: one line per top-level label, "tld:rest rest ..."; each rest is a rule without ".tld"
// ("" = the tld itself, "*" = "*.tld", "!x" = exception "!x.tld").
export const PSL_SOURCE = Object.freeze({ url: '${SOURCE_URL}', retrieved: '${retrieved}', sha256: '${sha256}', version: '${parsed.version}', commit: '${parsed.commit}', rules: ${parsed.rules.size}, icann: ${parsed.icann}, private: ${parsed.private} })
// Stricter-only local additions (not from the list): see extension/tools/gen-public-suffix-list.mjs.
export const PSL_LOCAL_ADDITIONS = Object.freeze(${JSON.stringify(local)})
export const PSL_DATA = \`${data}\`
`
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const args = process.argv.slice(2)
  const source = args.find(arg => !arg.startsWith('--') && args[args.indexOf(arg) - 1] !== '--retrieved')
  const retrievedIndex = args.indexOf('--retrieved')
  const retrieved = retrievedIndex >= 0 ? args[retrievedIndex + 1] : null
  if (!source || !retrieved || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(retrieved)) {
    console.error('usage: gen-public-suffix-list.mjs <public_suffix_list.dat> --retrieved <YYYY-MM-DDTHH:MM:SSZ> [--check]')
    process.exit(2)
  }
  const text = render(readFileSync(source), retrieved)
  if (args.includes('--check')) {
    if (readFileSync(TARGET, 'utf8') !== text) { console.error('public-suffix-list.mjs is stale or was edited'); process.exit(1) }
    console.log('public-suffix-list.mjs matches the source file')
  } else {
    writeFileSync(TARGET, text)
    console.log(`wrote ${TARGET} (${text.length} bytes)`)
  }
}
