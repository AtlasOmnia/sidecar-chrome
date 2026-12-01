#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
const root = dirname(fileURLToPath(import.meta.url));
const upstream = JSON.parse(readFileSync(resolve(root, 'UPSTREAM.json'), 'utf8'));
const sums = new Map(readFileSync(resolve(root, 'SHA256SUMS'), 'utf8').trim().split('\n').map(line => { const [hash, path] = line.split(/\s+/); return [path, hash]; }));
let count = 0;
for (const file of upstream.files) {
  const bytes = readFileSync(resolve(root, file.path));
  const hash = createHash('sha256').update(bytes).digest('hex');
  const blob = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
  if (hash !== file.sha256 || sums.get(file.path) !== hash || blob !== file.git_blob) throw new Error(`Vendor mismatch: ${file.path}`);
  if (process.argv[2] && !bytes.equals(readFileSync(resolve(process.argv[2], file.path)))) throw new Error(`Local upstream mismatch: ${file.path}`);
  console.log(`PASS ${file.path} sha256=${hash}`); count++;
}
if (count !== 3 || sums.size !== count) throw new Error('Expected exactly three pinned vendor CSS files');
console.log(`Verified ${count} byte-identical Omnia CSS files at ${upstream.commit}`);
