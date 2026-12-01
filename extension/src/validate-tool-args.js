// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
import { TOOL_SCHEMAS } from './tool-schemas.js'
const invalid = () => { throw Object.assign(new Error('Invalid browser tool arguments'), { code: 'invalid_args' }) }
const typeOf = value => (Array.isArray(value) ? 'array' : value === null ? 'null' : Number.isFinite(value) ? (Number.isInteger(value) ? 'integer' : 'number') : typeof value)
const matchesType = (value, type) => type === 'number' ? (typeof value === 'number' && Number.isFinite(value)) : type === 'object' ? typeOf(value) === 'object' : typeOf(value) === type
function check(value, schema) {
  if (schema.enum && !schema.enum.includes(value)) invalid()
  // A union type ("type": ["string", "array"]) accepts a value of any listed type.
  if (Array.isArray(schema.type)) {
    const type = schema.type.find(candidate => matchesType(value, candidate))
    if (!type) invalid()
    return check(value, { ...schema, type })
  }
  if (schema.type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) invalid()
    for (const name of schema.required || []) if (!Object.hasOwn(value, name)) invalid()
    for (const [name, child] of Object.entries(schema.properties || {})) if (Object.hasOwn(value, name)) check(value[name], child)
  } else if (schema.type === 'array') {
    if (!Array.isArray(value)) invalid()
    for (const child of value) if (schema.items) check(child, schema.items)
  } else if (schema.type === 'number' || schema.type === 'integer') {
    if (typeof value !== 'number' || !Number.isFinite(value) || (schema.type === 'integer' && !Number.isInteger(value))) invalid()
  } else if (schema.type && typeof value !== schema.type) invalid()
  if (typeof value === 'number' && ((schema.minimum !== undefined && value < schema.minimum) || (schema.maximum !== undefined && value > schema.maximum))) invalid()
}
export function validateToolArgs(tool, args) {
  if (!Object.hasOwn(TOOL_SCHEMAS, tool)) invalid()
  check(args, TOOL_SCHEMAS[tool])
  if (Object.hasOwn(args, 'timeoutMs') && (typeof args.timeoutMs !== 'number' || !Number.isFinite(args.timeoutMs) || args.timeoutMs <= 0)) invalid()
}
