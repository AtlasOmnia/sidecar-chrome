# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Canonical tool catalog and conservative stdlib validation of its JSON Schema subset."""
from pathlib import Path
import json
import math

TOOLS = json.loads(Path(__file__).with_name('tool_schemas.json').read_text(encoding='utf-8'))
BY_CANONICAL = {tool['canonical']: tool for tool in TOOLS}
BY_NAME = {tool['name']: tool for tool in TOOLS}
FORBIDDEN = {'approved', 'approval', 'approvalMode', 'skipApproval', 'bypassApproval', 'autoApprove'}


def valid_value(spec, value):
    kind = spec.get('type')
    if isinstance(kind, list):
        return any(valid_value({**spec, 'type': member}, value) for member in kind)
    if kind == 'object':
        if not isinstance(value, dict) or not set(spec.get('required', [])) <= value.keys():
            return False
        props = spec.get('properties', {})
        if spec.get('additionalProperties') is False and not value.keys() <= props.keys():
            return False
        return all(valid_value(props[k], v) for k, v in value.items() if k in props)
    if kind == 'array':
        return isinstance(value, list) and all(valid_value(spec['items'], v) for v in value) if 'items' in spec else isinstance(value, list)
    if kind == 'string':
        return isinstance(value, str)
    if kind == 'boolean':
        return isinstance(value, bool)
    if kind in ('number', 'integer'):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return False
        return (('exclusiveMinimum' not in spec or value > spec['exclusiveMinimum'])
                and ('maximum' not in spec or value <= spec['maximum'])
                and (kind != 'integer' or isinstance(value, int)))
    return False


def forbidden(value):
    if isinstance(value, dict):
        return bool(value.keys() & FORBIDDEN) or any(forbidden(v) for v in value.values())
    if isinstance(value, list):
        return any(forbidden(v) for v in value)
    return False


def validate(tool, args):
    entry = BY_CANONICAL.get(tool)
    if entry is None or forbidden(args) or not valid_value(entry['parameters'], args):
        raise ValueError('Invalid tool arguments; check the tool schema. Approval flags are not supported.')
    # JSON encoding also rejects NaN/infinity in otherwise-open query objects.
    if len(json.dumps(args, allow_nan=False).encode('utf-8')) > 8 * 1024 * 1024:
        raise ValueError('Tool arguments are too large.')
    return args
