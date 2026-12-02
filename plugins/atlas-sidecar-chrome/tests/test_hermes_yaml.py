# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Exercise real Hermes YAML parsing with PyYAML unavailable (no loader stubs).

Run with Hermes on PYTHONPATH and ruamel.yaml installed. Missing Hermes is an
error, not a skip: these regressions must prove the core dependency works.
"""
import builtins
import importlib
from pathlib import Path
import sys

import pytest

from .helpers import plugin  # noqa: F401 - loads the plugin package
from sidecar_chrome_test_plugin import cron_support, locality


@pytest.fixture(autouse=True)
def no_pyyaml(monkeypatch):
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name == 'yaml' or name.startswith('yaml.'):
            raise ModuleNotFoundError("No module named 'yaml'", name='yaml')
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, '__import__', guarded)
    monkeypatch.setitem(sys.modules, 'yaml', None)
    # Import the actual core module afresh under the guard, including its dependencies.
    monkeypatch.delitem(sys.modules, 'hermes_yaml', raising=False)
    core = importlib.import_module('hermes_yaml')
    assert Path(core.__file__).is_file()
    assert core.safe_load.__module__ == 'hermes_yaml'
    assert core.safe_load('enabled: true') == {'enabled': True}
    with pytest.raises(ModuleNotFoundError):
        __import__('yaml')


CONFIG = '''model:
  default: example
  provider: custom
  base_url: http://127.0.0.1:8080/v1
auxiliary:
  side_question:
    provider: custom
    model: example
    base_url: http://127.0.0.1:8080/v1
plugins:
  enabled: [atlas-sidecar-chrome]
platform_toolsets:
  cron: [sidecar-chrome]
'''


def test_profile_routes_load_without_pyyaml(tmp_path):
    (tmp_path / 'config.yaml').write_text(CONFIG, encoding='utf-8')
    value = locality.ProfileRoutes(tmp_path, default_aux=(), providers=None).current()
    assert value['complete'] is True
    routes = {r['key']: r['endpoint'] for r in value['routes']}
    assert routes['model'] == 'http://127.0.0.1:8080/v1'
    assert routes['auxiliary.side_question'] == routes['model']
    assert value['hash'] is not None


@pytest.mark.parametrize('manifest, expected', [
    ('name: ordinary\nkind: standalone\n', False),
    ('name: ordinary\n', False),
    ('\ufeffname: provider\nkind: model-provider\n', True),
    ('{"kind": "model-provider"}', True),
])
def test_manifest_provider_classification_without_pyyaml(tmp_path, manifest, expected):
    path = tmp_path / 'plugins' / 'example' / 'plugin.yaml'
    path.parent.mkdir(parents=True)
    path.write_text(manifest, encoding='utf-8')
    assert locality._declares_model_provider(path) is expected
    assert locality.home_has_provider_plugins(tmp_path) is expected


def test_standalone_manifest_does_not_disable_builtin_route(tmp_path):
    (tmp_path / 'config.yaml').write_text(
        CONFIG.replace('provider: custom', 'provider: openai-codex').replace(
            'http://127.0.0.1:8080/v1', 'https://chatgpt.com/backend-api/codex'), encoding='utf-8')
    manifest = tmp_path / 'plugins' / 'example' / 'plugin.yaml'
    manifest.parent.mkdir(parents=True)
    manifest.write_text('kind: standalone\n', encoding='utf-8')
    providers = locality.Catalog({'openai-codex': ('oauth', 'https://chatgpt.com/backend-api/codex')})
    value = locality.ProfileRoutes(tmp_path, default_aux=(), providers=providers).current()
    assert value['complete'] is True
    assert next(r for r in value['routes'] if r['key'] == 'model')['endpoint'] == 'https://chatgpt.com/backend-api/codex'
    manifest.write_text('kind: model-provider\n', encoding='utf-8')
    value = locality.ProfileRoutes(tmp_path, default_aux=(), providers=providers).current()
    route = next(r for r in value['routes'] if r['key'] == 'model')
    assert route['endpoint'] is None
    assert route['reason'] == 'unknown_provider'


def test_cron_doctor_reads_config_without_pyyaml(tmp_path):
    (tmp_path / 'config.yaml').write_text(CONFIG, encoding='utf-8')
    assert cron_support._load_yaml(tmp_path / 'config.yaml')['plugins']['enabled'] == ['atlas-sidecar-chrome']
    findings = cron_support.cron_checks(tmp_path)
    assert all(ok for ok, _ in findings), findings
    assert 'could not be read' not in cron_support.cron_text(findings)


@pytest.mark.parametrize('raw', [b'model: [unterminated', b'- not-a-mapping\n', b'\xff', b''])
def test_invalid_yaml_fails_closed_without_pyyaml(tmp_path, raw):
    path = tmp_path / 'config.yaml'
    path.write_bytes(raw)
    value = locality.ProfileRoutes(tmp_path, default_aux=(), providers=None).current()
    assert value['complete'] is False
    assert value['routes'] == []
    assert value['incomplete'] == 'unreadable'
    assert locality._declares_model_provider(path) is True
    assert cron_support._load_yaml(path) is None
    assert (False, 'config.yaml could not be read: cron toolset checks skipped.') in cron_support.cron_checks(tmp_path)


@pytest.mark.parametrize('kind', ['missing', 'directory', 'permission-denied'])
def test_unreadable_yaml_fails_closed_without_pyyaml(tmp_path, monkeypatch, kind):
    path = tmp_path / 'config.yaml'
    if kind == 'directory':
        path.mkdir()
    elif kind == 'permission-denied':
        path.write_text(CONFIG, encoding='utf-8')
        # Deterministic on privileged CI too; only file I/O is faked, never the parser.
        def denied(*args, **kwargs):
            raise PermissionError('synthetic unreadable file')
        monkeypatch.setattr(Path, 'read_bytes', denied)
        monkeypatch.setattr(builtins, 'open', denied)
    value = locality.ProfileRoutes(tmp_path, default_aux=(), providers=None).current()
    assert value['complete'] is False
    assert value['routes'] == []
    assert value['incomplete'] == 'unreadable'
    assert locality._declares_model_provider(path) is True
    assert cron_support._load_yaml(path) is None
    assert (False, 'config.yaml could not be read: cron toolset checks skipped.') in cron_support.cron_checks(tmp_path)
