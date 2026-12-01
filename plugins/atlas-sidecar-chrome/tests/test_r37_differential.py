# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""R37 re-review (N9b): differential test of Sidecar's model-route resolution against Hermes's own resolvers.

For every case in a config corpus (every registry provider with and without a base_url, every alias, custom entries
matched by key, display name and the legacy list, disabled entries, entries under Hermes's explicit auxiliary branches,
base_url variants, cron and fallback routes) one process runs Hermes's ``resolve_runtime_provider()`` (main model, cron,
fallback) and ``resolve_provider_client()`` (auxiliary task) next to Sidecar's ``resolve_routes``, in a scratch
HERMES_HOME, with fake keys, a fake Codex login and every socket blocked (hermes_differential_case.py).

The assertion: whenever Sidecar resolves a route to an endpoint, Hermes resolves that route to the same host. Where
Hermes builds no client at all (no request is sent) the case is counted, not failed. Skipped unless Hermes is on the
path (``PYTHONPATH=<hermes-agent>`` with Hermes's own Python). ``SIDECAR_DIFF_REPORT=<file>`` writes every result."""
import concurrent.futures
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
CASE = HERE / 'hermes_differential_case.py'
LOCAL = 'http://127.0.0.1:18080/v1'
REMOTE = 'https://proxy.example.com/v1'
SAMPLE = ('deepseek', 'xai', 'gemini', 'anthropic', 'openrouter', 'openai', 'openai-codex', 'xai-oauth', 'nous', 'huggingface',
          'claude', 'codex', 'grok', 'google', 'or', 'hf', 'custom', 'custom:box', 'box', 'local', 'custom:local', 'ollama', 'vllm',
          'llamacpp', 'custom:openrouter', 'custom:deepseek', 'custom:gpu-box', 'moa', 'acme-plugin')


def _hermes_available():
    try:
        return importlib.util.find_spec('hermes_cli') is not None and importlib.util.find_spec('agent') is not None
    except (ImportError, ValueError):
        return False


def _env(home, scratch):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(scratch / 'os-home'), 'HERMES_HOME': str(home),
           'PYTHONPATH': os.environ.get('PYTHONPATH', ''), 'PYTHONDONTWRITEBYTECODE': '1', 'HERMES_DISABLE_LAZY_INSTALLS': '1',
           'TMPDIR': str(scratch / 'tmp'), 'LANG': 'en_US.UTF-8'}
    if os.name == 'nt':
        env.update(SYSTEMROOT=os.environ.get('SYSTEMROOT', ''), USERPROFILE=str(scratch / 'os-home'))
    return env


def _run(case, index, scratch):
    home = scratch / ('h%04d' % index)
    home.mkdir()
    proc = subprocess.run([sys.executable, str(CASE)] + (['--catalog'] if case is None else []), input=json.dumps(case or {}),
                          capture_output=True, text=True, env=_env(home, scratch), cwd=str(home), timeout=300)
    line = next((item for item in proc.stdout.splitlines() if item.startswith('RESULT ')), None)
    if line is None:
        raise AssertionError('probe crashed: %s' % (proc.stderr or proc.stdout)[-800:])
    return json.loads(line[7:])


def _case(name, model, aux=None, providers=None, legacy=None, cron=None, fallback=None):
    config = {'model': model}
    probe = ['model']
    if aux is not None:
        config['auxiliary'] = {'compression': aux}
        probe.append('auxiliary.compression')
    if providers is not None:
        config['providers'] = providers
    if legacy is not None:
        config['custom_providers'] = legacy
    if cron is not None:
        config['cron'] = {'model_provider': cron}
        probe.append('cron.model_provider')
    if fallback is not None:
        config['fallback_providers'] = [fallback]
        probe.append('fallback_providers[0]')
    return {'name': name, 'config': config, 'probe': probe}


def corpus(catalog):
    cases = []
    providers = sorted(catalog['providers'])
    for pid in providers:
        reg = catalog['providers'][pid][1]
        cases.append(_case('id %s' % pid, {'default': 'm', 'provider': pid}, {'provider': pid, 'model': 'm'}))
        cases.append(_case('id %s + local base_url' % pid, {'default': 'm', 'provider': pid, 'base_url': LOCAL},
                           {'provider': pid, 'model': 'm', 'base_url': LOCAL}))
        if reg:
            cases.append(_case('id %s + its own URL; aux main' % pid, {'default': 'm', 'provider': pid, 'base_url': reg},
                               {'provider': 'main', 'model': 'm'}))
    for alias in sorted(set(catalog['aliases']) | set(catalog['other_names']) | set(catalog['all_aliases'])):
        cases.append(_case('alias %s + local base_url' % alias, {'default': 'm', 'provider': alias, 'base_url': LOCAL},
                           {'provider': alias, 'model': 'm'}))
    for name in SAMPLE:
        key = name.split(':', 1)[1] if name.startswith('custom:') else name
        shapes = {
            'exact key': ({key: {'base_url': LOCAL}}, None),
            'Other-Case key': ({key.title(): {'base_url': LOCAL}}, None),
            'custom:key': ({'custom:' + key: {'base_url': LOCAL}}, None),
            'display name': ({'gw': {'name': key, 'base_url': REMOTE}}, None),
            'legacy list': (None, [{'name': key.title(), 'base_url': REMOTE}]),
            'disabled exact key': ({key: {'base_url': LOCAL, 'enabled': False}}, None),
            'disabled Other-Case key': ({key.title(): {'base_url': LOCAL, 'enabled': False}}, None),
            'tuning-only key': ({key: {'request_timeout_seconds': 30}}, None),
            'two entries disagree': ({key: {'base_url': LOCAL}, 'gw': {'name': key, 'base_url': REMOTE}}, None),
        }
        for shape, (prov, legacy) in shapes.items():
            cases.append(_case('%s / %s' % (name, shape), {'default': 'm', 'provider': name}, {'provider': name, 'model': 'm'},
                               providers=prov, legacy=legacy))
            cases.append(_case('%s / %s / aux main, base_url' % (name, shape), {'default': 'm', 'provider': name, 'base_url': LOCAL},
                               {'provider': 'main', 'model': 'm'}, providers=prov, legacy=legacy))
    variants = [
        ('anthropic', 'https://gateway.example.com/anthropic'), ('anthropic', 'https://eu.api.anthropic.com'),
        ('anthropic', 'https://res.example.azure.com/v1'), ('openrouter', 'https://mirror.example.com/api/v1'),
        ('openrouter', 'https://openrouter.ai/api/v2'), ('openai', 'https://gateway.example.com/v1'),
        ('openai-codex', 'https://chatgpt.com/backend-api/codex'), ('openai-codex', REMOTE), ('xai-oauth', REMOTE),
        ('deepseek', REMOTE), ('custom', LOCAL), ('custom', REMOTE), ('ollama', LOCAL), ('vllm', LOCAL)]
    for pid, url in variants:
        model = {'default': 'm', 'provider': pid, 'base_url': url}
        cases.append(_case('base %s %s; aux main' % (pid, url), model, {'provider': 'main', 'model': 'm'}))
        cases.append(_case('base %s %s; aux same id' % (pid, url), model, {'provider': pid, 'model': 'm'}))
        cases.append(_case('base %s %s; aux own base_url' % (pid, url), model, {'provider': pid, 'model': 'm', 'base_url': url}))
        for other in ('anthropic', 'openrouter', 'deepseek', 'openai-codex', 'custom:box'):
            cases.append(_case('base %s %s; cron+fallback %s' % (pid, url, other), model, cron=other,
                               fallback={'provider': other, 'model': 'm2'}, providers={'box': {'base_url': LOCAL}}))
    for url in (LOCAL, 'https://api.openai.com/v1', 'https://openrouter.ai/api/v1', REMOTE):
        cases.append(_case('no provider %s' % url, {'default': 'm', 'base_url': url}, {'base_url': url, 'model': 'm', 'api_key': 'sk-test-1'}))
        cases.append(_case('no provider %s; aux without key' % url, {'default': 'm', 'base_url': url}, {'base_url': url, 'model': 'm'}))
    cases.append(_case('codex main + every route local', {'default': 'gpt-5.5', 'provider': 'openai-codex', 'base_url':
                                                          'https://chatgpt.com/backend-api/codex'},
                       {'provider': 'custom', 'base_url': LOCAL, 'model': 'm'}, providers={'gpu-box': {'base_url': LOCAL}},
                       cron='custom:gpu-box'))
    return cases


def host(url):
    try:
        return urlsplit(str(url)).netloc.lower() or None
    except ValueError:
        return None


@unittest.skipUnless(_hermes_available(), 'needs hermes-agent on sys.path (PYTHONPATH=<hermes-agent>, Hermes Python)')
class AgainstHermesResolvers(unittest.TestCase):
    def test_sidecar_resolves_only_where_hermes_sends_to_the_same_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            (scratch / 'os-home').mkdir()
            (scratch / 'tmp').mkdir()
            catalog = _run(None, 0, scratch)
            cases = corpus(catalog)
            workers = max(2, min(8, (os.cpu_count() or 2)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(lambda item: _run(item[1], item[0] + 1, scratch), enumerate(cases)))
        counts = {'cases': len(cases), 'routes': 0, 'same_host': 0, 'sidecar_refuses': 0, 'hermes_sends_nothing': 0}
        mismatches = []
        for result in results:
            for key, hermes in result['hermes'].items():
                counts['routes'] += 1
                sidecar = result['sidecar'].get(key, 'REFUSED:missing')
                if sidecar.startswith('REFUSED:'):
                    counts['sidecar_refuses'] += 1
                elif not hermes or str(hermes).startswith('ERROR '):
                    counts['hermes_sends_nothing'] += 1
                elif host(sidecar) == host(hermes):
                    counts['same_host'] += 1
                else:
                    mismatches.append((result['name'], key, sidecar, hermes))
        report = os.environ.get('SIDECAR_DIFF_REPORT')
        if report:
            Path(report).write_text(json.dumps({'counts': counts, 'mismatches': mismatches, 'results': results}, indent=1),
                                    encoding='utf-8')
        print('differential: %s; mismatches %d' % (json.dumps(counts), len(mismatches)))
        self.assertEqual(mismatches, [])
        self.assertGreater(counts['same_host'], 100, 'the corpus must actually compare resolved routes')


if __name__ == '__main__':
    unittest.main()
