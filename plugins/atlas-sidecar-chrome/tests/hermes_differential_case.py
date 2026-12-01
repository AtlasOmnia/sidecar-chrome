# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Differential probe for test_r37_differential.py, run as a separate process with Hermes's own Python.

One case per process: the case (JSON on stdin) is written as ``$HERMES_HOME/config.yaml`` in a scratch home, every
API-key provider gets a fake key, Codex gets a fake login, and every socket is blocked before Hermes is imported, so
nothing is sent anywhere. Prints one ``RESULT`` JSON line: Sidecar's endpoint for each probed route next to the base
URL Hermes's own resolvers produce (``resolve_runtime_provider`` for the main model, cron and fallbacks;
``resolve_provider_client`` for an auxiliary task). Never prints a key. ``--catalog`` prints the provider ids and
aliases to build the corpus from."""
import base64
import importlib.util
import json
import os
import socket
import sys
import time


def _blocked(*_a, **_k):
    raise OSError('network blocked by the differential probe')


socket.socket.connect = _blocked
socket.socket.connect_ex = _blocked
socket.create_connection = _blocked
socket.getaddrinfo = _blocked

FAKE_KEY = 'sk-test-' + '0' * 40
HERE = os.path.dirname(os.path.abspath(__file__))


def _locality():
    spec = importlib.util.spec_from_file_location('sidecar_locality_probe', os.path.join(HERE, '..', 'locality.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fake_credentials(home):
    from hermes_cli import auth
    import providers as hermes_providers
    names = set()
    for pid in auth.BUILTIN_PROVIDER_IDS:
        row = dict.get(auth.PROVIDER_REGISTRY, pid)
        names.update(getattr(row, 'api_key_env_vars', None) or ())
    for profile in hermes_providers.bundled_profiles():
        names.update(getattr(profile, 'env_vars', None) or ())
    for name in names | {'OPENROUTER_API_KEY', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY'}:
        if name.endswith(('_KEY', '_TOKEN')):
            os.environ[name] = FAKE_KEY
    # A Codex login that never needs refreshing (fake JWT, expiry far ahead), in the scratch home only.
    claims = base64.urlsafe_b64encode(json.dumps({'exp': int(time.time()) + 10 ** 7}).encode()).decode().rstrip('=')
    token = 'e30.' + claims + '.sig'
    store = {'version': 1, 'providers': {'openai-codex': {'tokens': {'access_token': token, 'refresh_token': 'fake-refresh'},
                                                         'last_refresh': '2026-01-01T00:00:00Z'}}}
    with open(os.path.join(home, 'auth.json'), 'w', encoding='utf-8') as fh:
        json.dump(store, fh)


def _short(exc):
    return 'ERROR ' + type(exc).__name__ + ': ' + ' '.join(str(exc).split())[:160]


def _client_base(client):
    seen, obj = set(), client
    while obj is not None and id(obj) not in seen:
        seen.add(id(obj))
        base = getattr(obj, 'base_url', None)
        if base:
            return str(base)
        obj = next((getattr(obj, n) for n in ('_real_client', 'real_client', '_client', 'client') if getattr(obj, n, None) is not None), None)
    return None


def catalog():
    loc = _locality()
    cat = loc.hermes_catalog()
    from hermes_cli import auth
    print('RESULT ' + json.dumps({'providers': {k: list(v) for k, v in cat.providers.items()}, 'aliases': cat.aliases,
                                  'other_names': sorted(getattr(cat, 'other_names', ())), 'all_aliases': sorted(auth._PROVIDER_ALIASES)}))


def run(case):
    home = os.environ['HERMES_HOME']
    import yaml
    with open(os.path.join(home, 'config.yaml'), 'w', encoding='utf-8') as fh:
        yaml.safe_dump(case['config'], fh)
    out = {'name': case['name']}
    try:
        _fake_credentials(home)
    except Exception as exc:  # noqa: BLE001
        out['setup_error'] = _short(exc)
    loc = _locality()
    value = loc.resolve_routes(case['config'], default_aux=(), home=home)
    out['complete'] = value['complete']
    out['sidecar'] = {r['key']: r['endpoint'] or 'REFUSED:' + str(r.get('reason')) for r in value['routes']}
    try:
        import hermes_cli.left_core_migration as lcm
        lcm.recover_for_provider = lambda *a, **k: None
    except Exception:  # noqa: BLE001
        pass
    hermes = {}
    from hermes_cli.runtime_provider import resolve_runtime_provider
    for key in case.get('probe', ()):
        try:
            if key == 'model':
                hermes[key] = resolve_runtime_provider().get('base_url')
            elif key == 'cron.model_provider':
                hermes[key] = resolve_runtime_provider(requested=case['config']['cron']['model_provider']).get('base_url')
            elif key == 'fallback_providers[0]':
                from hermes_cli.fallback_config import fallback_entry_runtime_kwargs
                entry = case['config']['fallback_providers'][0]
                entry = entry if isinstance(entry, dict) else {'provider': entry}
                hermes[key] = resolve_runtime_provider(**fallback_entry_runtime_kwargs(entry)).get('base_url')
            elif key.startswith('auxiliary.'):
                from agent import auxiliary_client as ac
                task = key.split('.', 1)[1]
                resolved = ac._resolve_task_provider_model(task)
                client, _model = ac.resolve_provider_client(resolved[0], model=resolved[1], explicit_base_url=resolved[2],
                                                            explicit_api_key=resolved[3], api_mode=resolved[4], task=task)
                hermes[key] = _client_base(client) if client is not None else None
        except BaseException as exc:  # noqa: BLE001 - Hermes refusing or failing is a result, not a crash
            hermes[key] = _short(exc)
    out['hermes'] = hermes
    print('RESULT ' + json.dumps(out))


if __name__ == '__main__':
    if sys.argv[1:] == ['--catalog']:
        catalog()
    else:
        run(json.loads(sys.stdin.read()))
