# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Differential probe for test_r37_differential.py, run as a separate process with Hermes's own Python.

One case per process: the case (JSON on stdin) is written as ``$HERMES_HOME/config.yaml`` in a scratch home, every
API-key provider gets a fake key, Codex gets a fake login, and every socket is blocked before Hermes is imported, so
nothing is sent anywhere. Prints one ``RESULT`` JSON line: Sidecar's endpoint for each probed route next to the base
URL Hermes's own resolvers produce (``resolve_runtime_provider`` for the main model, cron and fallbacks;
``resolve_provider_client`` for an auxiliary task). For an auxiliary task it also follows Hermes's call path: the client
``_resolve_call_client(task, main_runtime=None)`` builds (as ``call_llm`` callers without a session do) and every
candidate the fallback ladder (``_ladder_provider_fallback``) offers after that client fails. ``mode`` sets the
credentials: ``all`` (every provider has a key, Codex a login), ``withhold`` (the same without the auxiliary route's own
credential) or ``extra`` (only an OpenRouter key and a Nous Portal login, neither configured). Never prints a key. ``--catalog`` prints the provider ids and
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


def _env_names(pid):
    from hermes_cli import auth
    import providers as hermes_providers
    names = set(getattr(dict.get(auth.PROVIDER_REGISTRY, pid), 'api_key_env_vars', None) or ())
    for profile in hermes_providers.bundled_profiles():
        if pid is None or getattr(profile, 'name', None) == pid:
            names.update(getattr(profile, 'env_vars', None) or ())
    return names


def _own_provider(config):
    """The canonical id of the auxiliary route's own provider (the main model's for provider: main)."""
    from hermes_cli import auth
    spec = ((config.get('auxiliary') or {}).get('compression') or {})
    name = str(spec.get('provider') or '').strip().lower()
    if name == 'main':
        name = str((config.get('model') or {}).get('provider') or '').strip().lower()
    return auth._PROVIDER_ALIASES.get(name, name)


def _fake_credentials(home, mode='all', config=None):
    from hermes_cli import auth
    claims = base64.urlsafe_b64encode(json.dumps({'exp': int(time.time()) + 10 ** 7}).encode()).decode().rstrip('=')
    token = 'e30.' + claims + '.sig'
    store = {'version': 1, 'providers': {}}
    if mode == 'extra':
        # Discovery bait: an OpenRouter key and a Nous Portal login that no route names.
        os.environ['OPENROUTER_API_KEY'] = FAKE_KEY
        store['providers']['nous'] = {'agent_key': token, 'agent_key_expires_at': time.time() + 10 ** 7,
                                      'inference_base_url': 'https://inference-api.nousresearch.com/v1',
                                      'tokens': {'access_token': token, 'refresh_token': 'fake-refresh'}}
    else:
        names = set()
        for pid in auth.BUILTIN_PROVIDER_IDS:
            names |= _env_names(pid)
        names |= _env_names(None) | {'OPENROUTER_API_KEY', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY'}
        own = _own_provider(config or {}) if mode == 'withhold' else None
        if own:
            names -= _env_names(own)
            if own == 'openai':
                names.discard('OPENAI_API_KEY')
        for name in names:
            if name.endswith(('_KEY', '_TOKEN')):
                os.environ[name] = FAKE_KEY
        if own != 'openai-codex':
            # A Codex login that never needs refreshing (fake JWT, expiry far ahead), in the scratch home only.
            store['providers']['openai-codex'] = {'tokens': {'access_token': token, 'refresh_token': 'fake-refresh'},
                                                  'last_refresh': '2026-01-01T00:00:00Z'}
    with open(os.path.join(home, 'auth.json'), 'w', encoding='utf-8') as fh:
        json.dump(store, fh)


def _call_path(task):
    """Hosts Hermes's call path reaches for an auxiliary task: the client ``_resolve_call_client`` builds with no session
    runtime, then every candidate of the fallback ladder after that client times out (each candidate fails in turn)."""
    from agent import auxiliary_client as ac
    ac._client_cache.clear()
    ac._aux_unhealthy_until.clear()
    rp, rm, rbu, rak, ram = ac._resolve_task_provider_model(task)
    try:
        res = ac._resolve_call_client(task, provider=None, model=None, base_url=None, api_key=None, resolved_provider=rp,
                                      resolved_model=rm, resolved_base_url=rbu, resolved_api_key=rak, resolved_api_mode=ram,
                                      main_runtime=None, async_mode=False)
    except BaseException as exc:  # noqa: BLE001 - no client at all: Hermes sends nothing
        return _short(exc), []
    call = _client_base(res.client)
    route = ac._LadderRoute(res.client, task, '', False, call or '', res.resolved_provider, rm, rbu, rak, ram,
                            res.final_model, None, {}, 30.0)
    ladder = []
    gen = ac._ladder_provider_fallback(ac._failure(route, TimeoutError('timed out')), route, rung_spent=True)
    try:
        step = next(gen)
        while True:
            ladder.append(_client_base(step.args[0]))
            step = gen.send(None)
    except StopIteration:
        pass
    return call, ladder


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
    mode = case.get('mode', 'all')
    out = {'name': case['name'], 'mode': mode}
    try:
        _fake_credentials(home, mode, case['config'])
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
    hermes, calls = {}, {}
    from hermes_cli.runtime_provider import resolve_runtime_provider
    for key in case.get('probe', ()):
        if key.startswith('auxiliary.'):
            try:
                calls[key] = _call_path(key.split('.', 1)[1])
            except BaseException as exc:  # noqa: BLE001 - a harness failure is reported, and the test fails on it
                calls[key] = ('HARNESS ' + _short(exc), [])
        if mode != 'all':
            continue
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
    out['calls'] = calls
    print('RESULT ' + json.dumps(out))


if __name__ == '__main__':
    if sys.argv[1:] == ['--catalog']:
        catalog()
    else:
        run(json.loads(sys.stdin.read()))
