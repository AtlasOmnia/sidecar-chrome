#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Sidecar for Chrome script client: entry point for a Hermes profile's own scripts (no model).

Python::

    import sys; sys.path.insert(0, "<this folder>")
    import atlas_sidecar_chrome_client as sidecar
    client = sidecar.SidecarClient()                 # profile from $HERMES_HOME; one session per client
    print(client.call("chrome_tabs_list", {}))

Any language (JSON in, JSON out)::

    python3 atlas_sidecar_chrome_client.py call chrome_tabs_list '{}' --session "$RUN"

Every call follows the cron rules and needs "Scripts may use this Chrome" on for the profile in the
Sidecar panel. Exit codes: 0 ok, 1 refused or failed, 2 bad usage, 3 Sidecar not reachable.
See the README section "Using Sidecar from scripts". Stdlib only.
"""
import importlib
import importlib.util
from pathlib import Path
import sys

_HERE = Path(__file__).resolve().parent
_PACKAGE = '_atlas_sidecar_chrome_script'   # never the name Hermes's loader gives the plugin


def _load():
    module = sys.modules.get(_PACKAGE)
    if module is None:
        spec = importlib.util.spec_from_file_location(_PACKAGE, _HERE / '__init__.py',
                                                      submodule_search_locations=[str(_HERE)])
        module = importlib.util.module_from_spec(spec)
        sys.modules[_PACKAGE] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            sys.modules.pop(_PACKAGE, None)
            raise
    return importlib.import_module(_PACKAGE + '.client')


_client = _load()
SidecarClient = _client.SidecarClient
UsageError = _client.UsageError
call = _client.call
new_session = _client.new_session
exit_code = _client.exit_code
main = _client.main
EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_UNAVAILABLE = (_client.EXIT_OK, _client.EXIT_REFUSED, _client.EXIT_USAGE,
                                                        _client.EXIT_UNAVAILABLE)

if __name__ == '__main__':
    sys.exit(main())
