# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Read-only check of where Sidecar for Chrome keeps its secret state, runnable without Hermes.

    python -B plugins/atlas-sidecar-chrome/doctor.py [--hermes-home PATH] [--profile NAME] [--json]

``--hermes-home`` defaults to HERMES_HOME, else ``~/.hermes`` (macOS/Linux) or ``%LOCALAPPDATA%\\hermes``
(Windows). It prints the chosen state location and PASS/FAIL per check (the same rules the plugin
enforces before writing a secret) and exits 0 when every check passes, 1 otherwise. It creates,
writes, re-permissions and deletes nothing (``-B`` also keeps Python from writing bytecode). Inside
Hermes the same report is ``/sidecar-chrome doctor``.
"""
import argparse
import importlib
import json
import os
from pathlib import Path
import sys
import types


def _location_module():
    """This folder's modules as a package, without running the plugin's __init__ (no Hermes needed)."""
    name = '_sidecar_chrome_doctor'
    if name not in sys.modules:
        package = types.ModuleType(name)
        package.__path__ = [str(Path(__file__).resolve().parent)]
        sys.modules[name] = package
    return importlib.import_module(name + '.location')


def _default_home():
    if os.environ.get('HERMES_HOME'):
        return Path(os.environ['HERMES_HOME'])
    if os.name == 'nt':
        return _location_module().local_appdata() / 'hermes'
    return Path(os.path.expanduser('~')) / '.hermes'


def _root(home):
    try:
        from hermes_constants import get_default_hermes_root
        return Path(get_default_hermes_root(home=home))
    except (ImportError, TypeError):
        return home.parent.parent if home.parent.name == 'profiles' else home


def main(argv=None):
    parser = argparse.ArgumentParser(description='Read-only check of Sidecar for Chrome state privacy.')
    parser.add_argument('--hermes-home', help='Hermes home (a profile home or the root); default HERMES_HOME')
    parser.add_argument('--profile', help='Hermes profile name; default derived from the home')
    parser.add_argument('--json', action='store_true', help='print the report as JSON')
    args = parser.parse_args(argv)
    location_module = _location_module()
    home = Path(os.path.abspath(args.hermes_home)) if args.hermes_home else _default_home()
    profile = args.profile or (home.name if home.parent.name == 'profiles' else 'default')
    try:
        location = location_module.state_location(home, _root(home), profile)
    except OSError:   # R3 B3: the Windows root id needs the Hermes home folder itself (read-only handle)
        print('Sidecar for Chrome state check: the Hermes home ' + str(_root(home)) + ' could not be read, so its '
              'state folder cannot be found. Nothing was changed.')
        return 1
    report = location_module.doctor_report(location)
    print(json.dumps(report, indent=2) if args.json else location_module.doctor_text(report))
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
