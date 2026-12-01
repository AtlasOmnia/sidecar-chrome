# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Test package setup.

On Windows Sidecar keeps its state under %LOCALAPPDATA% (I3, location.py). Point LOCALAPPDATA at a
throwaway folder inside TEMP for the whole run, so no test ever reads or writes the real per-user
folder. TEMP itself must be private (only you, SYSTEM and Administrators): see docs/testing.md.
"""
import atexit
import os
import shutil
import tempfile

if os.name == 'nt':
    _LOCAL_APPDATA = tempfile.mkdtemp(prefix='sidecar-localappdata-')
    os.environ['LOCALAPPDATA'] = _LOCAL_APPDATA
    atexit.register(shutil.rmtree, _LOCAL_APPDATA, True)
