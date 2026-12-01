# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Atlas Omnia
"""Pytest only (Hermes never imports this file).

The plugin directory name has hyphens, so pytest cannot derive a package name for its
``__init__.py`` and would import it as a bare ``__init__`` module, where the relative imports
fail. Load the plugin once as a real package (as Hermes's loader does) and let pytest reuse it.
"""
import importlib.util
from pathlib import Path
import sys

_ROOT = Path(__file__).resolve().parent
NAME = 'sidecar_chrome_test_plugin'

if NAME not in sys.modules:
    _spec = importlib.util.spec_from_file_location(NAME, _ROOT / '__init__.py',
                                                   submodule_search_locations=[str(_ROOT)])
    _plugin = importlib.util.module_from_spec(_spec)
    sys.modules[NAME] = _plugin
    _spec.loader.exec_module(_plugin)
sys.modules.setdefault('__init__', sys.modules[NAME])
