"""Ensure tools/test_check_stack.py runs as part of CI infra/tests discovery."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_SCRIPT = ROOT / "tools" / "test_check_stack.py"
_SPEC = importlib.util.spec_from_file_location("rodie_test_check_stack", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules["rodie_test_check_stack"] = _MOD
_SPEC.loader.exec_module(_MOD)

StackSizesTests = _MOD.StackSizesTests
FallbackPrologueTests = _MOD.FallbackPrologueTests
