# SPDX-License-Identifier: GPL-3.0-or-later
"""Use the diagnostic runner's installation evidence policy."""
import importlib.util
from pathlib import Path

_spec=importlib.util.spec_from_file_location('_u2cdkey_hardware_gate',Path(__file__).resolve().parents[1]/'tests/hardware/preinstall_gate.py')
_gate=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_gate)
REQUIRED=_gate.REQUIRED
evaluate=_gate.evaluate
