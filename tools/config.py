# SPDX-License-Identifier: GPL-3.0-or-later
import os,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
WORKSPACE=Path(os.environ.get('U2C_WORKSPACE',ROOT/'workspace')).expanduser().resolve()
BUILD=Path(os.environ.get('U2C_BUILD',WORKSPACE/'build/firmware')).expanduser().resolve()
HW_BUILD=Path(os.environ.get('U2C_HARDWARE_BUILD',WORKSPACE/'build/hardware')).expanduser().resolve()
SDK=Path(os.environ.get('U2C_SDK',WORKSPACE/'deps/tc_platform_sdk')).expanduser().resolve()
_gcc=shutil.which('tc32-elf-gcc')
TC=Path(os.environ.get('U2C_TC',Path(_gcc).parent if _gcc else WORKSPACE/'deps/tc32/bin')).expanduser().resolve()
