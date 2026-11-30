# SPDX-License-Identifier: GPL-3.0-or-later
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
TARGET=ROOT.parents[1]
sys.path.append(str(TARGET/'tools'))
from config import HW_BUILD,BUILD,WORKSPACE
LAB=ROOT/'vendor/lab'
