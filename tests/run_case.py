#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run a unittest script with execution accounting and inherited terminal streams."""
import json,runpy,sys,unittest
from pathlib import Path

def main():
    output=Path(sys.argv[1]);script=Path(sys.argv[2]).resolve();sys.argv=sys.argv[2:];sys.path.insert(0,str(script.parent));rows=[];original=unittest.TextTestRunner.run
    def recorded(runner,test):
        result=original(runner,test);rows.append({'tests_run':result.testsRun,'skipped':len(result.skipped),'failures':len(result.failures),'errors':len(result.errors)});return result
    unittest.TextTestRunner.run=recorded
    try:runpy.run_path(str(script),run_name='__main__')
    finally:
        unittest.TextTestRunner.run=original;output.write_text(json.dumps({'runs':rows})+'\n')
if __name__=='__main__':main()
