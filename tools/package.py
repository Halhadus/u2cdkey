#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Archive committed source; workspace keys, backups and generated firmware are excluded."""
import argparse,subprocess
from pathlib import Path
from config import ROOT,WORKSPACE
from build import release_version
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=WORKSPACE/'packages'/('u2cdkey-'+release_version()+'.zip'));a=p.parse_args();a.output.parent.mkdir(parents=True,exist_ok=True);subprocess.run(['git','-C',str(ROOT),'archive','--format=zip','--prefix=u2cdkey/','--output',str(a.output.resolve()),'HEAD'],check=True);print(a.output.resolve())
