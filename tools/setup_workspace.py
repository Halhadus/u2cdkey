#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,os,subprocess,sys,venv
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser(description='Install the build tools and Python environment.');p.add_argument('--workspace',type=Path,default=Path(os.environ.get('U2C_WORKSPACE',ROOT/'workspace')));p.add_argument('--skip-deps',action='store_true');a=p.parse_args();w=a.workspace.expanduser().resolve()
    if w==ROOT or (w.is_relative_to(ROOT) and not w.is_relative_to(ROOT/'workspace')):raise ValueError('Use workspace/ or a directory outside the source tree')
    os.umask(0o077);w.mkdir(parents=True,exist_ok=True);env=w/'env/venv'
    if not (env/'bin/python').exists():venv.EnvBuilder(with_pip=True).create(env)
    python=env/'bin/python';subprocess.run([str(python),'-m','pip','install','-r',str(ROOT/'requirements.txt')],check=True)
    args=[str(python),str(ROOT/'tools/cli.py'),'--workspace',str(w),'setup']
    if a.skip_deps:args+=['--skip-deps']
    subprocess.run(args,check=True)
if __name__=='__main__':main()
