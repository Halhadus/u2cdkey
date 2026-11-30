#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and run the automated test suites."""
import argparse,os,sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

def main():
    p=argparse.ArgumentParser();p.add_argument('--full',action='store_true');a=p.parse_args()
    base=Path(os.environ.get('U2C_WORKSPACE',Path(__file__).resolve().parents[1]/'workspace')).expanduser().resolve()
    os.environ['U2C_BUILD']=str(base/('build/ci-target' if a.full else 'build/native'))
    if a.full:os.environ['U2C_HARDWARE_BUILD']=str(base/'build/ci-hardware')
    from config import ROOT,WORKSPACE,BUILD
    import workspace as w
    w.initialize()
    if not a.full:
        sys.path.insert(0,str(ROOT/'tests'));from native_fixtures import prepare
        prepare(BUILD);w.run(ROOT/'tests/run.py','--host-only');return
    w.dependencies();public=WORKSPACE/'keys/owner/ci-public.pem';public.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    w.run(ROOT/'tools/build.py','--owner-public-key',public);w.run(ROOT/'tools/verify_build.py');w.run(ROOT/'tests/run.py');w.hardware_assets(True);w.run(ROOT/'tests/hardware/validate.py')
if __name__=='__main__':main()
