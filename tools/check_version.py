#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Require monotonic CTAP firmwareVersion when target source changes."""
import argparse,re,subprocess
from config import ROOT
p=argparse.ArgumentParser();p.add_argument('--base');a=p.parse_args()
def git(*args):return subprocess.check_output(['git','-C',str(ROOT),*args],text=True).strip()
parents=git('rev-list','--parents','-n','1','HEAD').split();base=a.base or (parents[1] if len(parents)>1 else None)
def version(text):
    m=re.search(r'#define CTAP_FIRMWARE_VERSION 0x([0-9a-fA-F]{8})u',text) or re.search(r'#define FIRMWARE_VERSION 0x([0-9a-fA-F]{6})',text)
    if not m:raise ValueError('Missing firmware version')
    return int(m[1],16)
if base:
    if not re.fullmatch('[0-9a-fA-F]{40,64}',base):raise ValueError('Base must be a complete commit SHA')
    changed=git('diff','--name-only',base,'HEAD').splitlines();target=[x for x in changed if x.startswith(('firmware/','third_party/')) or x in ('tools/build.py','tools/sdk_pm.py','tools/config.py','tools/optimization.py')]
    if target and version(git('show','HEAD:firmware/release.h'))<=version(git('show',base+':firmware/release.h')):raise SystemExit('Increase CTAP_FIRMWARE_VERSION for target changes; signed update counters are separate.')
print('Firmware version policy passed')
