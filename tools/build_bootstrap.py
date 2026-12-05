#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile and validate the first-install SRAM writer without a resident Lab ELF dependency."""
import importlib.util,json,os
from config import ROOT,WORKSPACE,BUILD,SDK,TC

def main():
    os.environ.setdefault('U2C_SDK',str(SDK));os.environ.setdefault('U2C_TC',str(TC));os.environ.setdefault('U2C_LAB_BUILD',str(WORKSPACE/'build/lab'));spec=importlib.util.spec_from_file_location('bootstrap_lab_builder',ROOT/'tests/hardware/vendor/lab/standalone/build.py');lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab);out=BUILD/'bootstrap';lab.build(out,ROOT/'tools/bootstrap.c',('flash','flash/flash_mid1160c8'),imports=False,quiet=True);meta=json.loads((out/'manifest.json').read_text());image=(out/'plugin.bin').read_bytes();reconstructed,_=lab.elf_image(out/'plugin.elf',True)
    if meta['size']>4096 or image!=reconstructed or 'firmware_sha256' in meta:raise ValueError('Bootstrap must fit a self-contained 4KiB SRAM program')
    print('Self-contained bootstrap verified:',meta['size'],'bytes')
if __name__=='__main__':main()
