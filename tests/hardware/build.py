#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import importlib.util,json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE

from source_binding import plugin_source_digest

def build_all():
    spec=importlib.util.spec_from_file_location('pinned_lab_builder',ROOT/'vendor/lab/standalone/build.py');lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
    subprocess.run(['git','-C',str(lab.SDK),'diff','--exit-code','HEAD','--','chip/B87','common','demo/vendor/common/B87','demo/vendor/USB_Demo'],check=True)
    results={}
    for name in ('flash_status','stack_probe','shared_probe','hardening','mapping','trng','p256','edwards','modular','sha512','flashio','lab_restore','capabilities','ic_exec','security','loader','watchdog','rpc_bridge','stages','entry_probe','trace_probe','root_loader'):
        out=HW_BUILD/name;lab.build(out,ROOT/'plugins'/(name+'.c'),imports=False,quiet=True,includes=(TARGET/'firmware',TARGET/'third_party/mbedtls/include',TARGET/'third_party/tinycrypt/include'));results[name]=json.loads((out/'manifest.json').read_text());results[name]['source_tree_sha256']=plugin_source_digest(name);(out/'manifest.json').write_text(json.dumps(results[name],indent=2)+'\n')
    for name in ('power_sleep','power_reset','power_status'):
        out=HW_BUILD/name;lab.build(out,ROOT/'plugins'/(name+'.c'),imports=True,quiet=True);results[name]=json.loads((out/'manifest.json').read_text());results[name]['source_tree_sha256']=plugin_source_digest(name);(out/'manifest.json').write_text(json.dumps(results[name],indent=2)+'\n')
    from build_shared import build as shared_build
    shared_build()
    (HW_BUILD/'plugins.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps({name:meta['size'] for name,meta in results.items()},indent=2))
if __name__=='__main__':build_all()
