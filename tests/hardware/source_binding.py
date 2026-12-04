# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,re
from paths import ROOT,TARGET

def plugin_source_digest(name):
    files=[ROOT/'build.py',ROOT/'source_binding.py',ROOT/'plugins'/(name+'.c'),ROOT/'vendor/lab/standalone/build.py']+[p for p in (ROOT/'vendor/lab/standalone/firmware').rglob('*') if p.is_file() and (p.suffix=='.h' or p.name=='plugin.ld')]+[p for p in (TARGET/'third_party/monocypher').glob('*') if p.is_file() and p.suffix in ('.c','.h') and name=='sha512'];files += [TARGET/'firmware'/n for n in ('hardware.c','flash_io.c','key.h','release.h')] if name in ('hardening','stack_probe') else [];files += [TARGET/'firmware/shared_runtime.h']+[p for p in (TARGET/'third_party/tinycrypt/include').rglob('*.h')]+[p for p in (TARGET/'third_party/mbedtls/include').rglob('*.h')] if name=='shared_probe' else [];files += [ROOT/'plugins/flashio.c'] if name=='lab_restore' else [];h=hashlib.sha256()
    includes=(TARGET/'firmware',TARGET/'third_party/mbedtls/include',TARGET/'third_party/tinycrypt/include',TARGET/'third_party/monocypher',ROOT/'vendor/lab/standalone/firmware');pending=list(files);files=set()
    while pending:
        p=pending.pop().resolve()
        if p in files:continue
        files.add(p)
        if p.suffix not in ('.c','.h','.inc'):continue
        for name in re.findall(r'^\s*#\s*include\s*"([^"\n]+)"',p.read_text(),re.M):
            for folder in (p.parent,*includes):
                header=(folder/name).resolve()
                if header.is_file() and header.is_relative_to(TARGET):pending.append(header);break
    for p in sorted(files):h.update(p.relative_to(TARGET).as_posix().encode()+b'\0'+hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()
