# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib
from paths import ROOT,TARGET

def plugin_source_digest(name):
    files=[ROOT/'build.py',ROOT/'source_binding.py',ROOT/'plugins'/(name+'.c'),ROOT/'vendor/lab/standalone/build.py']+[p for p in (ROOT/'vendor/lab/standalone/firmware').rglob('*') if p.is_file() and (p.suffix=='.h' or p.name=='plugin.ld')]+[p for p in (TARGET/'third_party/monocypher').glob('*') if p.is_file() and p.suffix in ('.c','.h') and name=='sha512'];h=hashlib.sha256()
    for p in sorted(files):h.update(p.relative_to(TARGET).as_posix().encode()+b'\0'+hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()
