#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""OpenSSH FIDO registration and signed-file verification with synthetic keys."""
import os,shutil,subprocess
from pathlib import Path
def exercise(folder,device=None):
    binary=shutil.which('ssh-keygen')
    if not binary:return {'status':'unavailable','reason':'ssh-keygen is not installed'}
    folder=Path(folder);folder.mkdir(parents=True,exist_ok=True,mode=0o700);askpass=folder/'askpass';askpass.write_text('#!/bin/sh\nprintf "%s\\n" 123456\n');askpass.chmod(0o700);env={**os.environ,'SSH_ASKPASS':str(askpass),'SSH_ASKPASS_REQUIRE':'force','DISPLAY':os.environ.get('DISPLAY') or ':0'};rows=[]
    for algorithm in ('ed25519-sk','ecdsa-sk'):
        key=folder/algorithm;message=folder/(algorithm+'.message');allowed=folder/(algorithm+'.allowed');message.write_bytes(b'U2CDKey OpenSSH FIDO integration\n');args=[binary,'-q','-t',algorithm,'-f',str(key),'-N','','-C','u2cdkey-test','-O','verify-required','-O','application=ssh:u2cdkey-test']
        for path in (key,key.with_suffix('.pub'),Path(str(message)+'.sig')):path.unlink(missing_ok=True)
        if device:args+=['-O','device='+os.fsdecode(device)]
        subprocess.run(args,env=env,check=True,timeout=45);subprocess.run([binary,'-Y','sign','-f',str(key),'-n','file',str(message)],env=env,check=True,timeout=45);allowed.write_text('u2cdkey-test '+key.with_suffix('.pub').read_text())
        with message.open('rb') as f:subprocess.run([binary,'-Y','verify','-f',str(allowed),'-I','u2cdkey-test','-n','file','-s',str(message)+'.sig'],stdin=f,check=True,timeout=15)
        rows.append({'algorithm':algorithm,'pin_uv_required':True,'file_signature_verified':True})
    return {'status':'passed','checks':rows}
