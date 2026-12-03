# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,json,os,shutil,subprocess,sys,tarfile,tempfile,urllib.request
from pathlib import Path
from config import ROOT,WORKSPACE,BUILD,HW_BUILD,SDK,TC
SDK_COMMIT='19fbf0cd289e558a4c299734380746e91ebdcd3f'
TOOLCHAIN_URL='https://doc.telink-semi.cn/tools/vsc/linux/toolchains/tc32_130_Linux.tar.xz'
TOOLCHAIN_SHA256='2e0b68634c6eca40f660b934665506f6295b03a8fc3c0019aaca19e620de0b59'
def path(value):return Path(value).expanduser().resolve()
def private_path(value):
    p=path(value)
    if p==ROOT or (p.is_relative_to(ROOT) and not p.is_relative_to(WORKSPACE)):raise ValueError('Private files inside the source tree must be in the workspace')
    p.parent.mkdir(parents=True,exist_ok=True,mode=0o700);return p
def write_json(p,value):
    p=path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_name(p.name+'.tmp');fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as f:json.dump(value,f,indent=2);f.write('\n')
    os.replace(tmp,p)
def initialize():
    if WORKSPACE==ROOT or (WORKSPACE.is_relative_to(ROOT) and not WORKSPACE.is_relative_to(ROOT/'workspace')):raise ValueError('Use workspace/ or a directory outside the source tree')
    os.umask(0o077)
    for folder in ('env','deps','keys/owner','keys/update','keys/delegations','backups/original','backups/device','build/firmware','build/hardware','build/lab','packages','reports','state'):(WORKSPACE/folder).mkdir(parents=True,exist_ok=True,mode=0o700)
    cfg=WORKSPACE/'state/config.json'
    if not cfg.exists():write_json(cfg,{'schema':1,'owner_private':'keys/owner/owner-private.pem','owner_public':'keys/owner/owner-public.pem','original_backup':None,'hardware_report':'reports/preinstall.json'})
    return load_config()
def load_config():
    p=WORKSPACE/'state/config.json'
    return json.loads(p.read_text()) if p.exists() else {}
def configured(key,override=None):
    value=override if override is not None else load_config().get(key)
    if not value:raise ValueError('Configure '+key+' or pass an explicit path')
    p=Path(value).expanduser();return (p if p.is_absolute() or override is not None else WORKSPACE/p).resolve()
def run(script,*args):
    temporary=WORKSPACE/'state/tmp';temporary.mkdir(parents=True,exist_ok=True,mode=0o700)
    env={**os.environ,'TMPDIR':str(temporary),'U2C_WORKSPACE':str(WORKSPACE),'U2C_BUILD':str(BUILD),'U2C_HARDWARE_BUILD':str(HW_BUILD),'U2C_SDK':str(SDK),'U2C_TC':str(TC),'U2C_LAB_BUILD':str(WORKSPACE/'build/lab')}
    subprocess.run([sys.executable,str(script),*map(str,args)],cwd=ROOT,env=env,check=True)
def dependencies():
    initialize();cache=WORKSPACE/'deps/cache';cache.mkdir(exist_ok=True)
    if not (SDK/'.git').exists():
        if SDK.exists() and any(SDK.iterdir()):raise ValueError('SDK destination is not an empty Git checkout')
        subprocess.run(['git','clone','https://github.com/telink-semi/tc_platform_sdk.git',str(SDK)],check=True);subprocess.run(['git','-C',str(SDK),'checkout','--detach',SDK_COMMIT],check=True)
    if subprocess.check_output(['git','-C',str(SDK),'rev-parse','HEAD'],text=True).strip()!=SDK_COMMIT:raise ValueError('Pinned SDK commit mismatch; existing checkout was left unchanged')
    subprocess.run(['git','-C',str(SDK),'diff','--exit-code','HEAD','--','chip/B87','common','demo/vendor/common/B87'],check=True)
    if not (TC/'tc32-elf-gcc').exists():
        if TC!=WORKSPACE/'deps/tc32/bin':raise ValueError('Explicit toolchain path does not contain tc32-elf-gcc')
        archive=cache/'tc32_130_Linux.tar.xz'
        if not archive.exists():
            temporary=archive.with_suffix('.part')
            with urllib.request.urlopen(TOOLCHAIN_URL,timeout=60) as src,temporary.open('wb') as dst:shutil.copyfileobj(src,dst)
            if hashlib.sha256(temporary.read_bytes()).hexdigest()!=TOOLCHAIN_SHA256:raise ValueError('Toolchain download SHA256 mismatch')
            os.replace(temporary,archive)
        if hashlib.sha256(archive.read_bytes()).hexdigest()!=TOOLCHAIN_SHA256:raise ValueError('Cached toolchain SHA256 mismatch')
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                p=Path(member.name)
                if p.is_absolute() or '..' in p.parts or not p.parts or p.parts[0]!='tc32' or member.isdev():raise ValueError('Unsafe toolchain archive member')
                if member.issym() or member.islnk():
                    link=Path(member.linkname)
                    if link.is_absolute() or '..' in link.parts:raise ValueError('Unsafe toolchain archive link')
            tar.extractall(WORKSPACE/'deps',filter='data')
    version=subprocess.check_output([str(TC/'tc32-elf-gcc'),'--version'],text=True)
    if '4.5.1' not in version:raise ValueError('Expected pinned TC32 GCC4.5.1')
    return {'sdk_commit':SDK_COMMIT,'sdk':str(SDK),'toolchain':str(TC),'toolchain_archive_sha256':TOOLCHAIN_SHA256}
def import_backup(source):
    initialize();data=path(source).read_bytes()
    if len(data)!=0x20000 or data[8:12]!=b'KNLT':raise ValueError('Expected full128KiB receiver Flash backup with KNLT root header')
    digest=hashlib.sha256(data).hexdigest();dest=WORKSPACE/'backups/original'/('receiver-'+digest[:16]+'.bin')
    if dest.exists():
        if dest.read_bytes()!=data:raise ValueError('Backup filename collision')
    else:
        with dest.open('xb') as f:os.chmod(dest,0o600);f.write(data)
    write_json(Path(str(dest)+'.json'),{'target':'dongle','size':len(data),'sha256':digest});cfg=load_config();cfg['original_backup']=str(dest);write_json(WORKSPACE/'state/config.json',cfg);return {'path':str(dest),'sha256':digest}
def candidate_binding():
    from build import source_digest
    meta=json.loads((BUILD/'manifest.json').read_text())
    if meta['source_tree_sha256']!=source_digest():raise ValueError('Current source differs from built candidate')
    files=[p for folder in ('firmware','third_party/mbedtls','third_party/tinycrypt','third_party/monocypher','third_party/bearssl') for p in (ROOT/folder).rglob('*') if p.is_file()]+[ROOT/'tools'/name for name in ('build.py','sdk_pm.py','config.py','optimization.py')];HW_BUILD.mkdir(parents=True,exist_ok=True);write_json(HW_BUILD/'candidate-manifest.json',meta);write_json(HW_BUILD/'candidate-sources.json',{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)})
def lab_assets():
    folder=WORKSPACE/'build/lab/standalone'
    if not (folder/'application.bin').exists():run(ROOT/'tests/hardware/vendor/lab/standalone/build.py','--output',folder)
    if hashlib.sha256((folder/'application.bin').read_bytes()).hexdigest()!='cd33479dab17d9f137fbc2edf402cc3df417e33a34cac2d99867162edf250c0b':raise ValueError('Lab bridge differs from the pinned ABI7 image; rebuild/review before provisioning')
    return folder

def hardware_assets(rebuild=False):
    hw=ROOT/'tests/hardware';lab_assets()
    if rebuild or not (HW_BUILD/'runtimes.json').exists():run(hw/'build.py');run(hw/'build_runtime.py')
    candidate_binding();run(hw/'verify.py')
