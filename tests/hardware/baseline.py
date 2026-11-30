#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""One read-only Flash audit and unsigned Lab SRAM hardware check; one JSON report."""
import argparse,datetime,hashlib,json,os,struct,sys,time,traceback
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
sys.path.insert(0,str(ROOT/'vendor/lab/standalone/host'))
from client import Client,u32,words
from runtime import Program
from mapping_result import decode_mapping

def sha(data):return hashlib.sha256(data).hexdigest()
def checked(value,message):
    if not value:raise AssertionError(message)
def private_write(path,data):
    with path.open('xb') as f:os.chmod(path,0o600);f.write(data)
def run(port,output,include_mapping=True):
    report={'version':'1.0.0-preinstall-baseline','timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'flash_writes_requested':False,'hardware_boot_verified':False,'checks':{},'not_tested':['root/stage1 instruction-fetch handoff','Flash erase/program and power-cut recovery','USB HID and FIDO on target','suspend/resume current measurement','SWS lock, OTP and ROM secure-boot enforcement','complete on-target SDK ECDSA sign/verify wrappers','TC32 SHA-512 streaming/finalization wrappers (compression core is tested)']};output.parent.mkdir(parents=True,exist_ok=True)
    def save():
        temp=output.with_suffix(output.suffix+'.tmp');temp.write_text(json.dumps(report,indent=2)+'\n');os.chmod(temp,0o600);os.replace(temp,output)
    save();c=None
    def check(name,fn):
        print(name,flush=True)
        try:
            value=fn();report['checks'][name]={'passed':value.get('passed',True) if isinstance(value,dict) else True,'result':value}
        except Exception as error:
            report['checks'][name]={'passed':False,'error':str(error),'type':type(error).__name__};traceback.print_exc()
            if c is not None:
                try:c.wait_ready(8)
                except Exception as reconnect_error:report['checks'][name]['reconnect_error']=str(reconnect_error)
        save()
    try:
        c=Client(port,timeout=4);identity=c.info();report['identity']=identity;save();checked(identity['abi']==7 and identity['chip']==0x5563fa00 and identity['jedec']==0x1160c8 and identity['ram_size']==32768,'Unexpected chip/Flash/Lab ABI; no native firmware will be uploaded')
        before=c.read_flash(0,0x20000);checked(before==c.read_flash(0,0x20000),'Flash backup reads disagree');backup=Path(os.environ.get('U2C_BACKUP_DIR',output.parent))/('u2c-lab-backup-'+sha(before)[:16]+'.bin')
        if backup.exists():checked(backup.read_bytes()==before,'Existing backup does not match')
        else:private_write(backup,before)
        report['backup']={'path':str(backup),'size':len(before),'sha256':sha(before),'root_sha256':sha(before[:0x6000]),'unit_sha256':sha(before[0x1e000:])};save()
        check('cdc_ping',lambda: {'echo':c.request('ping',b'U2C-HW-CHECK').hex()} if c.request('ping',b'U2C-HW-CHECK')==b'U2C-HW-CHECK' else (_ for _ in ()).throw(AssertionError('Ping mismatch')))
        key=bytes.fromhex('000102030405060708090a0b0c0d0e0f');plain=bytes.fromhex('00112233445566778899aabbccddeeff');cipher=bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
        def aes(op):
            checked(c.request(op,u32(0)+key+plain)==cipher,'NIST AES-128 encrypt mismatch');checked(c.request(op,u32(1)+key+cipher)==plain,'NIST AES-128 decrypt mismatch');return {'vector':'FIPS-197 AES-128','encrypt':True,'decrypt':True}
        check('aes128_hardware',lambda:aes('aes'));check('aes128_dma',lambda:aes('aes_dma'))
        report['resident_imports']={'required':False,'mode':'self-contained SRAM modules; Lab ABI7 API pointers only','observed_bank_sha256':sha(before[0x6000:0x10000])};save()
        def program(name):
            folder=HW_BUILD/name;meta=json.loads((folder/'manifest.json').read_text());checked('firmware_sha256' not in meta,'Unexpected absolute resident imports');return Program(c,folder).load()
        def call(p,data=b''):
            r=p.call(data=data);checked(r['return']==0,'SRAM firmware status '+str(r['return']));return r['data']
        def mapping():
            previous=c.read_memory(0x80063e,2);report['mapping_context']={'ic_base_before':previous.hex(),'boundary_before':c.read_memory(0x80060c,2).hex()};save();r=call(program('mapping'));return decode_mapping(r,before,previous,c.read_memory(0x80063e,2))
        if include_mapping:check('ic_data_mapping',mapping)
        def trng():
            p=program('trng');samples=[];last=None
            for i in range(4):
                r=call(p);n,ones,healthy,address=struct.unpack_from('<4I',r);raw=r[16:];checked(n==192 and len(raw)==192 and healthy==1 and address==0x4400,'Direct RBG timeout/health failure');checked(last!=raw,'Repeated complete RBG sample');last=raw;samples.append({'ones':ones,'sha256':sha(raw)})
            return {'register':hex(address),'samples':samples,'entropy_certification':False}
        check('trng_direct_4400',trng)
        def p256():
            p=program('p256')
            for d in (1,2,0x123456789abcdef):
                r=call(p,d.to_bytes(32,'big'));q=ec.derive_private_key(d,ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:];checked(len(r)==68 and words(r[:4])==[0] and r[4:]==q,'P-256 hardware point multiplication mismatch')
            return {'independent_vectors':3,'reference':'cryptography/OpenSSL P-256'}
        check('p256_hardware_scalar',p256)
        def modular():
            p=program('modular');order=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
            for a,b in ((2,3),(0x123456789abcdef,0xfedcba987654321)):
                r=call(p,b''.join(x.to_bytes(32,'little') for x in (order,a,b)));checked(len(r)==68 and int.from_bytes(r[:4],'little')==0 and int.from_bytes(r[4:36],'little')==a*b%order and int.from_bytes(r[36:68],'little')==pow(a,-1,order),'PKE modmul/inverse mismatch')
            return {'independent_vectors':2,'modulus':'secp256r1 order','operations':['multiply','inverse']}
        check('pke_ecdsa_modular_operations',modular)
        def edwards():
            p=program('edwards');L=2**252+27742317777372353535851937790883648493
            for seed,message in ((bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),b''),(hashlib.sha256(b'U2C public test seed').digest(),b'abc')):
                key=ed25519.Ed25519PrivateKey.from_private_bytes(seed);h=bytearray(hashlib.sha512(seed).digest());h[0]&=248;h[31]=(h[31]&63)|64;public=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw);nonce=int.from_bytes(hashlib.sha512(h[32:]+message).digest(),'little')%L
                for k,expected in ((int.from_bytes(h[:32],'little')%L,public),(nonce,key.sign(message)[:32])):
                    r=call(p,k.to_bytes(32,'little'));checked(len(r)==68 and int.from_bytes(r[:4],'little')==0 and r[4:36]==expected,'Hardware Edwards point/RFC8032 mismatch')
            return {'independent_vectors':4,'reference':'RFC8032 + cryptography/OpenSSL Ed25519'}
        check('ed25519_hardware_points',edwards)
        def sha512():
            p=program('sha512')
            initial=bytes.fromhex('6a09e667f3bcc908bb67ae8584caa73b3c6ef372fe94f82ba54ff53a5f1d36f1510e527fade682d19b05688c2b3e6c1f1f83d9abfb41bd6b5be0cd19137e2179')
            for data in (b'',b'abc',bytes(range(128)),bytes(range(244))):
                padded=data+b'\x80'+bytes((111-len(data))%128)+(len(data)*8).to_bytes(16,'big');state=initial
                for off in range(0,len(padded),128):state=call(p,state+padded[off:off+128])
                checked(state==hashlib.sha512(data).digest(),'TC32 SHA-512 compression/64-bit compiler mismatch')
            return {'vectors':4,'scope':'production Monocypher compression core on TC32; host applies FIPS padding'}
        check('tc32_sha512',sha512)
        def unchanged():
            after=c.read_flash(0,0x20000);checked(after==before,'Flash changed unexpectedly');return {'sha256':sha(after),'all_131072_bytes_unchanged':True}
        check('flash_unchanged',unchanged)
        mapping_result=report['checks'].get('ic_data_mapping',{});report.update({'mapping_units_256_bytes_confirmed':mapping_result.get('passed',False),'probe_has_distinguishable_inputs':mapping_result.get('result',{}).get('distinguishable',False),'flash_unchanged':report['checks']['flash_unchanged']['passed'],'flash_sha256':sha(before),'hardware_boot_verified':False});save()
        def reboot():
            c.request('reboot');time.sleep(0.1);identity=c.wait_ready(10,require_empty=True);checked(identity['abi']==7,'Lab did not return');return {'lab_restored':True,'abi':identity['abi']}
        check('lab_return',reboot)
    except Exception as error:report['fatal']={'type':type(error).__name__,'error':str(error)};traceback.print_exc()
    finally:
        if c is not None:c.close()
        report['complete']=True;report['all_checks_passed']='fatal' not in report and bool(report['checks']) and all(r['passed'] for r in report['checks'].values());save();print('Report:',output,flush=True)
    return 0 if report['all_checks_passed'] else 1
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--port');p.add_argument('--output',type=Path,default=Path.home()/'Downloads/u2c-hardware-report.json');a=p.parse_args();raise SystemExit(run(a.port,a.output.expanduser().resolve()))
