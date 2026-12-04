#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual installed-device CTAP tests. --exercise creates only non-discoverable test credentials."""
from build import release_version
import argparse,datetime,getpass,hashlib,json,os,time
from pathlib import Path
from fido2.ctap import CtapDevice
from fido2.ctap2 import Ctap2,ClientPin
from fido2.hid import CAPABILITY,CTAPHID
from update import Hid
def health(device):
    import struct
    raw=device.hid.update(b'\x10');names=('magic','schema','native_model','boot_status','crypto_fault','storage_ok','reset0','clock0','reset1','clock1','reset2','clock2','usb_swire','reset_status')
    if len(raw) not in (56,60,64):raise RuntimeError('Unsupported health response')
    result=dict(zip(names,struct.unpack('<14I',raw[:56])))
    if len(raw)>=60:result['scalar_status']=struct.unpack_from('<I',raw,56)[0]
    if result['magic']!=0x48443255 or result['schema']!=1:raise RuntimeError('Different health protocol')
    return result
class Transport(CtapDevice):
    def __init__(self,path=None):self.hid=Hid(path)
    @property
    def capabilities(self):return CAPABILITY.CBOR
    def call(self,cmd,data=b'',event=None,on_keepalive=None):return self.hid.call(int(cmd),data)
    def close(self):self.hid.close()
    @classmethod
    def list_devices(cls):raise NotImplementedError('Use explicit U2C transport discovery')
def connect(path=None):return Transport(path)
def exercise(d,report,full):
    def check(name,fn):
        print(name,flush=True)
        try:result=fn();report['checks'][name]={'passed':True,'result':result}
        except Exception as error:report['checks'][name]={'passed':False,'type':type(error).__name__,'error':str(error)};raise
    ctap=Ctap2(d);info=ctap.get_info();report['info']=json.loads(json.dumps(dict(info),default=lambda v:v.hex() if isinstance(v,bytes) else str(v)))
    def ping():
        sizes=(0,1,57,58,64,256,1024)
        for n in sizes:
            data=bytes(i%251 for i in range(n))
            if d.call(CTAPHID.PING,data)!=data:raise AssertionError('PING mismatch '+str(n))
        return {'lengths':sizes}
    def public_health():
        result=health(d)
        if report.get('physical_target') and result['native_model']:raise AssertionError('Model response on physical transport')
        if result['boot_status'] or result['crypto_fault'] or not result['storage_ok']:raise AssertionError('Authenticator health fault')
        if not result['native_model'] and (result['reset0']&0xb7!=0xb7 or result['clock0']&0xb7 or result['reset1']&0x97!=0x94 or result['clock1']&0x97!=3 or result['reset2']&15!=15 or result['clock2']&15 or result['usb_swire']&0x80):raise AssertionError('Idle peripheral gates differ from policy')
        return result
    check('read_only_health',public_health)
    check('ctaphid_framing',ping)
    def capabilities():
        from build import ctap_firmware_version
        if info.firmware_version!=ctap_firmware_version() or not {'FIDO_2_0','FIDO_2_1'}.issubset(info.versions) or not info.options.get('rk') or info.options.get('uv'):raise AssertionError('Unexpected version/options')
        if not {-7,-8}.issubset({x['alg'] for x in info.algorithms}):raise AssertionError('ES256/EdDSA missing')
        return {'versions':info.versions,'options':info.options,'remaining_credentials':info.remaining_disc_creds}
    check('ctap_get_info',capabilities)
    def negative_update():
        # Application mode cannot write Flash at all. Unknown/unsigned commands must be rejected.
        before=d.hid.update(b'\0')
        if len(before)!=11 or before[0]!=2:raise AssertionError('Expected installed application mode')
        for command in (b'\1'+bytes(100),b'\7'+bytes(100),b'\xff'):
            result=d.call(0x40,command)
            if result!=b'\x27':raise AssertionError('App accepted unauthorized update operation')
        if d.hid.update(b'\0')!=before:raise AssertionError('Update status changed')
        return {'rejected':3,'scope':'app dispatcher; real root boot/rewrite requires separate signed update'}
    check('application_unsigned_update_rejection',negative_update)
    if full:
        pin=ClientPin(ctap) if info.options.get('clientPin') else None
        secret=getpass.getpass('Existing standard CTAP PIN (used for this test only): ') if pin else None
        rp='u2cdkey-test.invalid'
        for algorithm,label in ((-7,'ES256'),(-8,'Ed25519')):
            def sign_verify():
                h=hashlib.sha256(os.urandom(32)).digest();args={}
                if pin:
                    token=pin.get_pin_token(secret,ClientPin.PERMISSION.MAKE_CREDENTIAL|ClientPin.PERMISSION.GET_ASSERTION,rp);args={'pin_uv_param':pin.protocol.authenticate(token,h),'pin_uv_protocol':pin.protocol.VERSION}
                created=ctap.make_credential(h,{'id':rp,'name':'U2CDKey local test'},{'id':os.urandom(16),'name':'local-test'},[{'type':'public-key','alg':algorithm}],options={'rk':False},**args);credential=created.auth_data.credential_data;nonce=hashlib.sha256(os.urandom(32)).digest();args={}
                if pin:
                    token=pin.get_pin_token(secret,ClientPin.PERMISSION.GET_ASSERTION,rp);args={'pin_uv_param':pin.protocol.authenticate(token,nonce),'pin_uv_protocol':pin.protocol.VERSION}
                response=ctap.get_assertion(rp,nonce,[{'type':'public-key','id':credential.credential_id}],**args);credential.public_key.verify(response.auth_data+nonce,response.signature)
                if not response.auth_data.is_user_present() or bool(pin)!=response.auth_data.is_user_verified():raise AssertionError('UP/UV flags mismatch')
                return {'independent_signature_verified':True,'discoverable':False,'signature_counter':response.auth_data.counter,'up_policy':'automatic; no physical touch','standard_pin_used':bool(pin)}
            check('make_assert_'+label,sign_verify)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--device');p.add_argument('--output',type=Path,required=True);p.add_argument('--exercise',action='store_true');a=p.parse_args();report={'version':release_version(),'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':{},'physical_target':True,'production_boot_verified':False,'ctap_certification':False};d=None
    try:d=connect(a.device);exercise(d,report,a.exercise);report['production_boot_verified']=True
    except Exception as error:report['fatal']={'type':type(error).__name__,'error':str(error)}
    finally:
        if d:d.close()
        report['all_passed']='fatal' not in report and bool(report['checks']) and all(x['passed'] for x in report['checks'].values());a.output.parent.mkdir(parents=True,exist_ok=True)
        from workspace import write_json
        write_json(a.output,report);print(a.output)
    return 0 if report['all_passed'] else 1
if __name__=='__main__':raise SystemExit(main())
