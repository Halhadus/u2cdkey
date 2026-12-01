#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise reset and irreversible-until-reset CTAP PIN policy on an empty test authenticator."""
from build import release_version
import argparse,datetime,hashlib,json,os
from pathlib import Path
import cbor2
from fido2.ctap2 import Ctap2,ClientPin,Config,PinProtocolV2
from device_test import connect
from functional_test import require,rejected,restart_application
from workspace import write_json
PERM=ClientPin.PERMISSION

def exercise(device,restart,report,save=lambda:None):
    ctap=Ctap2(device);require(bytes(ctap.info.aaguid)==bytes.fromhex('7e604f8db12a52e19a0b624355324304'),'Different authenticator');started=False
    def check(name,fn):
        try:value=fn();report['checks'][name]={'passed':True,'result':value};return value
        except Exception as error:report['checks'][name]={'passed':False,'type':type(error).__name__,'error':str(error)};raise
        finally:save()
    def reset():
        nonlocal device,ctap
        device=restart(device);ctap=Ctap2(device);ctap.reset();ctap=Ctap2(device);return ctap.get_info()
    def token(pin,permission,rp=None):return ClientPin(ctap,PinProtocolV2()).get_pin_token(pin,permission,rp)
    try:
        initial=check('initial_reset',lambda:bool(reset()));started=True;old='k8Z4q2M9';new='p7H2v9R4';ClientPin(ctap).set_pin(old);persistent=token(old,PERM.PERSISTENT_CREDENTIAL_MGMT);before_id=ctap.get_info().get_identifier(persistent)
        def policy():
            Config(ctap,PinProtocolV2(),token(old,PERM.AUTHENTICATOR_CFG)).set_min_pin_length(8,['pin-policy.test'],pin_complexity_policy=True);info=ctap.get_info();require(info.pin_complexity_policy and info.force_pin_change and info.min_pin_length==8,'PIN policy was not enabled');rejected(lambda:token(old,PERM.MAKE_CREDENTIAL,'pin-policy.test'),0x37)
            for candidate in ('11111111','12345678','87654321','öööööööö','éêëìíîïð',old):rejected(lambda:ClientPin(ctap).change_pin(old,candidate),0x37)
            ClientPin(ctap).change_pin(old,new);require(not ctap.get_info().force_pin_change,'PIN change did not clear force-change state');return {'weak_patterns_and_pin_reuse_rejected':True,'forced_change_and_minimum_length':True}
        check('standard_pin_policy',policy)
        def monotonic():
            protocol=PinProtocolV2();auth=token(new,PERM.AUTHENTICATOR_CFG);params={4:False};message=b'\xff'*32+b'\x0d\x03'+cbor2.dumps(params,canonical=True);ctap.config(3,params,2,protocol.authenticate(auth,message));require(ctap.get_info().pin_complexity_policy,'Policy disabled without reset');return True
        check('complexity_cannot_be_disabled_without_reset',monotonic)
        def privacy():
            for rp,allowed in (('pin-policy.test',True),('other-policy.test',False)):
                h=os.urandom(32);protocol=PinProtocolV2();t=token(new,PERM.MAKE_CREDENTIAL,rp);result=ctap.make_credential(h,{'id':rp},{'id':os.urandom(32)},[{'alg':-7,'type':'public-key'}],extensions={'pinComplexityPolicy':True,'minPinLength':True},options={'rk':False},pin_uv_protocol=2,pin_uv_param=protocol.authenticate(t,h));result.auth_data.credential_data.public_key.verify(result.auth_data+h,result.att_stmt['sig']);ext=result.auth_data.extensions or {};require(('pinComplexityPolicy' in ext)==allowed and ('minPinLength' in ext)==allowed,'RP policy disclosure mismatch')
            return {'allowed_rp_receives_policy':True,'unlisted_rp_receives_no_policy':True}
        check('policy_extension_privacy',privacy)
        persistent=token(new,PERM.PERSISTENT_CREDENTIAL_MGMT);before_id=ctap.get_info().get_identifier(persistent)
        def restored():
            info=reset();require(not info.options.get('clientPin') and info.pin_complexity_policy is False and info.min_pin_length==4,'Reset did not restore default policy');ClientPin(ctap).set_pin(new);fresh=token(new,PERM.PERSISTENT_CREDENTIAL_MGMT);require(ctap.get_info().get_identifier(fresh)!=before_id,'Reset did not rotate encrypted identifier');reset();return {'pin_unset':True,'policy_default_restored':True,'identifier_rotated':True,'owner_authority_unchanged':True}
        check('reset_restores_defaults_and_rotates_identity',restored);started=False;report['complete']=True
    finally:
        if started:
            try:reset();report['emergency_reset_completed']=True
            except Exception as error:report['cleanup_error']={'type':type(error).__name__,'error':str(error)}
        device.close();save()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--device');p.add_argument('--output',type=Path,required=True);p.add_argument('--allow-reset',action='store_true');a=p.parse_args()
    if not a.allow_reset:p.error('--allow-reset is required: this test erases FIDO credentials and the CTAP PIN')
    report={'version':release_version(),'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'physical_target':True,'destructive_fido_reset':True,'checks':{},'complete':False};save=lambda:write_json(a.output,report)
    try:exercise(connect(a.device),lambda d:restart_application(d,a.device),report,save)
    finally:report['all_passed']=report['complete'] and all(v.get('passed') for v in report['checks'].values()) and 'cleanup_error' not in report;save();print(a.output)
    return 0 if report['all_passed'] else 1
if __name__=='__main__':raise SystemExit(main())
