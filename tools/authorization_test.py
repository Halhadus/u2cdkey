#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Authorization, CBOR and portable-counter checks with synthetic credentials."""
import hashlib,cbor2
from fido2.ctap import CtapError
from fido2.ctap1 import Ctap1
from fido2.ctap2 import Ctap2,ClientPin,CredentialManagement,PinProtocolV1,PinProtocolV2
from archive import ArchiveClient
def exercise(device,pin_text):
    ctap=Ctap2(device);digest=bytes(32);records={};checks=[]
    def create(rp,uid=b'u',extensions=None):
        pin=ClientPin(ctap);token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);answer=ctap.make_credential(digest,{'id':rp},{'id':uid},[{'type':'public-key','alg':-7}],extensions=extensions,options={'rk':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2);answer.auth_data.credential_data.public_key.verify(answer.auth_data+digest,answer.att_stmt['sig']);return answer.auth_data.credential_data
    def reject(action):
        try:action()
        except CtapError as error:
            if int(error.code)==0x33:return
            raise
        raise AssertionError('RP-bound authorization accepted outside its scope')
    for rp in ('auth-first.invalid','auth-second.invalid'):records[rp]=create(rp)
    for protocol in (PinProtocolV1(),PinProtocolV2()):
        pin=ClientPin(ctap,protocol);token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.MAKE_CREDENTIAL|ClientPin.PERMISSION.CREDENTIAL_MGMT,'auth-first.invalid');manager=CredentialManagement(ctap,protocol,token)
        for sub in (1,2):reject(lambda sub=sub:ctap.credential_mgmt(sub,pin_uv_protocol=protocol.VERSION,pin_uv_param=protocol.authenticate(token,bytes([sub]))))
        if len(manager.enumerate_creds(hashlib.sha256(b'auth-first.invalid').digest()))!=1:raise AssertionError('RP-scoped credential enumeration failed')
        other={'type':'public-key','id':records['auth-second.invalid'].credential_id};reject(lambda:manager.enumerate_creds(hashlib.sha256(b'auth-second.invalid').digest()));reject(lambda:manager.delete_cred(other));reject(lambda:manager.update_user_info(other,{'id':b'u','name':'changed'}));token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.CREDENTIAL_MGMT)
        if len(CredentialManagement(ctap,protocol,token).enumerate_rps())<2:raise AssertionError('Global management failed with an unbound token')
        checks.append({'pin_protocol':protocol.VERSION,'global_bound_token_rejected':True,'cross_rp_operations_rejected':True,'scoped_and_unbound_management':True})
    rp='auth-map.invalid';created=ctap.make_credential(digest,{'id':rp,**{str(i):0 for i in range(256)}},{'id':b'u'},[{'type':'public-key','alg':-7}]);data=created.auth_data.credential_data
    for value in (1.5,-2**40,cbor2.undefined):
        request={1:rp,2:digest,3:[{'type':'public-key','id':data.credential_id}],4:{'opaque':value}};answer=device.call(0x10,b'\2'+cbor2.dumps(request,canonical=True))
        if not answer or answer[0]:raise AssertionError('Valid unknown CBOR value rejected')
        result=cbor2.loads(answer[1:]);data.public_key.verify(result[2]+digest,result[3])
    protocol=PinProtocolV2();peer,shared=protocol.encapsulate(ctap.client_pin(2,2)[1]);peer.update({i:0 for i in range(10,40)});ctap.client_pin(2,9,peer,pin_hash_enc=protocol.encrypt(shared,hashlib.sha256(pin_text.encode()).digest()[:16]),permissions=int(ClientPin.PERMISSION.CREDENTIAL_MGMT));checks.append({'wide_maps':True,'mixed_cose_key_types':True,'unknown_cbor_values':True})
    client=ArchiveClient(device,pin_text);original=client.request(0)[1];client.request(1,b'\1')
    try:portable=create('auth-portable.invalid')
    finally:ArchiveClient(device,pin_text).request(1,bytes([original]))
    rp_hash=hashlib.sha256(b'auth-portable.invalid').digest();challenge=hashlib.sha256(b'portable-counter').digest();answer=Ctap1(device).authenticate(challenge,rp_hash,portable.credential_id);public=b'\4'+portable.public_key[-2]+portable.public_key[-3];answer.verify(rp_hash,challenge,public)
    if answer.counter:raise AssertionError('Portable credential emitted a CTAP1 counter')
    checks.append({'portable_ctap1_counter_zero':True,'signature_verified':True});return checks
