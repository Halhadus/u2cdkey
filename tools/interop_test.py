#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""WebAuthn client PRF registration/assertion interoperability."""
import os,hashlib,cbor2
from fido2.ctap import CtapError
from fido2.client import Fido2Client,DefaultClientDataCollector,UserInteraction
from fido2.ctap2 import Ctap2,ClientPin,CredentialManagement
class Interaction(UserInteraction):
    def __init__(self,pin):self.pin=pin
    def request_pin(self,permissions,rp_id):return self.pin
    def request_uv(self,permissions,rp_id):return False
def exercise(device,pin):
    ctap=Ctap2(device);client=Fido2Client(device,DefaultClientDataCollector('https://interop.invalid'),user_interaction=Interaction(pin));results=[]
    for algorithm in (-7,-8):
        created=client.make_credential({'rp':{'id':'interop.invalid','name':'Interop'},'user':{'id':os.urandom(16),'name':'interop'},'challenge':os.urandom(32),'pubKeyCredParams':[{'type':'public-key','alg':algorithm}],'authenticatorSelection':{'residentKey':'required','userVerification':'required'},'extensions':{'prf':{'eval':{'first':b'first input','second':b'second input'}}}});cid=created.raw_id;registered=created.client_extension_results.prf;expected=registered.results;public=created.response.attestation_object.auth_data.credential_data.public_key
        if not registered.enabled or len(expected.first)!=32 or len(expected.second)!=32 or expected.first==expected.second:raise AssertionError('Registration PRF outputs are missing or not separated')
        values=[]
        for by_id in (False,True):
            evaluation={'first':b'first input','second':b'second input'};prf={'evalByCredential':{__import__('base64').urlsafe_b64encode(cid).rstrip(b'=').decode():evaluation}} if by_id else {'eval':evaluation};selection=client.get_assertion({'rpId':'interop.invalid','challenge':os.urandom(32),'allowCredentials':[{'type':'public-key','id':cid}],'userVerification':'required','extensions':{'prf':prf}});answer=selection.get_response(0);public.verify(answer.response.authenticator_data+answer.response.client_data.hash,answer.response.signature);value=answer.client_extension_results.prf.results
            if value!=expected:raise AssertionError('WebAuthn PRF registration/assertion or credential selection mismatch')
            values.append(True)
        cp=ClientPin(ctap);token=cp.get_pin_token(pin,ClientPin.PERMISSION.CREDENTIAL_MGMT);CredentialManagement(ctap,cp.protocol,token).delete_cred({'type':'public-key','id':cid});results.append({'algorithm':algorithm,'registration_prf':True,'assertion_prf':values,'signature_verified':True})
    info=ctap.get_info()
    if 'FIDO_2_3' not in info.versions or info.max_creds_in_list!=32 or 'uv' in info.options:raise AssertionError('Unexpected CTAP 2.3 capabilities')
    cp=ClientPin(ctap);rp='ctap23-interop.invalid';digest=bytes(32);token=cp.get_pin_token(pin,ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);created=ctap.make_credential(digest,{'id':rp},{'id':b''},[{'type':'public-key','alg':-7}],options={'rk':True},pin_uv_param=cp.protocol.authenticate(token,digest),pin_uv_protocol=2);cid=created.auth_data.credential_data.credential_id;public=created.auth_data.credential_data.public_key
    for count in (13,32):
        descriptors=[{'type':'public-key','id':b'unknown'+bytes([i])} for i in range(count-1)]+[{'type':'public-key','id':cid}];token=cp.get_pin_token(pin,ClientPin.PERMISSION.GET_ASSERTION,rp);answer=ctap.get_assertion(rp,digest,descriptors,extensions={'credBlob':True,'unknown-extension':bytes(800)},pin_uv_param=cp.protocol.authenticate(token,digest),pin_uv_protocol=2);public.verify(answer.auth_data+digest,answer.signature)
        if answer.user['id']!=b'' or answer.auth_data[32]&5!=5 or set(answer.auth_data.extensions)!={'credBlob'}:raise AssertionError('Empty user handle, PIN UV, automatic UP or unknown-extension behavior differs')
    params={2:{'type':'public-key','id':cid},3:{'id':b'','name':'empty'}};token=cp.get_pin_token(pin,ClientPin.PERMISSION.CREDENTIAL_MGMT);ctap.credential_mgmt(7,params,2,cp.protocol.authenticate(token,b'\7'+cbor2.dumps(params,canonical=True)));CredentialManagement(ctap,cp.protocol,token).delete_cred(params[2])
    try:ctap.get_assertion(rp,digest,[])
    except CtapError as error:
        if int(error.code)!=0x15:raise
    else:raise AssertionError('Empty allowList accepted')
    results.append({'ctap23_empty_user_handle':True,'descriptor_counts':[13,32],'pin_uv_and_automatic_up':True,'unknown_extensions_ignored':True,'empty_allow_list_rejected':True,'signature_verified':True})
    from fido2.ctap1 import Ctap1,ApduError
    legacy=Ctap1(device);application=hashlib.sha256(b'https://interop.invalid/u2f/appid.json').digest();challenge=hashlib.sha256(b'U2CDKey AppID integration').digest();created=legacy.register(challenge,application);created.verify(application,challenge);answer=legacy.authenticate(challenge,application,created.key_handle);answer.verify(application,challenge,created.public_key)
    try:legacy.authenticate(challenge,hashlib.sha256(b'interop.invalid').digest(),created.key_handle)
    except ApduError as error:
        if error.code!=0x6a80:raise
    else:raise AssertionError('Legacy AppID credential accepted for an unrelated RP hash')
    results.append({'legacy_appid_url_hash':True,'signature_verified':True,'wrong_rp_rejected':True})
    appid='https://interop.invalid/'+('a'*480)+'/appid.json';application=hashlib.sha256(appid.encode()).digest();created=legacy.register(challenge,application);created.verify(application,challenge)
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    public=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),created.public_key)
    for protocol in (1,2):
        from fido2.ctap2 import PinProtocolV1,PinProtocolV2
        pin_protocol=PinProtocolV1() if protocol==1 else PinProtocolV2();cp=ClientPin(ctap,pin_protocol);token=cp.get_pin_token(pin,ClientPin.PERMISSION.GET_ASSERTION,appid);answer=ctap.get_assertion(appid,digest,[{'type':'public-key','id':created.key_handle}],pin_uv_param=pin_protocol.authenticate(token,digest),pin_uv_protocol=protocol);public.verify(answer.signature,answer.auth_data+digest,ec.ECDSA(hashes.SHA256()))
        if answer.auth_data.rp_id_hash!=application or not answer.auth_data.is_user_verified():raise AssertionError('Long AppID binding or PIN authorization mismatch')
    results.append({'long_legacy_appid_bytes':len(appid),'ctap1_to_ctap2':True,'pin_protocols':[1,2],'signature_verified':True});return results
