#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent Ed25519 signing vectors and end-to-end latency on an installed key."""
import hashlib,os,statistics,time
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from fido2.ctap2 import Ctap2,ClientPin,PinProtocolV2
from archive import ArchiveClient,header,seal,encode,from_json,b64
def exercise(device,reset,pin='123456',samples=96):
    device=reset(device);ctap=Ctap2(device);ClientPin(ctap).set_pin(pin);records=[];keys=[];classes=[];rp='scalar-vectors.invalid'
    for i in range(24):
        kind=i%3;seed=(bytes(31)+bytes([i+1])) if kind==0 else (b'\xff'*31+bytes([i])) if kind==1 else hashlib.sha256(b'Ed25519 scalar vectors'+bytes([i])).digest();key=ed25519.Ed25519PrivateKey.from_private_bytes(seed);keys.append(key);classes.append(('sparse-seed','dense-seed','hashed-seed')[kind]);cid=hashlib.sha512(b'U2CDKey public vector ID'+seed).digest();record=from_json({'type':'passkey','credential_id':b64(cid),'rp_id':rp,'user_handle':b64(bytes([i])),'key':b64(key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),'backup_eligible':True});records.append(record)
    h=header(len(records));key=os.urandom(32);client=ArchiveClient(device,pin);client.begin(h,key,1)
    for i,row in enumerate(records):client.request(4,seal(h,key,i,encode(row))[2])
    client.close(True);times={name:[] for name in set(classes)};digests=hashlib.sha256();cp=ClientPin(ctap,PinProtocolV2())
    for i in range(samples):
        at=(i*13)%len(records);record=records[at];token=cp.get_pin_token(pin,ClientPin.PERMISSION.GET_ASSERTION,rp);challenge=hashlib.sha256(b'public scalar signing challenge'+i.to_bytes(4,'big')).digest();start=time.monotonic_ns();answer=ctap.get_assertion(rp,challenge,[{'type':'public-key','id':record[1]}],pin_uv_param=cp.protocol.authenticate(token,challenge),pin_uv_protocol=2);elapsed=(time.monotonic_ns()-start)/1e6;message=answer.auth_data+challenge
        if answer.signature!=keys[at].sign(message) or answer.credential['id']!=record[1] or answer.auth_data.counter or answer.auth_data[32]&28!=28:raise AssertionError('Full Ed25519 signature or portable credential flags differ from independent reference')
        keys[at].public_key().verify(answer.signature,message);times[classes[at]].append(elapsed);digests.update(answer.signature)
    result={'credentials':len(records),'signatures':samples,'all_independently_verified':True,'signature_digest':digests.hexdigest(),'latency_ms':{name:{'samples':len(v),'median':statistics.median(v),'minimum':min(v),'maximum':max(v)} for name,v in sorted(times.items())},'timing_scope':'End-to-end USB signing latency; no physical side-channel certification'};device=reset(device);return device,result
