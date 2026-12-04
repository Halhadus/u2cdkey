#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Destructive CTAP boundary checks for a reset test receiver."""
import hashlib,cbor2
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2,ClientPin,Config,PinProtocolV1,PinProtocolV2

def exercise(device,pin_text):
    ctap=Ctap2(device);checks=[];digest=bytes(32);rp='boundary.invalid'
    def reject(name,command,args,status):
        try:ctap.send_cbor(command,args)
        except CtapError as error:
            if int(error.code)!=status:raise AssertionError(name+': unexpected CTAP status '+hex(int(error.code))) from error
        else:raise AssertionError(name+': invalid request was accepted')
        checks.append({'case':name,'status':status})
    initial=ctap.send_cbor(12,{1:1984,3:0})[1]
    for request,status,name in (({1:1},2,'read-missing-offset'),({1:1,3:len(initial)+1},2,'read-past-end'),({1:1985,3:0},3,'read-oversized'),({1:1,3:0,4:17},2,'read-with-length'),({1:1,3:0,5:b''},2,'read-with-auth'),({1:1,3:0,6:1},2,'read-with-protocol'),({2:b'x',3:1},4,'write-out-of-sequence'),({2:b'x',3:0},2,'write-missing-length')):reject(name,12,request,status)
    if ctap.send_cbor(12,{1:1,3:len(initial)})[1]!=b'':raise AssertionError('Exact-end read did not return an empty byte string')
    pin=ClientPin(ctap);token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.LARGE_BLOB_WRITE);body=cbor2.dumps([]);blob=body+hashlib.sha256(body).digest()[:16]
    def write(part,offset,total=None):
        request={2:part,3:offset,5:pin.protocol.authenticate(token,b'\xff'*32+b'\x0c\0'+offset.to_bytes(4,'little')+hashlib.sha256(part).digest()),6:2}
        if total is not None:request[4]=total
        return request
    ctap.send_cbor(12,write(blob[:5],0,len(blob)));reject('write-wrong-offset',12,write(blob[5:],6),4);reject('write-excess-data',12,write(blob,5),2);reject('write-missing-auth',12,{2:blob[:5],3:0,4:len(blob)},0x36);reject('write-missing-protocol',12,{2:blob[:5],3:0,4:len(blob),5:bytes(32)},0x14);reject('write-invalid-auth',12,{**write(blob[:5],0,len(blob)),5:bytes(32)},0x33);ctap.send_cbor(12,write(blob[5:],5))
    if ctap.send_cbor(12,{1:1984,3:0})[1]!=blob:raise AssertionError('Rejected fragment disturbed the staged write')
    token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);base={1:digest,2:{'id':rp},3:{'id':b'u'},4:[{'alg':-7,'type':'public-key'}],8:pin.protocol.authenticate(token,digest),9:2}
    for options,enabled,name in (({},True,'large-key-missing-rk'),({'rk':False},True,'large-key-rk-false'),({'rk':True},False,'large-key-false')):reject(name,1,{**base,6:{'largeBlobKey':enabled},7:options},0x2c)
    created=ctap.send_cbor(1,base);cid=created[2][55:119];reject('assertion-large-key-false',2,{1:rp,2:digest,3:[{'type':'public-key','id':cid}],4:{'largeBlobKey':False}},0x2c)
    for protocol in (PinProtocolV1(),PinProtocolV2()):
        for extra in ({9:4},{10:rp}):
            peer,key=protocol.encapsulate(ctap.client_pin(protocol.VERSION,2)[1]);request={1:protocol.VERSION,2:5,3:peer,6:protocol.encrypt(key,hashlib.sha256(pin_text.encode()).digest()[:16]),**extra};reject('legacy-forbidden-'+str(protocol.VERSION)+'-'+str(next(iter(extra))),6,request,2)
        for extra,status,name in (({},0x14,'missing'),({9:False},0x11,'type'),({9:0},2,'zero')):
            peer,key=protocol.encapsulate(ctap.client_pin(protocol.VERSION,2)[1]);reject('permission-'+name+'-'+str(protocol.VERSION),6,{1:protocol.VERSION,2:9,3:peer,6:protocol.encrypt(key,hashlib.sha256(pin_text.encode()).digest()[:16]),**extra},status)
        for permissions,expected in ((0x84,0),(0x80,0x33)):
            peer,key=protocol.encapsulate(ctap.client_pin(protocol.VERSION,2)[1]);reply=ctap.send_cbor(6,{1:protocol.VERSION,2:9,3:peer,6:protocol.encrypt(key,hashlib.sha256(pin_text.encode()).digest()[:16]),9:permissions});token=protocol.decrypt(key,reply[2]);request={1:1,3:protocol.VERSION,4:protocol.authenticate(token,b'\1')}
            if expected:reject('undefined-permission-only-'+str(protocol.VERSION),10,request,expected)
            else:ctap.send_cbor(10,request);checks.append({'case':'undefined-permission-with-cm-'+str(protocol.VERSION),'status':0})
    for raw in (bytes.fromhex('a30201820202008300000000'),bytes.fromhex('a302018202020082030300')):
        reply=device.call(0x10,b'\6'+raw)
        if not reply or reply[0] or cbor2.loads(reply[1:])[3]!=8:raise AssertionError('Unknown compound CBOR keys disturbed the known subcommand')
    for protocol in (PinProtocolV1(),PinProtocolV2()):
        token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);created=ctap.make_credential(digest,{'id':rp},{'id':b'hmac'},[{'alg':-7,'type':'public-key'}],extensions={'hmac-secret':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2);cid=created.auth_data.credential_data.credential_id;peer,shared=protocol.encapsulate(ctap.client_pin(protocol.VERSION,2)[1]);salt=protocol.encrypt(shared,bytes(range(64)));known={1:peer,2:salt,3:protocol.authenticate(shared,salt),4:protocol.VERSION};values=[]
        for request in (known,{**known,1:{**peer,50:bytes(400)},50:bytes(400)}):
            args={1:rp,2:digest,3:[{'type':'public-key','id':cid}],4:{'hmac-secret':request}};reply=ctap.get_assertion(rp,digest,args[3],extensions=args[4]);values.append(protocol.decrypt(shared,reply.auth_data.extensions['hmac-secret']));reject('hmac-up-false-'+str(protocol.VERSION),2,{**args,5:{'up':False}},0x2b)
        if values[0]!=values[1]:raise AssertionError('Unknown nested HMAC fields changed secret output')
        checks.append({'case':'hmac-nested-fields-'+str(protocol.VERSION),'status':0})
    token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.AUTHENTICATOR_CFG);config=Config(ctap,pin.protocol,token);config.set_min_pin_length(rp_ids=[rp]);config.set_min_pin_length(rp_ids=[]);token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);reply=ctap.make_credential(digest,{'id':rp},{'id':b'minpin'},[{'alg':-7,'type':'public-key'}],extensions={'minPinLength':True},pin_uv_param=pin.protocol.authenticate(token,digest),pin_uv_protocol=2)
    if reply.auth_data.extensions.get('minPinLength')!=4:raise AssertionError('Empty RP list erased minimum PIN disclosure policy')
    checks.append({'case':'empty-min-pin-rp-list-retains-policy','status':0})
    for sub in (0,1,4,128,256):reject('unsupported-config-'+str(sub),13,{1:sub},2)
    for protocol in (PinProtocolV1(),PinProtocolV2()):
        token=ClientPin(ctap,protocol).get_pin_token(pin_text,ClientPin.PERMISSION.AUTHENTICATOR_CFG);ctap.send_cbor(13,{1:3,3:protocol.VERSION,4:protocol.authenticate(token,b'\xff'*32+b'\x0d\x03')});checks.append({'case':'config-absent-optional-parameters-'+str(protocol.VERSION),'status':0})
    token=pin.get_pin_token(pin_text,ClientPin.PERMISSION.AUTHENTICATOR_CFG);Config(ctap,pin.protocol,token).set_min_pin_length(force_change_pin=True)
    for protocol in (PinProtocolV1(),PinProtocolV2()):
        for sub,status in ((5,0x31),(9,0x37)):
            peer,key=protocol.encapsulate(ctap.client_pin(protocol.VERSION,2)[1]);request={1:protocol.VERSION,2:sub,3:peer,6:protocol.encrypt(key,hashlib.sha256(pin_text.encode()).digest()[:16])}
            if sub==9:request[9]=4
            reject('forced-pin-change-'+str(protocol.VERSION)+'-'+str(sub),6,request,status)
    temporary='73518426' if pin_text!='73518426' else '84629537';pin.change_pin(pin_text,temporary);pin.change_pin(temporary,pin_text);checks.append({'case':'pin-restored-and-policy-cleared','status':0});return checks

def exercise_hid(hid):
    import os,select,struct,time
    checks=[];primary=hid.cid;nonce=os.urandom(8)
    try:
        hid.cid=0xffffffff;others=[int.from_bytes(hid.call(6,os.urandom(8))[8:12],'big') for _ in range(3)]
    finally:hid.cid=primary
    def send(packet):
        packet=b'\0'+packet.ljust(64,b'\0');deadline=time.monotonic()+2
        while True:
            left=deadline-time.monotonic()
            if left<=0 or not select.select([],[hid.fd],[],left)[1]:raise TimeoutError('Boundary packet write timeout')
            try:n=os.write(hid.fd,packet)
            except BlockingIOError:continue
            if n!=65:raise RuntimeError('Short boundary packet write')
            return
    def receive(cid,command):
        deadline=time.monotonic()+3;data=bytearray();total=None;sequence=0
        while time.monotonic()<deadline:
            if not select.select([hid.fd],[],[],max(0,deadline-time.monotonic()))[0]:break
            try:packet=os.read(hid.fd,64)
            except BlockingIOError:continue
            if len(packet)!=64 or int.from_bytes(packet[:4],'big')!=cid:continue
            if total is None:
                if packet[4]!=command:raise AssertionError('Unexpected boundary response command')
                total=int.from_bytes(packet[5:7],'big');data.extend(packet[7:])
            else:
                if packet[4]!=sequence:raise AssertionError('Boundary continuation mismatch')
                sequence+=1;data.extend(packet[5:])
            if len(data)>=total:return bytes(data[:total])
        raise TimeoutError('Boundary response timeout')
    send(struct.pack('>IBH',primary,0x81,70)+b'x'*57)
    for other in others:send(struct.pack('>IBH',other,0x81,4)+b'busy')
    for other in others:
        if receive(other,0xbf)!=b'\6':raise AssertionError('Other channel did not receive CHANNEL_BUSY')
    send(struct.pack('>IB',primary,0)+b'x'*13)
    if receive(primary,0x81)!=b'x'*70:raise AssertionError('Busy rejection disturbed the active transaction')
    checks.append({'case':'other-channel-busy-and-active-framing','status':0})
    send(struct.pack('>IBH',primary,0x81,70)+b'x'*57);nonce=os.urandom(8);reply=hid.call(6,nonce)
    if reply[:8]!=nonce or int.from_bytes(reply[8:12],'big')!=primary or hid.call(1,b'after-sync')!=b'after-sync' or hid.call(1,b'')!=b'':raise AssertionError('INIT did not resynchronize the active receive transaction')
    checks.append({'case':'init-resynchronization','status':0})
    for _ in range(3):
        try:hid.call(0x11,b'',timeout=0.1)
        except TimeoutError:pass
        else:raise AssertionError('Idle CANCEL returned a response')
        if hid.call(1,b'after-cancel')!=b'after-cancel':raise AssertionError('CANCEL disturbed subsequent framing')
    checks.append({'case':'idle-cancel-silent-and-ping-framing','status':0});return checks
