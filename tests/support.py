#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes, hashlib, hmac, io, json, os, struct, sys, unittest
from pathlib import Path
import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from build_host import build, ROOT
sys.path.insert(0,str(ROOT/'tools'))
from sign import verify

LIB=None
def raw_call(name,data):
    source=ctypes.create_string_buffer(data or b'\0');target=ctypes.create_string_buffer(b'\xa5'*1152,1152)
    n=getattr(LIB,name)(source,len(data),target)
    if not 0<=n<=1104 or target.raw[1104:]!=b'\xa5'*48: raise AssertionError('Firmware output exceeded capacity')
    return target.raw[:n]
def ctap(command,data=None): return raw_call('ctap_request',bytes([command])+(cbor2.dumps(data,canonical=True) if data is not None else b''))
def decoded(result):
    if not result or result[0]: raise AssertionError('CTAP error '+result.hex())
    if len(result)==1:return None
    data=result[1:];reader=io.BytesIO(data);value=cbor2.load(reader)
    if reader.read() or cbor2.dumps(value,canonical=True)!=data:raise AssertionError("Noncanonical or trailing CBOR response")
    return value
def pub(q): return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),q)
def raw_signature(raw): return utils.encode_dss_signature(int.from_bytes(raw[:32],'big'),int.from_bytes(raw[32:],'big'))
def cose_public(c): return pub(b'\x04'+c[-2]+c[-3])
def cbc(key,data,enc=True):
    cipher=Cipher(algorithms.AES(key),modes.CBC(bytes(16)));ctx=cipher.encryptor() if enc else cipher.decryptor();return ctx.update(data)+ctx.finalize()
def shared():
    q=decoded(ctap(6,{1:1,2:2}))[1];peer=cose_public(q);private=ec.generate_private_key(ec.SECP256R1());raw=private.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
    agreement={1:2,3:-25,-1:1,-2:raw[1:33],-3:raw[33:]};return agreement,hashlib.sha256(private.exchange(ec.ECDH(),peer)).digest()
def set_pin(pin='123456'):
    agreement,key=shared();encrypted=cbc(key,pin.encode().ljust(64,b'\0'));decoded(ctap(6,{1:1,2:3,3:agreement,4:hmac.digest(key,encrypted,'sha256')[:16],5:encrypted}))
def pin_token(pin='123456'):
    agreement,key=shared();encrypted=cbc(key,hashlib.sha256(pin.encode()).digest()[:16]);result=decoded(ctap(6,{1:1,2:5,3:agreement,6:encrypted}));return cbc(key,result[2],False)
def mc(rp='example.com',uid=b'user',resident=False,extension=False,token=None):
    digest=hashlib.sha256(b'registration').digest();request={1:digest,2:{'id':rp,'name':rp},3:{'id':uid,'name':'user'},4:[{'alg':-7,'type':'public-key'}],7:{'rk':resident}}
    if extension: request[6]={'hmac-secret':True}
    if token: request.update({8:hmac.digest(token,digest,'sha256')[:16],9:1})
    result=decoded(ctap(1,request));ad=result[2];stream=io.BytesIO(ad[55+int.from_bytes(ad[53:55],'big'):]);q=cbor2.load(stream);return ad[55:55+int.from_bytes(ad[53:55],'big')],cose_public(q),result,request
def ga(credential=None,rp='example.com',token=None,extension=None):
    digest=hashlib.sha256(b'assertion').digest();request={1:rp,2:digest}
    if credential: request[3]=[{'id':credential,'type':'public-key'}]
    if token: request.update({6:hmac.digest(token,digest,'sha256')[:16],7:1})
    if extension: request[4]={'hmac-secret':extension}
    result=decoded(ctap(2,request));return result,digest
def signed_manifest(key,image,version):
    protected=b'\xa1\x01\x26';payload=cbor2.dumps({1:1,2:version,3:0x9000,4:len(image),5:hashlib.sha256(image).digest(),7:3,8:(int.from_bytes(image[12:14],"little")*16),9:b"\x42"+bytes(31)},canonical=True)
    r,s=utils.decode_dss_signature(key.sign(cbor2.dumps(['Signature1',protected,b'',payload],canonical=True),ec.ECDSA(hashes.SHA256())))
    return cbor2.dumps([protected,{},payload,r.to_bytes(32,'big')+s.to_bytes(32,'big')],canonical=True)
def update(data): return raw_call('update_request',data)

