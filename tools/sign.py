#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Create owner keys locally and sign firmware manifests as COSE_Sign1 / ES256."""
import argparse, getpass, hashlib, os, json
from pathlib import Path
import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

def cose_sign(key,payload):
    protected=b'\xa1\x01\x26';body=cbor2.dumps(payload,canonical=True);r,s=utils.decode_dss_signature(key.sign(cbor2.dumps(['Signature1',protected,b'',body],canonical=True),ec.ECDSA(hashes.SHA256())))
    return cbor2.dumps([protected,{},body,r.to_bytes(32,'big')+s.to_bytes(32,'big')],canonical=True)
def cose_verify(data,key):
    obj=cbor2.loads(data)
    if not isinstance(obj,list) or len(obj)!=4 or obj[0]!=b'\xa1\x01\x26' or obj[1]!={} or len(obj[3])!=64 or cbor2.dumps(obj,canonical=True)!=data:raise ValueError('Noncanonical COSE')
    r,v=int.from_bytes(obj[3][:32],'big'),int.from_bytes(obj[3][32:],'big');key.verify(utils.encode_dss_signature(r,v),cbor2.dumps(['Signature1',obj[0],b'',obj[2]],canonical=True),ec.ECDSA(hashes.SHA256()));payload=cbor2.loads(obj[2])
    if cbor2.dumps(payload,canonical=True)!=obj[2]:raise ValueError('Noncanonical payload')
    return payload
def delegation(data,root):
    cert=cose_verify(data,root)
    if cert.get(1)!=1 or not 0<cert.get(2,0)<=0xffffffff or cert.get(4)!=0x9000 or cert.get(5)!=0xd000 or len(cert.get(3,b''))!=64:raise ValueError('Invalid delegation')
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),b'\x04'+cert[3])
def verify(data,image,public,shared_build_id=None):
    if len(data)>512:raise ValueError('Application authorization exceeds root manifest limit')
    obj=cbor2.loads(data);payload=cbor2.loads(obj[2]);signer=delegation(payload[6],public) if 6 in payload else public;payload=cose_verify(data,signer)
    if payload.get(1)!=1 or not 0<payload.get(2,0)<=0xffffffff or payload.get(3)!=0x9000 or payload.get(4)!=0xd000 or len(image)!=0xd000 or payload.get(5)!=hashlib.sha256(image).digest():raise ValueError('Manifest/image mismatch')
    if payload.get(7)!=1 or payload.get(8)!=(int.from_bytes(image[12:14],'little')*16) or payload[8]!=512:raise ValueError('Shared runtime ABI/prefix mismatch')
    if not isinstance(payload.get(9),bytes) or len(payload[9])!=32 or shared_build_id is not None and payload[9]!=shared_build_id:raise ValueError('Shared build identity mismatch')
    return payload[2]

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    g=sub.add_parser('keygen');g.add_argument('--private',type=Path,required=True);g.add_argument('--public',type=Path,required=True)
    s=sub.add_parser('sign');s.add_argument('--key',type=Path,required=True);s.add_argument('--image',type=Path,required=True);s.add_argument('--version',type=int,required=True);s.add_argument('--output',type=Path,required=True)
    s.add_argument('--certificate',type=Path);s.add_argument('--root-public',type=Path)
    d=sub.add_parser('delegate');d.add_argument('--key',type=Path,required=True);d.add_argument('--public',type=Path,required=True);d.add_argument('--generation',type=int,required=True);d.add_argument('--output',type=Path,required=True)
    v=sub.add_parser('verify');v.add_argument('--public',type=Path,required=True);v.add_argument('--image',type=Path,required=True);v.add_argument('--signature',type=Path,required=True)
    a=p.parse_args()
    if a.cmd=='keygen':
        if a.private.exists() or a.public.exists(): raise FileExistsError('Key paths must not already exist')
        password=getpass.getpass('Private signing key passphrase: ').encode()
        if len(password)<12 or password!=getpass.getpass('Repeat passphrase: ').encode(): raise ValueError('Use a matching passphrase of at least 12 bytes')
        key=ec.generate_private_key(ec.SECP256R1());fd=os.open(a.private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f: f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(password)))
        with a.public.open('xb') as f: f.write(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        print('Owner keys created. Keep the private key and its passphrase offline.');return
    if a.cmd=='delegate':
        key=serialization.load_pem_private_key(a.key.read_bytes(),getpass.getpass('Offline owner key passphrase: ').encode());public=serialization.load_pem_public_key(a.public.read_bytes())
        if not isinstance(key.curve,ec.SECP256R1) or not isinstance(public.curve,ec.SECP256R1) or not 0<a.generation<=0xffffffff:raise ValueError('P-256 and positive generation required')
        cert=cose_sign(key,{1:1,2:a.generation,3:public.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:],4:0x9000,5:0xd000});delegation(cert,key.public_key())
        with a.output.open('xb') as f:f.write(cert)
        print('Delegation generation',a.generation);return
    image=a.image.read_bytes()
    if a.cmd=='verify':
        key=serialization.load_pem_public_key(a.public.read_bytes());print('Verified version',verify(a.signature.read_bytes(),image,key));return
    if len(image)!=0xd000 or not 0<a.version<=0xffffffff: raise ValueError('Wrong image length or version')
    meta=json.loads((a.image.parent/'manifest.json').read_text());shared_id=bytes.fromhex(meta['shared_build_id'])
    if not meta.get('common_runtime') or len(shared_id)!=32 or meta.get('bundle_sha256')!=hashlib.sha256(image).hexdigest():raise ValueError('Application build manifest does not match the image')
    key=serialization.load_pem_private_key(a.key.read_bytes(),getpass.getpass('Private signing key passphrase: ').encode())
    if not isinstance(key,ec.EllipticCurvePrivateKey) or not isinstance(key.curve,ec.SECP256R1): raise ValueError('Owner key must be P-256')
    payload={1:1,2:a.version,3:0x9000,4:len(image),5:hashlib.sha256(image).digest(),7:1,8:int.from_bytes(image[12:14],"little")*16};root=key.public_key()
    payload[9]=shared_id
    if a.certificate:
        if not a.root_public:raise ValueError('--root-public required with --certificate')
        root=serialization.load_pem_public_key(a.root_public.read_bytes());cert=a.certificate.read_bytes()
        if delegation(cert,root).public_numbers()!=key.public_key().public_numbers():raise ValueError('Delegated signer mismatch')
        payload[6]=cert
    signature=cose_sign(key,payload);verify(signature,image,root,shared_id)
    with a.output.open('xb') as f: f.write(signature)
    print('Signed firmware version',a.version)

if __name__=='__main__': main()
