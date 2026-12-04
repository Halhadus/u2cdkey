#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Create, inspect and transfer encrypted U2CDKey credential archives."""
import argparse,base64,getpass,hashlib,json,os,sys
from pathlib import Path
import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
MAGIC='U2CA';PROTECTED=cbor2.dumps({1:31},canonical=True);VENDOR=0x55324341c4189d07

def encode(value):return cbor2.dumps(value,canonical=True)
def b64(value):return base64.urlsafe_b64encode(value).rstrip(b'=').decode()
def unb64(value):
    if not isinstance(value,str):raise ValueError('Expected base64url string')
    result=base64.b64decode(value+'='*((-len(value))%4),altchars=b'-_',validate=True)
    if b64(result)!=value:raise ValueError('Noncanonical base64url')
    return result
def save(path,data):
    path=Path(path);fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
def header(count):
    h={1:MAGIC,2:1,3:os.urandom(16),4:os.urandom(9),5:{1:65536,2:3,3:4},6:count,7:'argon2id'};validate_header(h);return h
def validate_header(h):
    if not isinstance(h,dict) or any(type(k) is not int for k in h) or set(h)!={1,2,3,4,5,6,7} or h[1]!=MAGIC or type(h[2]) is not int or h[2]!=1 or h[7]!='argon2id' or not isinstance(h[3],bytes) or len(h[3])!=16 or not isinstance(h[4],bytes) or len(h[4])!=9 or type(h[6]) is not int or not 0<h[6]<=128:raise ValueError('Unsupported archive header')
    if not isinstance(h[5],dict) or any(type(k) is not int or type(v) is not int for k,v in h[5].items()) or h[5]!={1:65536,2:3,3:4}:raise ValueError('Unsupported KDF profile')
def key_for(h,password):
    validate_header(h)
    return Argon2id(salt=h[3],length=32,iterations=3,lanes=4,memory_cost=65536).derive(password.encode())
def aad(raw,index):return encode(['Encrypt0',PROTECTED,hashlib.sha256(raw).digest()+index.to_bytes(4,'big')])
def seal(h,key,index,plain):
    raw=encode(h);nonce=h[4]+index.to_bytes(4,'big');return [PROTECTED,{5:nonce},AESCCM(key,tag_length=16).encrypt(nonce,plain,aad(raw,index))]
def validate(path):
    if Path(path).stat().st_size>262144:raise ValueError('Archive exceeds size limit')
    raw=Path(path).read_bytes()
    if len(raw)>262144:raise ValueError('Archive exceeds size limit')
    value=cbor2.loads(raw)
    if encode(value)!=raw or not isinstance(value,dict) or any(type(k) is not int for k in value) or set(value)!={1,2} or not isinstance(value[1],bytes) or not isinstance(value[2],list):raise ValueError('Noncanonical archive')
    h=cbor2.loads(value[1]);validate_header(h)
    if encode(h)!=value[1] or h[6]!=len(value[2]):raise ValueError('Archive record count mismatch')
    for i,row in enumerate(value[2]):
        if not isinstance(row,list) or len(row)!=3 or row[:2]!=[PROTECTED,{5:h[4]+i.to_bytes(4,'big')}] or not isinstance(row[2],bytes) or not 16<len(row[2])<=1936:raise ValueError('Invalid COSE_Encrypt0 record')
    return value,h
def decrypt(value,h,key):
    rows=[]
    for i,row in enumerate(value[2]):
        plain=AESCCM(key,tag_length=16).decrypt(row[1][5],row[2],aad(value[1],i));record=cbor2.loads(plain)
        if encode(record)!=plain:raise ValueError('Noncanonical encrypted record')
        rows.append(record)
    validate_records(rows);return rows
def from_json(item):
    if not isinstance(item,dict):raise ValueError('Expected a record object')
    if item.get('type')=='large-blob':
        if set(item)!={'type','offset','total','data'}:raise ValueError('Unknown or missing Large Blob field')
        part=unb64(item['data'])
        if type(item['offset']) is not int or type(item['total']) is not int or not 17<=item['total']<=4096 or not 0<=item['offset']<item['total'] or not 0<len(part)<=512 or len(part)>item['total']-item['offset']:raise ValueError('Invalid Large Blob chunk')
        return {0:1,1:item['offset'],2:item['total'],3:part}
    if item.get('type')!='passkey':raise ValueError('Unsupported record type')
    if not {'credential_id','rp_id','user_handle','key','backup_eligible'}<=set(item):raise ValueError('Missing passkey field')
    for field,limit in (('rp_id',253),('user_name',64),('display_name',64),('rp_name',64)):
        value=item.get(field,'')
        if not isinstance(value,str) or len(value.encode('utf-8'))>limit or field=='rp_id' and not value:raise ValueError('Invalid '+field)
    for field,minimum,maximum in (('credential_id',1,1023),('user_handle',0,64),('cred_blob',0,64),('hmac_credentials',0,64),('large_blob_key',0,32)):
        value=unb64(item.get(field,''))
        if not minimum<=len(value)<=maximum or field in ('hmac_credentials','large_blob_key') and len(value) not in (0,maximum):raise ValueError('Invalid '+field)
    if type(item.get('cred_protect',1)) is not int or item.get('cred_protect',1) not in (1,2,3) or type(item.get('payments',False)) is not bool:raise ValueError('Invalid credential policy')
    key=serialization.load_der_private_key(unb64(item['key']),None)
    if isinstance(key,ec.EllipticCurvePrivateKey) and isinstance(key.curve,ec.SECP256R1):alg=-7;private=key.private_numbers().private_value.to_bytes(32,'big');public=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]
    elif isinstance(key,ed25519.Ed25519PrivateKey):alg=-8;private=key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption());public=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    else:raise ValueError('Unsupported private key algorithm')
    if type(item.get('counter',0)) is not int or item.get('counter',0)!=0 or item.get('backup_eligible') is not True:raise ValueError('Portable credentials require backup eligibility and a zero counter')
    result={0:0,1:unb64(item['credential_id']),2:item['rp_id'],3:unb64(item['user_handle']),4:item.get('user_name',''),5:item.get('display_name',''),6:alg,7:private,8:unb64(item.get('hmac_credentials','')),9:unb64(item.get('large_blob_key','')),10:unb64(item.get('cred_blob','')),11:item.get('cred_protect',1),12:item.get('payments',False),13:True,14:item.get('rp_name',''),15:0,16:public}
    if set(item)-{'type','key','counter','backup_eligible','credential_id','rp_id','user_handle','user_name','display_name','hmac_credentials','large_blob_key','cred_blob','cred_protect','payments','rp_name'}:raise ValueError('Unknown record field')
    return result
def to_json(record):
    if not isinstance(record,dict) or any(type(k) is not int for k in record) or type(record.get(0)) is not int or record[0] not in (0,1) or set(record)!=(set(range(4)) if record[0] else set(range(17))):raise ValueError('Invalid archive record fields')
    if record[0]==1:
        if not isinstance(record[3],bytes):raise ValueError('Invalid Large Blob data')
        result={'type':'large-blob','offset':record[1],'total':record[2],'data':b64(record[3])}
        if from_json(result)!=record:raise ValueError('Invalid Large Blob record')
        return result
    if type(record[6]) is not int or type(record[11]) is not int or type(record[12]) is not bool or record[13] is not True or type(record[15]) is not int or record[15]!=0:raise ValueError('Invalid passkey policy')
    if any(not isinstance(record[k],bytes) for k in (1,3,7,8,9,10,16)):raise ValueError('Invalid passkey binary field')
    if record[6]==-7:key=ec.derive_private_key(int.from_bytes(record[7],'big'),ec.SECP256R1())
    elif record[6]==-8:key=ed25519.Ed25519PrivateKey.from_private_bytes(record[7])
    else:raise ValueError('Unsupported key algorithm')
    result={'type':'passkey','credential_id':b64(record[1]),'rp_id':record[2],'user_handle':b64(record[3]),'user_name':record[4],'display_name':record[5],'key':b64(key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),'hmac_credentials':b64(record[8]),'large_blob_key':b64(record[9]),'cred_blob':b64(record[10]),'cred_protect':record[11],'payments':record[12],'backup_eligible':record[13],'rp_name':record[14],'counter':record[15]}
    if from_json(result)!=record:raise ValueError('Record cannot be represented without losing fields or changing its public key')
    return result
def validate_records(rows):
    if not isinstance(rows,list) or not 0<len(rows)<=128:raise ValueError('Expected 1 to 128 archive records')
    seen=set();blob=bytearray();total=None
    for row in rows:
        to_json(row)
        if row[0]==0:
            identity=(row[2],row[1])
            if identity in seen or len(seen)>=64:raise ValueError('Duplicate credential or resident slot limit exceeded')
            seen.add(identity)
        else:
            if row[1]!=len(blob) or total is not None and total!=row[2]:raise ValueError('Nonconsecutive Large Blob chunks')
            total=row[2];blob.extend(row[3])
    if total is not None and (len(blob)!=total or hashlib.sha256(blob[:-16]).digest()[:16]!=blob[-16:]):raise ValueError('Incomplete or invalid Large Blob array')
class ArchiveClient:
    def __init__(self,device,pin):
        from fido2.ctap2 import Ctap2,ClientPin,PinProtocolV2
        self.ctap=Ctap2(device);self.protocol=PinProtocolV2();self.token=ClientPin(self.ctap,self.protocol).get_pin_token(pin,ClientPin.PERMISSION.AUTHENTICATOR_CFG)
    def request(self,op,data=b''):
        args={1:op,2:data}
        if op:args.update({3:2,4:self.protocol.authenticate(self.token,b'\xff'*32+b'\x50'+bytes([op])+hashlib.sha256(data).digest())})
        return self.ctap.send_cbor(0x50,args)
    def begin(self,h,key,mode):
        peer=self.ctap.client_pin(2,2)[1];agreement,shared=self.protocol.encapsulate(peer);self.request(2,encode({1:agreement,2:self.protocol.encrypt(shared,key),3:h[4],4:hashlib.sha256(encode(h)).digest(),5:h[6],6:mode}))
    def close(self,commit=False):
        from fido2.ctap import CtapError
        try:self.request(5,bytes([bool(commit)]))
        except CtapError as error:
            if commit or int(error.code)!=0x30:raise
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('info','policy','export','import','create','inspect','challenge'));p.add_argument('--device');p.add_argument('--input',type=Path);p.add_argument('--output',type=Path);p.add_argument('--exportable',choices=('on','off'));p.add_argument('--challenge');a=p.parse_args(argv)
    if a.action in ('create','inspect','import') and not a.input:p.error('--input required')
    if a.action in ('create','inspect','export') and not a.output:p.error('--output required')
    if a.action in ('create','export'):
        password=getpass.getpass('Archive passphrase: ')
        if len(password)<12 or password!=getpass.getpass('Repeat archive passphrase: '):raise ValueError('Use matching passphrases of at least 12 characters')
    elif a.action in ('inspect','import'):password=getpass.getpass('Archive passphrase: ')
    if a.action=='create':
        source=json.loads(a.input.read_text())
        if not isinstance(source,dict) or set(source)!={'records'} or not isinstance(source['records'],list):raise ValueError('Expected only a records array')
        rows=[from_json(item) for item in source['records']];validate_records(rows);h=header(len(rows));key=key_for(h,password);save(a.output,encode({1:encode(h),2:[seal(h,key,i,encode(row)) for i,row in enumerate(rows)]}));print('Encrypted archive created:',len(rows),'records');return
    if a.action in ('inspect','import'):
        value,h=validate(a.input);key=key_for(h,password);rows=decrypt(value,h,key)
        if a.action=='inspect':save(a.output,(json.dumps({'records':[to_json(row) for row in rows]},ensure_ascii=False,indent=2)+'\n').encode());print('Private archive contents written with mode 0600');return
    from device_test import connect
    with connect(a.device) as device:
        if a.action=='info':
            from fido2.ctap2 import Ctap2
            print(json.dumps(Ctap2(device).send_cbor(0x50,{1:0,2:b''}),indent=2));return
        client=ArchiveClient(device,getpass.getpass('Standard CTAP PIN: '))
        if a.action=='policy':
            if a.exportable is None:p.error('--exportable on|off required')
            client.request(1,bytes([a.exportable=='on']));print('New resident credential export policy:',a.exportable);return
        if a.action=='challenge':
            if a.challenge is None:p.error('--challenge HEX required')
            print(client.request(6,bytes.fromhex(a.challenge))[1].hex());return
        if a.action=='export':
            info=client.request(0);count=info[2]
            # The device returns the exact serialized length separately from capacity.
            extra=info.get(7,17);count+=(extra+511)//512 if extra>17 else 0;h=header(count);key=key_for(h,password);client.begin(h,key,0);completed=False
            try:
                records=[[PROTECTED,{5:h[4]+i.to_bytes(4,'big')},client.request(3)[1]] for i in range(count)];save(a.output,encode({1:encode(h),2:records}));client.close(True);completed=True;print('Encrypted archive exported:',count,'records')
            finally:
                if not completed:client.close(False)
        else:
            client.begin(h,key,1);completed=False
            try:
                for record in value[2]:client.request(4,record[2])
                client.close(True);completed=True;print('Encrypted archive imported:',len(value[2]),'records')
            finally:
                if not completed:client.close(False)
if __name__=='__main__':main()
