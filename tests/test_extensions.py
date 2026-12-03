#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,hmac,io,struct,sys,unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
import cbor2
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from build_host import build,ROOT
import support as t
import test_protocols as v
sys.path.insert(0,str(ROOT/'tools'))
import sign
APP=None;BOOT=None

def register(uid=b'u',algorithm=-8,resident=True,extensions=None,token=None,formats=None):
    d={1:hashlib.sha256(b'mc').digest(),2:{'id':'example.com'},3:{'id':uid,'name':uid.decode(),'displayName':'Account '+uid.decode()},4:[{'alg':algorithm,'type':'public-key'}],7:{'rk':resident}}
    if extensions:d[6]=extensions
    if token:d.update({8:v.mac(token,d[1]),9:2})
    if formats is not None:d[11]=formats
    r=t.decoded(t.ctap(1,d));ad=r[2];n=int.from_bytes(ad[53:55],'big');key=cbor2.loads(ad[55+n:]);return ad[55:55+n],key,r,d

def change_pin(old='123456',new='654321'):
    q,k=v.agree(2);a=v.encrypt(2,k,new.encode().ljust(64,b'\0'));b=v.encrypt(2,k,hashlib.sha256(old.encode()).digest()[:16]);return t.ctap(6,{1:2,2:4,3:q,4:hmac.digest(k[:32],a+b,'sha256'),5:a,6:b})

class ModernTests(unittest.TestCase):
    def setUp(self):v.init(APP)
    def test_ed25519_rfc8032_and_independent_openssl(self):
        self.assertTrue(APP.ed_selftest())
        for i in range(30):
            seed=hashlib.sha256(str(i).encode()).digest();msg=bytes(range(i*3));q=ctypes.create_string_buffer(32);sig=ctypes.create_string_buffer(64);self.assertTrue(APP.ed_public(seed,q));self.assertTrue(APP.ed_sign(seed,msg,len(msg),sig));reference=ed25519.Ed25519PrivateKey.from_private_bytes(seed);self.assertEqual(q.raw,reference.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw));self.assertEqual(sig.raw,reference.sign(msg))
    def test_ed25519_resident_nonresident_assertions_and_self_attestation(self):
        for resident in (False,True):
            cid,key,r,d=register(resident=resident);self.assertEqual(key[1],1);self.assertEqual(key[3],-8);q=ed25519.Ed25519PublicKey.from_public_bytes(key[-2]);self.assertEqual(r[1],'packed');q.verify(r[3]['sig'],r[2]+d[1]);APP.host_reboot();a,h=v.assertion(cid);a=t.decoded(a);q.verify(a[3],a[2]+h);self.assertEqual(len(a[3]),64)
    def test_attestation_preferences_and_getinfo_canonical(self):
        r=t.raw_call('ctap_request',b'\x04');self.assertEqual(cbor2.dumps(cbor2.loads(r[1:]),canonical=True),r[1:]);self.assertEqual(t.decoded(r)[22],['packed']);self.assertEqual(register(formats=['none'])[2][1],'none');self.assertEqual(register(b'x',algorithm=-7,formats=['unknown','packed'])[2][1],'packed')
    def test_hmac_secret_mc_matches_assertion_for_both_protocols(self):
        for protocol in (1,2):
            q,k=v.agree(protocol);salt=hashlib.sha256(bytes([protocol])).digest();enc=v.encrypt(protocol,k,salt);ext={1:q,2:enc,3:hmac.digest(k[:32],enc,'sha256')[:16 if protocol==1 else 32],4:protocol};cid,key,r,d=register(uid=str(protocol).encode(),resident=False,extensions={'hmac-secret':True,'hmac-secret-mc':ext});n=55+len(cid);f=io.BytesIO(r[2][n:]);cbor2.load(f);mc=cbor2.load(f)['hmac-secret-mc'];a=t.decoded(v.assertion(cid,extensions={'hmac-secret':ext})[0]);ga=cbor2.loads(a[2][37:])['hmac-secret'];self.assertEqual(v.decrypt(protocol,k,mc),v.decrypt(protocol,k,ga))
        d[6].pop('hmac-secret');self.assertEqual(t.ctap(1,d)[0],0x14)
    def test_always_uv_u2f_visibility_and_status(self):
        v.setpin();tok=v.token(permissions=32,rp=None);t.decoded(v.config(tok,2));self.assertNotIn('U2F_V2',t.decoded(t.ctap(4))[1]);self.assertEqual(t.raw_call('u2f_request',b'\0\1\0\0\0\0\x40'+bytes(64)),b'\x69\x86')
    def test_newest_order_private_metadata_and_rolling_gna_timer(self):
        for uid in (b'first',b'second',b'third'):register(uid,algorithm=-7)
        self.assertNotIn('name',t.decoded(v.assertion()[0])[4]);v.setpin();tok=v.token();r=t.decoded(v.assertion(tok=tok)[0]);self.assertEqual(r[4]['name'],'third');APP.host_advance(20000);r=t.decoded(t.ctap(8));self.assertEqual(r[4]['displayName'],'Account second');APP.host_advance(20000);self.assertEqual(t.decoded(t.ctap(8))[4]['name'],'first')
    def test_persistent_read_only_token_survives_reboot_and_pin_change_revokes(self):
        cid,_,_,_=register();v.setpin();tok=v.token(permissions=64,rp=None);self.assertEqual(t.decoded(v.management(tok,1))[1],1);APP.host_reboot();self.assertEqual(t.decoded(v.management(tok,1))[1],1);self.assertEqual(v.management(tok,6,{2:{'type':'public-key','id':cid}})[0],0x33);self.assertEqual(v.assertion(cid,tok=tok)[0][0],0x33);t.decoded(change_pin());self.assertEqual(v.management(tok,1)[0],0x33)
    def test_recursive_cbor_duplicates_order_utf8_and_no_argument_commands(self):
        for raw in (b'\x06\xa2\x01\x01\x01\x02',b'\x06\xa2\x02\x01\x01\x02',b'\x06\xa1\x01\xa2\x01\x01\x01\x01',b'\x06\xa1\x01\x61\xff'):self.assertEqual(t.raw_call('ctap_request',raw)[0],0x12)
        for command in (4,8,11):self.assertEqual(t.raw_call('ctap_request',bytes([command,0]))[0],2)
        out=ctypes.create_string_buffer(16);APP.host_encode_uint32(0xffffffff,out);self.assertEqual(out.raw[:5],b'\x1a\xff\xff\xff\xff')

class DelegationTests(unittest.TestCase):
    def setUp(self):
        v.init(BOOT);self.root=ec.generate_private_key(ec.SECP256R1());BOOT.host_owner(self.root.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]);self.image=(BUILD/'bundle.bin').read_bytes()
    def signed(self,key,version,generation):
        cert=sign.cose_sign(self.root,{1:1,2:generation,3:key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:],4:0x9000,5:0xd000});return sign.cose_sign(key,{1:1,2:version,3:0x9000,4:0xd000,5:hashlib.sha256(self.image).digest(),6:cert,7:3,8:(int.from_bytes(self.image[12:14],"little")*16),9:b"\x42"+bytes(31)})
    def test_owner_delegation_rotation_revokes_previous_generation(self):
        a=ec.generate_private_key(ec.SECP256R1());b=ec.generate_private_key(ec.SECP256R1());first=self.signed(a,1,1);self.assertEqual(sign.verify(first,self.image,self.root.public_key()),1);self.assertEqual(t.update(b'\1'+first),b'\0');second=self.signed(b,2,2);self.assertEqual(t.update(b'\1'+second),b'\0');BOOT.host_reboot();self.assertEqual(t.update(b'\1'+self.signed(a,99,1)),b'\x27');self.assertEqual(t.update(b'\1'+second),b'\0')
    def test_wrong_owner_or_leaf_rejected_without_erase(self):
        a=ec.generate_private_key(ec.SECP256R1());packet=bytearray(self.signed(a,1,1));packet[-1]^=1;before=v.flash(BOOT,0x6000,0x18000);self.assertEqual(t.update(b'\1'+bytes(packet)),b'\x27');self.assertEqual(v.flash(BOOT,0x6000,0x18000),before)

if __name__=='__main__':
    APP=ctypes.CDLL(str(build()));BOOT=ctypes.CDLL(str(build(root=True)));unittest.main(verbosity=2)
