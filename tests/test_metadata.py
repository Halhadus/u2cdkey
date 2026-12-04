#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes,hashlib,io,unittest,cbor2
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from build_host import build
import support as t
import test_protocols as v
import test_extensions as x
class MetadataTests(unittest.TestCase):
    def test_empty_min_pin_rp_list_retains_existing_policy(self):
        v.setpin();tok=v.token(permissions=32,rp=None);t.decoded(v.config(tok,3,{2:['example.com']}));t.decoded(v.config(tok,3,{2:[]}));token=v.token();_,_,r,_=x.register(algorithm=-7,token=token,extensions={'minPinLength':True});stream=io.BytesIO(r[2][119:]);cbor2.load(stream);self.assertEqual(cbor2.load(stream)['minPinLength'],4)
    @classmethod
    def setUpClass(cls):cls.lib=ctypes.CDLL(str(build()));x.APP=cls.lib
    def setUp(self):v.init(self.lib)
    def token_info(self,p=2,pin="123456"):
        token=v.token(p=p,permissions=64,rp=None,pin=pin);return token,t.decoded(t.ctap(4))
    def plain(self,info,token,key):
        label={25:b'encIdentifier',30:b'encCredStoreState'}[key];k=HKDF(algorithm=hashes.SHA256(),length=16,salt=bytes(32),info=label).derive(token);blob=info[key];self.assertEqual(len(blob),32);return Cipher(algorithms.AES(k),modes.CBC(blob[:16])).decryptor().update(blob[16:])
    def test_metadata_fresh_iv_reboot_pin_rotation_and_mutations(self):
        v.setpin();token,a=self.token_info();b=t.decoded(t.ctap(4));identity=self.plain(a,token,25);initial=self.plain(a,token,30);self.assertNotEqual(a[25],b[25]);self.assertNotEqual(a[30],b[30]);self.assertEqual(identity,self.plain(b,token,25));self.assertEqual(initial,self.plain(b,token,30))
        cid,_,_,_=x.register(algorithm=-7,token=v.token());after=t.decoded(t.ctap(4));changed=self.plain(after,token,30);self.assertNotEqual(initial,changed);self.lib.host_reboot();self.assertEqual(changed,self.plain(t.decoded(t.ctap(4)),token,30));tok=v.token(permissions=4,rp=None);t.decoded(v.management(tok,7,{2:{'type':'public-key','id':cid},3:{'id':b'u','name':'changed'}}));updated=self.plain(t.decoded(t.ctap(4)),token,30);self.assertNotEqual(changed,updated)
        tok=v.token(permissions=4,rp=None);t.decoded(v.management(tok,6,{2:{'type':'public-key','id':cid}}));self.assertNotEqual(updated,self.plain(t.decoded(t.ctap(4)),token,30));t.decoded(x.change_pin());new,a=self.token_info(pin="654321");self.assertNotEqual(token,new);self.assertEqual(identity,self.plain(a,new,25));self.lib.host_reboot();self.assertEqual(identity,self.plain(t.decoded(t.ctap(4)),new,25))
    def test_store_state_survives_gc_and_tracks_committed_power_cut_mutations(self):
        def state():
            out=ctypes.create_string_buffer(16);self.assertEqual(self.lib.storage_credential_state(out),1);return out.raw
        for i in range(35):x.register(uid=bytes([i]),algorithm=-7)
        before=state()
        for i in range(160):self.lib.host_set_counter(i*64);self.assertEqual(self.lib.storage_commit(),1)
        self.assertEqual(before,state());self.lib.host_reboot();self.assertEqual(before,state());snapshot=v.flash(self.lib,0x16000,0x8000)
        for budget in (0,1,12,100,200,500,4095,4096,4500,7000,10000):
            self.lib.host_budget(ctypes.c_long(-1));self.lib.host_load(0x16000,snapshot,len(snapshot));self.lib.host_reboot();self.lib.host_budget(ctypes.c_long(budget));self.lib.credential_delete(0);self.lib.host_reboot();self.assertTrue(self.lib.host_storage_ok());after=state();self.assertEqual(after==before,self.lib.credential_count()==35,budget);self.lib.host_reboot();self.assertEqual(after,state())
    def test_protocol_tokens_are_distinct_and_metadata_uses_selected_protocol(self):
        v.setpin();one,a=self.token_info(1);two,b=self.token_info(2);self.assertNotEqual(one,two);self.assertEqual(self.plain(a,one,25),self.plain(b,two,25));self.assertEqual(self.plain(a,one,30),self.plain(b,two,30))
    def test_payment_authenticated_handle_and_assertion(self):
        for resident in (False,True):
            for enabled in (False,True):
                cid,_,_,_=x.register(uid=bytes([resident,enabled]),algorithm=-7,resident=resident,extensions={'thirdPartyPayment':enabled});a=t.decoded(v.assertion(cid,extensions={'thirdPartyPayment':True})[0]);self.assertEqual(cbor2.loads(a[2][37:])['thirdPartyPayment'],enabled);bad=bytearray(cid);bad[2]^=16;self.assertEqual(v.assertion(bytes(bad))[0][0],0x2e)
    def test_complexity_default_configuration_policy_and_rp_privacy(self):
        self.assertFalse(t.decoded(t.ctap(4))[27]);v.setpin();tok=v.token(permissions=32,rp=None);t.decoded(v.config(tok,3,{2:['example.com'],4:True}));self.assertTrue(t.decoded(t.ctap(4))[27]);self.assertTrue(t.decoded(t.ctap(4))[12]);self.assertEqual(x.change_pin(new='234567')[0],0x37);t.decoded(x.change_pin(new='a4L9x2'));tok=v.token(pin='a4L9x2');cid,key,response,data=x.register(algorithm=-7,extensions={'pinComplexityPolicy':True},token=tok);stream=io.BytesIO(response[2][55+len(cid):]);cbor2.load(stream);self.assertTrue(cbor2.load(stream)['pinComplexityPolicy'])
if __name__=='__main__':unittest.main(verbosity=2)
