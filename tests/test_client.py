#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent Yubico python-fido2 client against actual CTAP C handlers."""
import ctypes,hashlib,unittest
from fido2.ctap import CtapDevice
from fido2.hid import CAPABILITY,CTAPHID
from fido2.ctap2 import Ctap2,ClientPin,Config,CredentialManagement
from fido2.ctap2.blob import LargeBlobs
from build_host import build
import support
class Device(CtapDevice):
    @property
    def capabilities(self):return CAPABILITY.CBOR
    def call(self,cmd,data=b'',event=None,on_keepalive=None):
        if cmd!=CTAPHID.CBOR:raise ValueError('CBOR only in this adapter')
        return support.raw_call('ctap_request',data)
    @classmethod
    def list_devices(cls):return iter(())
class ClientTests(unittest.TestCase):
    def test_pin_credentials_config_and_blobs(self):
        support.LIB.host_init();ctap=Ctap2(Device());pin=ClientPin(ctap);self.assertEqual(pin.protocol.VERSION,2);pin.set_pin('123456');token=pin.get_pin_token('123456',ClientPin.PERMISSION.MAKE_CREDENTIAL|ClientPin.PERMISSION.GET_ASSERTION,'example.com');h=hashlib.sha256(b'client').digest()
        cred=ctap.make_credential(h,{'id':'example.com'},{'id':b'user','name':'name','displayName':'User'},[{'type':'public-key','alg':-7}],extensions={'largeBlobKey':True,'hmac-secret':True,'credProtect':2,'credBlob':b'data'},options={'rk':True},pin_uv_param=pin.protocol.authenticate(token,h),pin_uv_protocol=2)
        cid=cred.auth_data.credential_data.credential_id;token=pin.get_pin_token('123456',ClientPin.PERMISSION.GET_ASSERTION,'example.com');r=ctap.get_assertion('example.com',h,[{'type':'public-key','id':cid}],pin_uv_param=pin.protocol.authenticate(token,h),pin_uv_protocol=2);cred.auth_data.credential_data.public_key.verify(r.auth_data+h,r.signature)
        token=pin.get_pin_token('123456',ClientPin.PERMISSION.CREDENTIAL_MGMT);manager=CredentialManagement(ctap,pin.protocol,token);self.assertEqual(manager.get_metadata()[1],1);rps=manager.enumerate_rps();creds=manager.enumerate_creds(rps[0][4]);self.assertEqual(creds[0][7]['id'],cid)
        manager.update_user_info({'id':cid,'type':'public-key'},{'id':b'user','name':'updated'});self.assertEqual(manager.enumerate_creds(rps[0][4])[0][6]['name'],'updated')
        token=pin.get_pin_token('123456',ClientPin.PERMISSION.LARGE_BLOB_WRITE);blobs=LargeBlobs(ctap,pin.protocol,token);blobs.put_blob(cred.large_blob_key,b'test-blob');self.assertEqual(blobs.get_blob(cred.large_blob_key),b'test-blob')
        token=pin.get_pin_token('123456',ClientPin.PERMISSION.AUTHENTICATOR_CFG);config=Config(ctap,pin.protocol,token);config.set_min_pin_length(8,['example.com'],True);self.assertTrue(ctap.get_info().force_pin_change);pin.change_pin('123456','12345678');self.assertFalse(ctap.get_info().force_pin_change)
if __name__=='__main__':
    support.LIB=ctypes.CDLL(str(build()));unittest.main(verbosity=2)
