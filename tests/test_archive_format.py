#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host archive validation before a device transaction."""
import hashlib,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import archive
from fido2.ctap import CtapError
class ArchiveFormatTests(unittest.TestCase):
    def item(self):
        key=ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        return {'type':'passkey','credential_id':archive.b64(b'id'),'rp_id':'archive.invalid','user_handle':'','key':archive.b64(key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),'backup_eligible':True}
    def test_json_rejects_invalid_lengths_types_and_policy(self):
        for field,values in {'credential_id':['',archive.b64(bytes(1024))],'rp_id':['','x'*254,123],'user_handle':[archive.b64(bytes(65))],'user_name':['é'*33,None],'display_name':['x'*65],'rp_name':['x'*65],'hmac_credentials':[archive.b64(bytes(n)) for n in (1,32,65)],'large_blob_key':[archive.b64(bytes(n)) for n in (1,31,33)],'cred_blob':[archive.b64(bytes(65))],'cred_protect':[0,4,True],'payments':[0,1],'counter':[1,False],'backup_eligible':[False,1]}.items():
            for value in values:
                with self.subTest(field=field,value_type=type(value).__name__),self.assertRaises((ValueError,TypeError)):archive.from_json({**self.item(),field:value})
    def test_maximum_metadata_is_lossless(self):
        item={**self.item(),'credential_id':archive.b64(bytes(1023)),'rp_id':'x'*253,'user_handle':archive.b64(bytes(64)),'user_name':'é'*32,'display_name':'d'*64,'rp_name':'r'*64,'hmac_credentials':archive.b64(bytes(64)),'large_blob_key':archive.b64(bytes(32)),'cred_blob':archive.b64(bytes(64)),'cred_protect':3,'payments':True};row=archive.from_json(item);archive.validate_records([row]);self.assertEqual(archive.from_json(archive.to_json(row)),row)
    def test_headers_reject_boolean_aliases_and_malformed_shapes(self):
        h=archive.header(1)
        for bad in ([],{**h,2:True},{**h,6:True},{**h,6:0},{**h,6:129},{**h,4:b'x'},{**h,5:[]},{**h,5:{True:65536,2:3,3:4}}):
            with self.assertRaises(ValueError):archive.validate_header(bad)
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'invalid.u2ca'
            for bad in ([],{1:archive.encode([]),2:[]},{True:archive.encode(h),2:[]}):
                path.write_bytes(archive.encode(bad))
                with self.assertRaises(ValueError):archive.validate(path)
    def test_complete_blob_integrity_duplicates_and_record_types(self):
        content=archive.encode([{'data':bytes(range(256))*3}]);blob=content+hashlib.sha256(content).digest()[:16];parts=[{0:1,1:i,2:len(blob),3:blob[i:i+512]} for i in range(0,len(blob),512)];row=archive.from_json(self.item());archive.validate_records([row,*parts])
        for rows in ([],[row,row],parts[:-1],parts[::-1],[{**parts[0],3:b'bad'}],[{**row,0:False}],[{**row,11:True}],[{**row,12:0}],[{**row,16:bytes(32)}],[{**row,17:0}]):
            with self.assertRaises((ValueError,TypeError)):archive.validate_records(rows)
    def test_authenticated_invalid_record_is_rejected_before_connect(self):
        row={**archive.from_json(self.item()),11:0};h=archive.header(1);key=bytes(32);value={1:archive.encode(h),2:[archive.seal(h,key,0,archive.encode(row))]}
        with self.assertRaises(ValueError):archive.decrypt(value,h,key)
    def test_abort_is_idempotent_but_commit_and_other_errors_propagate(self):
        client=object.__new__(archive.ArchiveClient)
        with patch.object(client,'request',side_effect=CtapError(0x30)):
            client.close(False)
            with self.assertRaises(CtapError):client.close(True)
        with patch.object(client,'request',side_effect=CtapError(0x33)),self.assertRaises(CtapError):client.close(False)
if __name__=='__main__':unittest.main(verbosity=2)
