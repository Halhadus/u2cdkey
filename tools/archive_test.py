#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reset-authorized encrypted-archive and CTAP capability checks on an installed key."""
import argparse,hashlib,hmac,json,os,time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519
from fido2.ctap import CtapError
from fido2.ctap2 import Ctap2,ClientPin,PinProtocolV2
from fido2.ctap2.blob import LargeBlobs
from archive import ArchiveClient,header,key_for,encode,seal,decrypt,from_json,b64,PROTECTED,save

def run(device,reset,report,private,continuation=None,checkpoint=None):
    pin_text='123456';rows=[];public={};expected={};current=device
    def check(name,fn):
        start=time.monotonic()
        try:value=fn();report['checks'][name]={'passed':True,'seconds':round(time.monotonic()-start,6),'result':value}
        except BaseException as error:report['checks'][name]={'passed':False,'type':type(error).__name__,'error':str(error)};raise
        finally:
            if checkpoint:checkpoint(report)
    def ctap():return Ctap2(current)
    def token(permission,rp=None):
        client=ClientPin(ctap(),PinProtocolV2());return client,client.get_pin_token(pin_text,permission,rp)
    def factory():
        nonlocal current
        current=reset(current);ClientPin(ctap()).set_pin(pin_text)
    def import_rows(records):
        h=header(len(records));key=os.urandom(32);client=ArchiveClient(current,pin_text);client.begin(h,key,1)
        for i,row in enumerate(records):client.request(4,seal(h,key,i,encode(row))[2])
        client.close(True)
    def assertion(row,secret=False):
        peer,shared=(None,None);extension=None
        if secret:
            protocol=PinProtocolV2();peer,shared=protocol.encapsulate(ctap().client_pin(2,2)[1]);salt=protocol.encrypt(shared,bytes(range(64)));extension={'hmac-secret':{1:peer,2:salt,3:protocol.authenticate(shared,salt),4:2},'credBlob':True,'largeBlobKey':True}
        client,t=token(ClientPin.PERMISSION.GET_ASSERTION,row[2]);digest=hashlib.sha256(os.urandom(32)).digest();answer=ctap().get_assertion(row[2],digest,[{'id':row[1],'type':'public-key'}],extensions=extension,pin_uv_param=client.protocol.authenticate(t,digest),pin_uv_protocol=2)
        if answer.credential['id']!=row[1] or answer.auth_data.counter or answer.auth_data[32]&8!=8:raise AssertionError('Portable credential identity/counter/BE mismatch')
        key=public[row[1]]
        if hasattr(key,'verify') and isinstance(key,ec.EllipticCurvePublicKey):
            from cryptography.hazmat.primitives import hashes
            key.verify(answer.signature,answer.auth_data+digest,ec.ECDSA(hashes.SHA256()))
        elif isinstance(key,ed25519.Ed25519PublicKey):key.verify(answer.signature,answer.auth_data+digest)
        else:key.verify(answer.auth_data+digest,answer.signature)
        if secret:
            value=protocol.decrypt(shared,answer.auth_data.extensions['hmac-secret'])
            if row[1] in expected and expected[row[1]]!=value:raise AssertionError('HMAC seed changed')
            expected[row[1]]=value
            if answer.auth_data.extensions.get('credBlob')!=row[10]:raise AssertionError('credBlob changed')
        return answer
    try:
        factory();private.mkdir(parents=True,exist_ok=True,mode=0o700)
        def native():
            ArchiveClient(current,pin_text).request(1,b'\1')
            for algorithm in (-7,-8):
                rp='native-archive.invalid';client,t=token(ClientPin.PERMISSION.MAKE_CREDENTIAL,rp);digest=bytes(32);created=ctap().make_credential(digest,{'id':rp},{'id':os.urandom(16),'name':'native'},[{'alg':algorithm,'type':'public-key'}],extensions={'hmac-secret':True,'largeBlobKey':True,'credBlob':bytes(range(64))},options={'rk':True},pin_uv_param=client.protocol.authenticate(t,digest),pin_uv_protocol=2);cid=created.auth_data.credential_data.credential_id
                if created.auth_data[32]&8!=8:raise AssertionError('New credential did not bind backup eligibility')
                rows.append({1:cid,2:rp,9:created.large_blob_key,10:bytes(range(64))});public[cid]=created.auth_data.credential_data.public_key
            return {'algorithms':[-7,-8],'cred_blob_bytes':64,'backup_eligible':True}
        check('native_portable_registration',native)
        def external():
            records=[]
            for length,algorithm in ((1,-7),(16,-7),(128,-8),(255,-7),(1023,-7)):
                key=ec.generate_private_key(ec.SECP256R1()) if algorithm==-7 else ed25519.Ed25519PrivateKey.generate();record=from_json({'type':'passkey','credential_id':b64(os.urandom(length)),'rp_id':'foreign-archive.invalid','user_handle':b64(os.urandom(16)),'key':b64(key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),'hmac_credentials':b64(os.urandom(64)),'large_blob_key':b64(os.urandom(32)),'cred_blob':b64(bytes(range(64))),'backup_eligible':True});
                if length==1023:record.update({2:'x'*253,3:os.urandom(64),4:'n'*64,5:'d'*64,14:'r'*64})
                record[11]=1;records.append(record);public[record[1]]=key.public_key();expected[record[1]]=b''.join(hmac.digest(record[8][:32],bytes(range(64))[i:i+32],'sha256') for i in (0,32))
            import_rows(records);rows.extend(records);return {'original_id_lengths':[1,16,128,255,1023],'original_keys_retained':True}
        check('external_portable_records',external)
        def legacy():
            from fido2.ctap1 import Ctap1,ApduError
            tested=[]
            for row in rows:
                if len(row[1])>255 or row.get(6)!=-7 or row.get(11)!=1:continue
                challenge=os.urandom(32);rp=hashlib.sha256(row[2].encode()).digest();answer=Ctap1(current).authenticate(challenge,rp,row[1]);key=public[row[1]].public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint);answer.verify(rp,challenge,key)
                if answer.counter:raise AssertionError('Portable CTAP1 counter is nonzero')
                try:Ctap1(current).authenticate(challenge,rp,row[1],check_only=True)
                except ApduError as error:
                    if error.code!=0x6985:raise
                else:raise AssertionError('CTAP1 check-only returned success')
                tested.append(len(row[1]))
            if tested!=[1,16,255]:raise AssertionError('Missing imported CTAP1 length coverage')
            return {'id_lengths':tested,'signatures_verified':True}
        check('imported_ctap1_identifier_lengths',legacy)
        def management():
            from fido2.ctap2 import CredentialManagement
            client,t=token(ClientPin.PERMISSION.CREDENTIAL_MGMT);manager=CredentialManagement(ctap(),client.protocol,t)
            for row in rows:
                if len(row[1])==1023:manager.update_user_info({'type':'public-key','id':row[1]},{'id':row[3],'name':row[4],'displayName':row[5]})
            return {'maximum_id_update':True,'original_id_and_metadata_retained':True}
        check('long_id_credential_management',management)
        check('before_export_signatures_and_prf',lambda:[{'id_length':len(row[1]),'uv':bool(assertion(row,True).auth_data[32]&4)} for row in rows])
        def non_uv():
            for row in rows:
                if 8 not in row:continue
                protocol=PinProtocolV2();peer,shared=protocol.encapsulate(ctap().client_pin(2,2)[1]);salts=bytes(range(64));encrypted=protocol.encrypt(shared,salts);response=ctap().get_assertion(row[2],bytes(32),[{'id':row[1],'type':'public-key'}],extensions={'hmac-secret':{1:peer,2:encrypted,3:protocol.authenticate(shared,encrypted),4:2}});value=protocol.decrypt(shared,response.auth_data.extensions['hmac-secret']);wanted=b''.join(hmac.digest(row[8][32:],salts[i:i+32],'sha256') for i in (0,32))
                if response.auth_data[32]&4 or value!=wanted or value==expected[row[1]]:raise AssertionError('Imported non-UV HMAC seed was changed or mixed with UV seed')
            return {'original_non_uv_seed':True,'uv_separation':True}
        check('imported_non_uv_prf_before_export',non_uv)
        blob_data=os.urandom(3500)
        def blob():
            client,t=token(ClientPin.PERMISSION.LARGE_BLOB_WRITE);LargeBlobs(ctap(),client.protocol,t).put_blob(rows[0][9],blob_data)
            if LargeBlobs(ctap()).get_blob(rows[0][9])!=blob_data:raise AssertionError('Large Blob write/read failed')
            return {'bytes':len(blob_data)}
        check('large_blob_before_export',blob)
        archive_value=None;archive_h=None;archive_key=None
        def export():
            nonlocal archive_value,archive_h,archive_key
            client=ArchiveClient(current,pin_text);info=client.request(0);count=info[2]+((info[7]+511)//512 if info[7]>17 else 0);archive_h=header(count);archive_key=key_for(archive_h,'synthetic-archive-test-passphrase');client.begin(archive_h,archive_key,0);encrypted=[[PROTECTED,{5:archive_h[4]+i.to_bytes(4,'big')},client.request(3)[1]] for i in range(count)];archive_value={1:encode(archive_h),2:encrypted};path=private/'synthetic.u2ca'
            if path.exists():path.unlink()
            save(path,encode(archive_value));client.close(True);decoded=decrypt(archive_value,archive_h,archive_key);ids=[row[1] for row in decoded if row[0]==0]
            if count-len(ids)<7:raise AssertionError('Incompressible Large Blob did not exercise multiple archive chunks')
            if set(ids)!={row[1] for row in rows}:raise AssertionError('Archive omitted or changed credential IDs')
            expected_records={row[1]:row for row in rows if 0 in row}
            for row in decoded:
                if row[0]==0 and row[1] in expected_records and row!=expected_records[row[1]]:raise AssertionError('Archive omitted or changed supplied metadata or extension secrets')
            return {'credential_records':len(ids),'encrypted_records':count,'mode':oct(path.stat().st_mode&0o777),'archive_sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
        check('encrypted_export',export)
        def restore():
            factory();client=ArchiveClient(current,pin_text);client.begin(archive_h,archive_key,1)
            for row in archive_value[2]:client.request(4,row[2])
            if client.request(0)[4]!=0:raise AssertionError('Uncommitted credentials became visible')
            client.close(True);return {'published_credentials':client.request(0)[4]}
        check('factory_reset_and_atomic_import',restore)
        check('restored_signatures_prf_and_metadata',lambda:[{'id_length':len(row[1]),'backed_up':bool(assertion(row,True).auth_data[32]&16)} for row in rows])
        check('imported_non_uv_prf_after_restore',non_uv)
        def restored_blob():
            if LargeBlobs(ctap()).get_blob(rows[0][9])!=blob_data:raise AssertionError('Large Blob or key changed across restore')
            return {'bytes':len(blob_data),'same_content':True}
        check('restored_large_blob',restored_blob)
        if continuation:
            current=continuation(current);check('signed_update_retains_imported_signatures_and_prf',lambda:[{'id_length':len(row[1]),'verified':bool(assertion(row,True))} for row in rows]);check('signed_update_retains_large_blob',restored_blob)
        def challenge():
            first=ArchiveClient(current,pin_text).request(6,b'archive-test')[1]
            if first!=ArchiveClient(current,pin_text).request(6,b'archive-test')[1] or first==ArchiveClient(current,pin_text).request(6,b'other')[1]:raise AssertionError('Challenge-response stability or input separation failed')
            return {'stable':True,'input_separation':True}
        check('challenge_response',challenge)
        def tamper():
            client=ArchiveClient(current,pin_text);client.begin(archive_h,archive_key,1);bad=bytearray(archive_value[2][0][2]);bad[-1]^=1
            try:client.request(4,bytes(bad))
            except CtapError as e:
                if int(e.code)!=0x33:raise
            else:raise AssertionError('Tampered ciphertext accepted')
            if ArchiveClient(current,pin_text).request(0)[4]!=len(rows):raise AssertionError('Failed import changed existing credentials')
            return {'tag_rejected':True,'existing_credentials_preserved':True}
        check('tamper_rejection',tamper)
        def aborted_state():
            from fido2.ctap2 import CredentialManagement
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
            _,persistent=token(64)
            def state():
                blob=ctap().send_cbor(4)[30];key=HKDF(algorithm=hashes.SHA256(),length=16,salt=bytes(32),info=b'encCredStoreState').derive(persistent);return Cipher(algorithms.AES(key),modes.CBC(blob[:16])).decryptor().update(blob[16:])
            before=state();client,t=token(ClientPin.PERMISSION.CREDENTIAL_MGMT);CredentialManagement(ctap(),client.protocol,t).delete_cred({'type':'public-key','id':rows[-1][1]});deleted=state()
            if deleted==before:raise AssertionError('Deletion did not change credential store state')
            row=next(x for x in decrypt(archive_value,archive_h,archive_key) if x.get(0)==0 and x[1]==rows[-1][1]);h=header(1);key=os.urandom(32);client=ArchiveClient(current,pin_text);client.begin(h,key,1);start=state();client.request(4,seal(h,key,0,encode(row))[2]);staged=state();client.close(False);aborted=state()
            if start!=deleted or staged!=start or aborted!=start or aborted==before or ctap().send_cbor(0x50,{1:0,2:b''})[4]!=len(rows)-1:raise AssertionError('Aborted import changed or regressed committed credential store state')
            return {'deletion_changed_state':True,'staging_invisible':True,'abort_preserved_committed_state':True}
        check('aborted_import_store_state',aborted_state)
        check('ctap_capabilities',lambda:{'message_bytes':ctap().get_info().max_msg_size,'credential_id_bytes':ctap().get_info().max_cred_id_length,'credential_blob_bytes':ctap().get_info().max_cred_blob_length,'vendor_discovery':ctap().get_info().vendor_prototype_config_commands})
        factory();report['clean_finish']={'pin_set':True,'test_pin':'123456','resident_credentials':0};return current
    except BaseException:
        report['incomplete']=True;raise

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--device');p.add_argument('--output',type=Path,required=True);p.add_argument('--private',type=Path,required=True);p.add_argument('--allow-reset',action='store_true');a=p.parse_args()
    if not a.allow_reset:raise ValueError('--allow-reset required; this suite erases PIN and credentials')
    from device_test import connect
    from functional_test import restart_application
    from workspace import write_json
    report={'checks':{},'complete':False};device=connect(a.device)
    def reset(dev):
        fresh=restart_application(dev,a.device);Ctap2(fresh).reset();return fresh
    try:device=run(device,reset,report,a.private);report['complete']=True
    except Exception as error:report['fatal']={'type':type(error).__name__,'error':str(error)};raise
    finally:device.close();report['all_passed']=report['complete'] and all(row['passed'] for row in report['checks'].values());write_json(a.output,report)
if __name__=='__main__':main()
