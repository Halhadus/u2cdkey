#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Installed authenticator functional tests. Uses the existing CTAP PIN; never resets the device."""
from build import release_version
import argparse,datetime,getpass,hashlib,json,os,sys,time,traceback
import cbor2
from pathlib import Path
from fido2.ctap import CtapError
from fido2.ctap1 import Ctap1,ApduError
from fido2.ctap2 import Ctap2,ClientPin,CredentialManagement,Config,PinProtocolV1,PinProtocolV2
from fido2.ctap2.blob import LargeBlobs
from device_test import connect
from workspace import write_json

PERM=ClientPin.PERMISSION
def require(value,message):
    if not value:raise AssertionError(message)
def rejected(fn,*codes):
    try:fn()
    except CtapError as error:
        require(int(error.code) in codes,'Unexpected CTAP status '+str(error));return int(error.code)
    raise AssertionError('Authenticator accepted a forbidden operation')
def descriptor(cid):return {'type':'public-key','id':cid}
def blob_hashes(entries):return sorted(hashlib.sha256(cbor2.dumps(x,canonical=True)).hexdigest() for x in entries)

def wait_application(path=None,timeout=30):
    deadline=time.monotonic()+timeout;last=None
    while time.monotonic()<deadline:
        dev=None;ready=False
        try:
            dev=connect(path);status=dev.hid.update(b'\0',timeout=2)
            if len(status)==11 and status[0]==2:Ctap2(dev).get_info();ready=True;return dev
        except (OSError,RuntimeError,TimeoutError) as error:
            last=error
            if getattr(error,'matches',0)>1:raise
        finally:
            if dev is not None and not ready:dev.close()
        time.sleep(0.1)
    raise TimeoutError('Application did not become ready; reconnect the device and retain the cleanup journal') from last

def restart_application(device,path=None):
    from update import wait_root
    try:
        try:device.hid.update(b'\x06',timeout=2)
        except (OSError,TimeoutError):pass
    finally:device.close()
    root,status=wait_root(path)
    try:
        require(int.from_bytes(status[23:27],'little')==1,'Root does not report a bootable application')
        try:root.update(b'\x04',timeout=2)
        except (OSError,TimeoutError):pass
    finally:root.close()
    return wait_application(path)

class FunctionalTest:
    def __init__(self,device,pin,journal,report,output=None,capacity=64,pause=time.sleep,restart=None,reconnect=None):
        self.device=device;self.ctap=Ctap2(device);self.pin=pin;self.path=Path(journal);self.report=report;self.output=output;self.capacity=capacity;self.pause=pause;self.restart=restart;self.reconnect=reconnect;self.counter=None;self.state=None;self.blob_data=None
        self.report.setdefault('checks',{})
    def save(self):
        if self.state is not None:write_json(self.path,self.state)
        if self.output:write_json(self.output,self.report)
    def check(self,name,fn):
        print(name,flush=True);started=time.monotonic()
        try:result=fn();self.report['checks'][name]={'passed':True,'result':result}
        except BaseException as error:self.report['checks'][name]={'passed':False,'type':type(error).__name__,'error':str(error),'errno':getattr(error,'errno',None),'operation':self.report.get('progress'),'traceback':traceback.format_exc()};raise
        finally:
            self.report['checks'][name]['elapsed_seconds']=round(time.monotonic()-started,3);self.save()
        return result
    def checkpoint(self,operation,**details):self.report['progress']={'operation':operation,**details};self.save()
    def token(self,permission,rp=None,protocol=None):
        protocol=protocol or PinProtocolV2();return protocol,ClientPin(self.ctap,protocol).get_pin_token(self.pin,permission,rp)
    def manager(self,permission=PERM.CREDENTIAL_MGMT):
        protocol,token=self.token(permission);return CredentialManagement(self.ctap,protocol,token)
    def args(self,digest,permission,rp,protocol=None):
        protocol,token=self.token(permission,rp,protocol);return {'pin_uv_param':protocol.authenticate(token,digest),'pin_uv_protocol':protocol.VERSION}
    def config(self):
        protocol,token=self.token(PERM.AUTHENTICATOR_CFG);return Config(self.ctap,protocol,token)
    def blobs(self):
        protocol,token=self.token(PERM.LARGE_BLOB_WRITE);return LargeBlobs(self.ctap,protocol,token)
    def prepare(self):
        require(not self.path.exists(),'An unfinished functional test journal exists; run test functional --cleanup first')
        info=self.ctap.get_info();require(info.options.get('clientPin'),'Set a standard CTAP PIN with ./u2cdkey pin set before this test')
        require({1,2}.issubset(info.pin_uv_protocols),'Both PIN protocols are required')
        metadata=self.manager().get_metadata();require(metadata[2]>=2,'At least two free resident slots are needed')
        self.state={'schema':1,'run':os.urandom(8).hex(),'baseline_count':metadata[1],'baseline_blob_hashes':blob_hashes(LargeBlobs(self.ctap).read_blob_array()),'initial_always_uv':bool(info.options.get('alwaysUv')),'restore_always_uv':False,'planned':[],'blob_keys':[]}
        self.save();return {'used':metadata[1],'available_slots':metadata[2],'requested_capacity':self.capacity,'touch_policy':'automatic UP; standard PIN supplies UV'}
    def create(self,rp,uid,alg=-7,rich=False,protect=2,payment=False):
        user={'id':uid,'name':'N'*64 if rich else 'user-001','displayName':'D'*64 if rich else 'User 001'};entity={'id':rp,'name':'R'*64 if rich else 'Service 001'}
        self.state['planned'].append({'rp':rp,'uid':uid.hex()});self.save()
        digest=os.urandom(32);ext={'hmac-secret':True,'largeBlobKey':True,'credBlob':bytes(range(32)),'credProtect':protect};mc_secret=None
        if payment:ext['thirdPartyPayment']=True
        if rich:
            request,mc_secret=self.hmac_request(PinProtocolV2(),bytes(range(32)));ext['hmac-secret-mc']=request
        result=self.ctap.make_credential(digest,entity,user,[{'type':'public-key','alg':alg}],extensions=ext,options={'rk':True},**self.args(digest,PERM.MAKE_CREDENTIAL,rp))
        credential=result.auth_data.credential_data;credential.public_key.verify(result.auth_data+digest,result.att_stmt['sig'])
        require(result.fmt=='packed' and result.auth_data.is_user_verified() and result.auth_data.is_user_present(),'Attestation/UV/UP mismatch')
        require(result.auth_data.extensions.get('credBlob') is True and result.auth_data.extensions.get('hmac-secret') is True,'Credential extensions missing')
        require(result.auth_data.extensions.get('credProtect')==protect and len(result.large_blob_key)==32,'credProtect/largeBlobKey mismatch')
        row={'rp':entity,'user':user,'cid':credential.credential_id,'public':credential.public_key,'key':result.large_blob_key,'protect':protect,'payment':payment,'backup_eligible':bool(result.auth_data.flags&8)}
        if mc_secret is not None:row['mc_hmac']=PinProtocolV2().decrypt(mc_secret,result.auth_data.extensions['hmac-secret-mc'])
        return row
    def assertion(self,row,uv=True,protocol=None,extensions=None):
        digest=os.urandom(32);args=self.args(digest,PERM.GET_ASSERTION,row['rp']['id'],protocol) if uv else {}
        result=self.ctap.get_assertion(row['rp']['id'],digest,[descriptor(row['cid'])],extensions=extensions,**args);self.verify(row,result,digest,uv);return result
    def verify(self,row,result,digest,uv=True):
        row['public'].verify(result.auth_data+digest,result.signature)
        require(result.credential['id']==row['cid'] and result.auth_data.rp_id_hash==hashlib.sha256(row['rp']['id'].encode()).digest(),'Credential/RP binding mismatch')
        require(result.auth_data.is_user_present() and result.auth_data.is_user_verified()==uv,'UP/UV mismatch')
        require(bool(result.auth_data.flags&8)==row['backup_eligible'],'Backup eligibility changed')
        if row['backup_eligible']:require(result.auth_data.counter==0,'Portable credential counter must be zero')
        else:require(self.counter is None or result.auth_data.counter>self.counter,'Signature counter did not increase');self.counter=result.auth_data.counter
    def metadata(self,rows):
        self.checkpoint('metadata.get_token',credentials=len(rows));manager=self.manager();self.checkpoint('metadata.enumerate_rps',credentials=len(rows));rps={x[3]['id']:x for x in manager.enumerate_rps()}
        for i,row in enumerate(rows):
            self.checkpoint('metadata.enumerate_credential',index=i,total=len(rows))
            rp=rps[row['rp']['id']];require(rp[3]==row['rp'],'RP metadata was truncated or changed')
            found=[x for x in manager.enumerate_creds(rp[4]) if x[7]['id']==row['cid']];require(len(found)==1,'Credential missing from enumeration');found=found[0]
            require(found[6]==row['user'] and found[8]==row['public'] and found[10]==row['protect'] and found[11]==row['key'] and found.get(12) is row.get('payment',False),'Credential metadata mismatch')
    def rich_credentials(self):
        run=self.state['run'];rp=run+'a'*(63-len(run))+'.'+'b'*63+'.'+'c'*63+'.'+'d'*61
        require(len(rp)==253,'Test RP length mismatch');self.rich=[self.create(rp,os.urandom(64),alg,True,protect) for alg,protect in ((-7,2),(-8,3))];self.metadata(self.rich)
        for row in self.rich:
            for protocol in (PinProtocolV1(),PinProtocolV2()):
                result=self.assertion(row,protocol=protocol,extensions={'credBlob':True,'largeBlobKey':True});require(result.auth_data.extensions['credBlob']==bytes(range(32)) and result.large_blob_key==row['key'],'Assertion extensions mismatch')
        return {'algorithms':['ES256','Ed25519'],'pin_protocols':[1,2],'rp_id_bytes':253,'rp_name_bytes':64,'user_id_bytes':64,'user_name_bytes':64,'display_name_bytes':64,'cred_blob_bytes':32,'all_metadata_preserved':True}
    def discover_and_manage(self):
        digest=os.urandom(32);rp=self.rich[0]['rp']['id'];results=self.ctap.get_assertions(rp,digest,**self.args(digest,PERM.GET_ASSERTION,rp));by_id={x['cid']:x for x in self.rich}
        require(len(results)==2,'Discoverable/GetNextAssertion count mismatch')
        for result in results:
            row=by_id[result.credential['id']];self.verify(row,result,digest);require(result.user['id']==row['user']['id'],'Discoverable user ID mismatch')
        row=self.rich[0];changed={**row['user'],'name':'updated-test-user','displayName':'updated-test-display'};self.manager().update_user_info(descriptor(row['cid']),changed);original=row['user'];row['user']=changed;self.metadata(self.rich);self.manager().update_user_info(descriptor(row['cid']),original);row['user']=original
        return {'discoverable_assertions':2,'get_next_assertion':True,'update_user_info_roundtrip':True}
    def protections(self):
        if self.state['initial_always_uv']:
            rejected(lambda:self.assertion(self.rich[0],uv=False),0x36);return {'always_uv_enforced':True,'non_uv_tests':'blocked by existing AlwaysUV policy'}
        self.assertion(self.rich[0],uv=False);rejected(lambda:self.assertion(self.rich[1],uv=False),0x2e)
        rejected(lambda:self.ctap.get_assertion(self.rich[0]['rp']['id'],os.urandom(32)),0x2e)
        row=self.rich[0];digest=os.urandom(32);rejected(lambda:self.ctap.get_assertion('wrong-rp.invalid',digest,[descriptor(row['cid'])],**self.args(digest,PERM.GET_ASSERTION,'wrong-rp.invalid')),0x2e)
        cid=bytearray(row['cid']);cid[-1]^=1;rejected(lambda:self.ctap.get_assertion(row['rp']['id'],digest,[descriptor(bytes(cid))],**self.args(digest,PERM.GET_ASSERTION,row['rp']['id'])),0x2e)
        rejected(lambda:self.ctap.make_credential(digest,row['rp'],row['user'],[{'type':'public-key','alg':-7}],exclude_list=[descriptor(row['cid'])],**self.args(digest,PERM.MAKE_CREDENTIAL,row['rp']['id'])),0x19)
        return {'cred_protect_2_allowlist_only_without_uv':True,'cred_protect_3_requires_uv':True,'wrong_rp_tampered_id_and_exclude_list_rejected':True}
    def hmac_request(self,protocol,salts):
        peer=self.ctap.client_pin(protocol.VERSION,2)[1];agreement,secret=protocol.encapsulate(peer);encrypted=protocol.encrypt(secret,salts);return {1:agreement,2:encrypted,3:protocol.authenticate(secret,encrypted),4:protocol.VERSION},secret
    def hmac_value(self,row,protocol,salts,uv=True):
        request,secret=self.hmac_request(protocol,salts);response=self.assertion(row,uv,protocol,{'hmac-secret':request});return protocol.decrypt(secret,response.auth_data.extensions['hmac-secret'])
    def hmac_extensions(self):
        salts=bytes(range(64));row=self.rich[0];a=self.hmac_value(row,PinProtocolV1(),salts);b=self.hmac_value(row,PinProtocolV2(),salts)
        require(a==b and len(a)==64 and a[:32]==row['mc_hmac'],'hmac-secret protocols/makeCredential output mismatch')
        require(self.hmac_value(row,PinProtocolV2(),salts[:32])==a[:32],'Single salt output mismatch');row['hmac_expected']=a
        if not self.state['initial_always_uv']:require(self.hmac_value(row,PinProtocolV2(),salts,False)!=a,'UV/non-UV hmac-secret keys were not separated')
        return {'pin_protocols':[1,2],'one_and_two_salts':True,'hmac_secret_mc_matches_uv_assertion':True,'uv_separation_checked':not self.state['initial_always_uv']}
    def modern_metadata(self):
        identifiers=[]
        for protocol in (PinProtocolV1(),PinProtocolV2()):
            _,token=self.token(PERM.PERSISTENT_CREDENTIAL_MGMT,protocol=protocol);a=self.ctap.get_info();b=self.ctap.get_info();identity=a.get_identifier(token);store=a.get_cred_store_state(token)
            require(len(identity)==len(store)==16 and a.enc_identifier!=b.enc_identifier and a.enc_cred_store_state!=b.enc_cred_store_state,'Encrypted metadata/IV mismatch');require(identity==b.get_identifier(token) and store==b.get_cred_store_state(token),'Read-only GetInfo changed metadata');identifiers.append(identity)
        require(identifiers[0]==identifiers[1],'PIN protocols decrypted different device IDs');self.metadata_token=token;self.metadata_identifier=identity;before=store
        row=self.create('payment-'+self.state['run']+'.test',os.urandom(32),payment=True);require(self.ctap.get_info().get_cred_store_state(token)!=before,'Resident creation did not change store state');self.metadata([row]);response=self.assertion(row,extensions={'thirdPartyPayment':True});require(response.auth_data.extensions['thirdPartyPayment'] is True,'Resident payment flag was lost')
        for enabled in (False,True):
            digest=os.urandom(32);result=self.ctap.make_credential(digest,row['rp'],{'id':os.urandom(32)},[{'type':'public-key','alg':-7}],extensions={'thirdPartyPayment':enabled},options={'rk':False},**self.args(digest,PERM.MAKE_CREDENTIAL,row['rp']['id']));credential=result.auth_data.credential_data;credential.public_key.verify(result.auth_data+digest,result.att_stmt['sig']);digest=os.urandom(32);assertion=self.ctap.get_assertion(row['rp']['id'],digest,[descriptor(credential.credential_id)],extensions={'thirdPartyPayment':True},**self.args(digest,PERM.GET_ASSERTION,row['rp']['id']));credential.public_key.verify(assertion.auth_data+digest,assertion.signature);require(assertion.auth_data.extensions['thirdPartyPayment'] is enabled,'Non-resident payment flag mismatch')
        self.metadata_store=self.ctap.get_info().get_cred_store_state(token);return {'pin_protocols':[1,2],'encrypted_identifier_and_store_state':True,'fresh_ivs':True,'resident_mutation_changes_state':True,'resident_and_nonresident_payment_flags':True,'pin_complexity_policy':self.ctap.get_info().pin_complexity_policy,'mandatory_boot_unlock':False}
    def large_blobs(self):
        key=self.rich[0]['key'];self.state['blob_keys'].append(key.hex());self.save();self.blob_data=os.urandom(3000);blobs=self.blobs();self.baseline_blobs=blobs.read_blob_array();blobs.put_blob(key,self.blob_data);require(blobs.get_blob(key)==self.blob_data,'Large Blob readback mismatch');return {'payload_bytes':len(self.blob_data),'fragmented_write':True,'independent_aead_readback':True}
    def persistence(self):
        require(self.restart is not None,'A real reboot callback is required');self.device=self.restart(self.device);self.ctap=Ctap2(self.device);self.metadata(self.rich)
        if hasattr(self,'metadata_token'):
            info=self.ctap.get_info();require(info.get_identifier(self.metadata_token)==self.metadata_identifier and info.get_cred_store_state(self.metadata_token)==self.metadata_store,'Encrypted metadata changed across reboot')
        require(self.hmac_value(self.rich[0],PinProtocolV2(),bytes(range(64)))==self.rich[0]['hmac_expected'],'hmac-secret changed across reboot');require(self.blobs().get_blob(self.rich[0]['key'])==self.blob_data,'Large Blob changed across reboot');return {'signed_root_application_reboot':True,'resident_metadata_hmac_and_blob_preserved':True}
    def configuration(self):
        info=self.ctap.get_info();self.config().set_min_pin_length(info.min_pin_length);require(not self.ctap.get_info().force_pin_change,'Same minimum PIN length unexpectedly forced a change')
        if not self.state['initial_always_uv']:
            self.state['restore_always_uv']=True;self.save();self.config().toggle_always_uv();require(self.ctap.get_info().options['alwaysUv'],'AlwaysUV toggle did not apply');rejected(lambda:self.assertion(self.rich[0],False),0x36);self.assertion(self.rich[0]);self.config().toggle_always_uv();require(not self.ctap.get_info().options['alwaysUv'],'AlwaysUV restore failed');self.state['restore_always_uv']=False;self.save()
        return {'minimum_pin_length_unchanged':info.min_pin_length,'always_uv_enforced_and_original_policy_preserved':True}
    def u2f(self):
        u2f=Ctap1(self.device);require(u2f.get_version()=='U2F_V2','U2F version mismatch');challenge=os.urandom(32);rp='u2cdkey-u2f-'+self.state['run']+'.test';app=hashlib.sha256(rp.encode()).digest()
        if self.state['initial_always_uv']:
            try:u2f.register(challenge,app)
            except ApduError as error:require(error.code==0x6986,'Unexpected U2F policy rejection');return {'version':'U2F_V2','blocked_by_existing_always_uv':True}
            raise AssertionError('U2F bypassed AlwaysUV')
        registration=u2f.register(challenge,app);registration.verify(app,challenge);challenge=os.urandom(32);result=u2f.authenticate(challenge,app,registration.key_handle);result.verify(app,challenge,registration.public_key);require(result.user_presence==1,'U2F UP missing')
        try:u2f.authenticate(challenge,app,registration.key_handle,True)
        except ApduError as error:require(error.code==0x6985,'U2F check-only status mismatch')
        else:raise AssertionError('U2F check-only was accepted as authentication')
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        public=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),registration.public_key);digest=os.urandom(32);assertion=self.ctap.get_assertion(rp,digest,[descriptor(registration.key_handle)],**self.args(digest,PERM.GET_ASSERTION,rp));public.verify(assertion.signature,assertion.auth_data+digest,ec.ECDSA(hashes.SHA256()))
        digest=os.urandom(32);created=self.ctap.make_credential(digest,{'id':rp},{'id':os.urandom(32)},[{'type':'public-key','alg':-7}],options={'rk':False},**self.args(digest,PERM.MAKE_CREDENTIAL,rp));key=created.auth_data.credential_data.public_key;q=b'\x04'+key[-2]+key[-3];challenge=os.urandom(32);result=u2f.authenticate(challenge,app,created.auth_data.credential_data.credential_id);result.verify(app,challenge,q)
        return {'ctap1_to_ctap2_and_ctap2_to_ctap1':True,'registration_attestation_and_authentication_signatures_verified':True,'check_only':True,'resident_slots_used':0}
    def token_lifetime(self):
        protocol,token=self.token(PERM.CREDENTIAL_MGMT);manager=CredentialManagement(self.ctap,protocol,token);self.pause(31);rejected(manager.get_metadata,0x33)
        protocol,token=self.token(PERM.PERSISTENT_CREDENTIAL_MGMT);manager=CredentialManagement(self.ctap,protocol,token);self.pause(31);manager.get_metadata();rejected(lambda:manager.delete_cred(descriptor(self.rich[0]['cid'])),0x33)
        return {'unused_normal_token_expires':True,'persistent_read_only_token_survives':True,'persistent_token_cannot_delete_credentials':True,'wait_seconds':62}
    def delete_planned(self):
        planned={(x['rp'],bytes.fromhex(x['uid'])) for x in self.state['planned']};self.checkpoint('cleanup.get_management_token');manager=self.manager();deleted=0;self.checkpoint('cleanup.enumerate_rps')
        try:rps=manager.enumerate_rps()
        except CtapError as error:
            if int(error.code)!=0x2e:raise
            rps=[]
        for i,rp in enumerate(rps):
            if not any(name==rp[3]['id'] for name,uid in planned):continue
            self.checkpoint('cleanup.enumerate_credentials',rp_index=i,total_rps=len(rps),deleted=deleted)
            for row in manager.enumerate_creds(rp[4]):
                if (rp[3]['id'],row[6]['id']) in planned:self.checkpoint('cleanup.delete_credential',deleted=deleted);manager.delete_cred(row[7]);deleted+=1
        return deleted
    def capacity_test(self):
        self.delete_planned();available=self.manager().get_metadata()[2];target=min(self.capacity,available);rows=[];full=False
        # Match the native 64-rich-unique-RP profile; full-length fields were tested separately.
        for i in range(target):
            self.checkpoint('capacity.make_credential',index=i,total=target,completed=len(rows))
            try:row=self.create('t'+self.state['run'][:8]+'-%02d.test'%i,os.urandom(32),-8 if i%2 else -7)
            except CtapError as error:
                if int(error.code)!=0x28:raise
                full=True;break
            rows.append(row)
            if (i+1)%8==0:print('resident_capacity: created %d/%d'%(i+1,target),flush=True)
        self.checkpoint('capacity.created_all',completed=len(rows))
        self.metadata(rows);metadata=self.manager().get_metadata();require(metadata[1]==self.state['baseline_count']+len(rows),'Capacity count mismatch')
        self.checkpoint('capacity.reboot',completed=len(rows));self.device=self.restart(self.device);self.ctap=Ctap2(self.device);self.metadata(rows)
        for i,row in enumerate(rows):
            self.checkpoint('capacity.verify_assertion',index=i,total=target)
            result=self.assertion(row,extensions={'credBlob':True,'largeBlobKey':True});require(result.auth_data.extensions['credBlob']==bytes(range(32)) and result.large_blob_key==row['key'],'Capacity credential extensions changed after reboot')
        if self.blob_data is not None:require(self.blobs().get_blob(self.rich[0]['key'])==self.blob_data,'Capacity writes damaged Large Blobs')
        if not full and target==available:
            rp='overflow-'+self.state['run']+'.test';rejected(lambda:self.create(rp,os.urandom(32)),0x28)
        return {'created_and_independently_verified':len(rows),'requested':self.capacity,'maximum_remaining_estimate':available,'profile_store_full':full,'initial_user_credentials_preserved':self.state['baseline_count'],'all_metadata_verified_after_reboot':True,'both_algorithms':len(rows)>1,'large_blob_coexists':True}
    def cleanup(self):
        if self.state is None:return {'needed':False}
        if self.state.get('restore_always_uv'):
            if self.ctap.get_info().options.get('alwaysUv')!=self.state['initial_always_uv']:self.config().toggle_always_uv()
            self.state['restore_always_uv']=False;self.save()
        for key in self.state['blob_keys']:self.checkpoint('cleanup.delete_test_blob');self.blobs().delete_blob(bytes.fromhex(key))
        remaining=blob_hashes(LargeBlobs(self.ctap).read_blob_array());require(all(x in remaining for x in self.state['baseline_blob_hashes']),'An existing Large Blob entry changed; journal retained')
        deleted=self.delete_planned();count=self.manager().get_metadata()[1];require(count==self.state['baseline_count'],'Resident count differs after cleanup; journal retained')
        self.path.unlink(missing_ok=True);self.state=None;return {'deleted_test_credentials':deleted,'final_resident_count':count,'original_policy_restored':True,'preexisting_blob_entries_preserved':True}
    def run(self,cleanup_only=False):
        if cleanup_only:
            self.state=json.loads(self.path.read_text());require(self.state.get('schema')==1,'Unsupported cleanup journal');self.check('cleanup',self.cleanup);return
        self.check('preconditions',self.prepare)
        try:
            for name,fn in [('rich_resident_credentials',self.rich_credentials),('discovery_and_credential_management',self.discover_and_manage),('credential_protection',self.protections),('hmac_secret_extensions',self.hmac_extensions),('modern_metadata_and_payment',self.modern_metadata),('large_blobs',self.large_blobs),('reboot_persistence',self.persistence),('configuration_policy',self.configuration),('u2f',self.u2f),('token_lifetime',self.token_lifetime),('resident_capacity',self.capacity_test)]:self.check(name,fn)
            self.check('selection',lambda:self.ctap.selection())
        except BaseException as primary:
            try:
                if isinstance(primary,(OSError,TimeoutError)) and self.reconnect:
                    self.checkpoint('cleanup.reconnect_after_transport_failure');self.device.close();self.device=self.reconnect();self.ctap=Ctap2(self.device)
                self.check('cleanup',self.cleanup)
            except BaseException as error:self.report['cleanup_error']={'type':type(error).__name__,'error':str(error)};self.save()
            raise
        else:self.check('cleanup',self.cleanup)

def main():
    from config import WORKSPACE
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--device');p.add_argument('--output',type=Path,required=True);p.add_argument('--capacity',type=int,choices=range(2,65),default=64);p.add_argument('--cleanup',action='store_true');a=p.parse_args();report={'version':release_version(),'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'checks':{},'physical_target':True,'ctap_certification':False,'complete':False};runner=None;device=None;exitcode=1
    try:
        device=connect(a.device);require(Ctap2(device).get_info().options.get('clientPin'),'Standard CTAP PIN is not set; run ./u2cdkey pin set once first')
        pin=getpass.getpass('Existing standard CTAP PIN (never saved): ');runner=FunctionalTest(device,pin,WORKSPACE/'state/functional-test.json',report,a.output,a.capacity,restart=lambda d:restart_application(d,a.device),reconnect=lambda:wait_application(a.device));runner.run(a.cleanup);report['complete']=True;exitcode=0
    except KeyboardInterrupt:report['fatal']={'type':'KeyboardInterrupt','error':'Interrupted; cleanup journal retained if cleanup could not finish'};exitcode=130
    except Exception as error:report['fatal']={'type':type(error).__name__,'error':str(error)};print(str(error),file=sys.stderr)
    finally:
        if runner:runner.device.close()
        elif device:device.close()
        report['all_passed']=report['complete'] and bool(report['checks']) and all(x['passed'] for x in report['checks'].values());write_json(a.output,report);print(a.output)
    return exitcode
if __name__=='__main__':raise SystemExit(main())
