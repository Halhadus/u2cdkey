#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
import ctypes,hashlib,hmac,json,os,struct,unittest
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from build_host import build,ROOT
import support as t
import test_protocols as v
LIB=None
REPORT={}
BASE=0x16000;SIZE=0x8000;JOURNAL_END=0x1c000

def reg(uid=b'u',rp='example.com',resident=True,rich=False,lengths=None):
    extensions={'hmac-secret':True,'credProtect':1,'credBlob':bytes(range(32)),**({'largeBlobKey':True} if resident else {})} if rich else None
    data={1:hashlib.sha256(b'mc').digest(),2:{'id':rp,'name':'Service'},3:{'id':uid,'name':'name','displayName':'User'},4:[{'alg':-7,'type':'public-key'}],7:{'rk':resident}}
    if extensions:data[6]=extensions
    if lengths:
        data[2]['name']=lengths[0];data[3]['name']=lengths[1];data[3]['displayName']=lengths[2]
    result=t.ctap(1,data)
    if result[0]:return result[0],None,None,None
    decoded=t.decoded(result);ad=decoded[2];n=int.from_bytes(ad[53:55],'big');return 0,ad[55:55+n],decoded,data

def image():return v.flash(LIB,BASE,SIZE)
def restore(data):LIB.host_budget(ctypes.c_long(-1));LIB.host_load(BASE,data,len(data));LIB.host_reboot();t.LIB=LIB

def verify(cid,rp='example.com'):
    r,h=v.assertion(cid,rp=rp);return r

def full_blob(data=b'x'*850):
    import cbor2
    b=cbor2.dumps([{'data':data}]);return b+hashlib.sha256(b).digest()[:16]
def write_max_blob():
    blob=full_blob(b'x'*4070);assert len(blob)==4096
    for off in range(0,len(blob),960):t.decoded(t.ctap(12,{2:blob[off:off+960],3:off,**({4:len(blob)} if off==0 else {})}))
    return blob

class StorageTests(unittest.TestCase):
    def setUp(self):v.init(LIB)
    def test_nonresident_1000_no_slot_no_storage_writes(self):
        before=image();saved=[]
        for i in range(1000):
            status,cid,result,_=reg(str(i).encode(),rp='n%d.example'%i,resident=False,rich=True);self.assertEqual(status,0)
            if i in (0,499,999):saved.append((cid,'n%d.example'%i))
        self.assertEqual(LIB.credential_count(),0);self.assertEqual(image(),before);LIB.host_reboot()
        for cid,rp in saved:self.assertEqual(verify(cid,rp)[0],0)
        REPORT['nonresident']={'registrations':1000,'resident_slots_used':0,'registration_storage_bytes_changed':0,'handle_bytes':64}
    def test_independent_ccm_and_tamper_rp_binding(self):
        status,cid,result,_=reg(resident=False,rich=True);self.assertEqual(status,0);master=ctypes.create_string_buffer(32);LIB.host_master_key(master);key=HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes(32),info=b'U2C-wrap').derive(master.raw)
        private=AESCCM(key,tag_length=16).decrypt(cid[4:16],cid[16:],cid[:4]+hashlib.sha256(b'example.com').digest());self.assertEqual(len(private),32)
        self.assertEqual(verify(cid)[0],0);self.assertEqual(verify(cid,'evil.example')[0],0x2e)
        for i in range(64):
            changed=bytearray(cid);changed[i]^=1;self.assertEqual(verify(bytes(changed))[0],0x2e)
        LIB.host_reboot();self.assertEqual(verify(cid)[0],0);t.decoded(t.ctap(7));self.assertEqual(verify(cid)[0],0x2e)
    def test_nonresident_hmac_secret_uv_separation_and_reboot(self):
        import cbor2
        status,cid,_,_=reg(resident=False,rich=True);self.assertEqual(status,0);master=ctypes.create_string_buffer(32);LIB.host_master_key(master);salt=hashlib.sha256(b'stable salt').digest();outputs=[]
        def response(tok=None):
            q,k=v.agree(2);encrypted=v.encrypt(2,k,salt);ext={1:q,2:encrypted,3:hmac.digest(k[:32],encrypted,'sha256'),4:2};r=t.decoded(v.assertion(cid,tok=tok,extensions={'hmac-secret':ext})[0]);return v.decrypt(2,k,cbor2.loads(r[2][37:])['hmac-secret'])
        outputs.append(response());LIB.host_reboot();self.assertEqual(response(),outputs[0]);v.setpin();outputs.append(response(v.token()))
        for uv in (0,1):
            info=b'U2C-hmac-secret'+hashlib.sha256(b'example.com').digest()+cid[4:16]+cid[2:3]+bytes([uv]);secret=HKDF(algorithm=hashes.SHA256(),length=32,salt=bytes(32),info=info).derive(master.raw);self.assertEqual(outputs[uv],hmac.digest(secret,salt,'sha256'))
        self.assertNotEqual(*outputs);LIB.host_reboot();self.assertEqual(response(v.token()),outputs[1]);self.assertEqual(LIB.credential_count(),0)
    def test_64_resident_unique_rps_preserve_all_requested_fields(self):
        saved=[]
        for i in range(64):
            uid=hashlib.sha256(str(i).encode()).digest();rp='service-%03d.example'%i;names=('Service %03d'%i,'user-%03d'%i,'User %03d'%i)
            status,cid,result,_=reg(uid,rp,rich=True,lengths=names);self.assertEqual(status,0,(i,status));saved.append((cid,rp,uid,names,result[5]))
        self.assertEqual(LIB.credential_count(),64);self.assertEqual(t.decoded(t.ctap(4))[20],0)
        blob=write_max_blob();before_used=LIB.storage_live_bytes();LIB.host_reboot();self.assertEqual(LIB.credential_count(),64)
        for cid,rp,uid,names,large_key in saved:
            r,h=v.assertion(cid,rp=rp,extensions={'credBlob':True,'largeBlobKey':True});decoded=t.decoded(r);self.assertEqual(decoded[4]['id'],uid);self.assertEqual(decoded[7],large_key);import cbor2;self.assertEqual(cbor2.loads(decoded[2][37:])['credBlob'],bytes(range(32)))
        self.assertEqual(b''.join(t.decoded(t.ctap(12,{1:960,3:off}))[1] for off in range(0,4096,960)),blob)
        # Management sees full names/RP metadata, independent of assertion's minimal user entity.
        v.setpin();tok=v.token(permissions=4,rp=None);rps=[];r=t.decoded(v.management(tok,2));rps.append(r)
        for _ in range(r[5]-1):rps.append(t.decoded(v.management(tok,3)))
        self.assertEqual(len(rps),64)
        for r in rps:
            i=int(r[3]['id'].split('-')[1].split('.')[0]);self.assertEqual(r[3]['name'],saved[i][3][0]);creds=t.decoded(v.management(tok,4,{1:r[4]}));self.assertEqual(creds[6]['name'],saved[i][3][1]);self.assertEqual(creds[6]['displayName'],saved[i][3][2])
        REPORT['rich_64_unique_rps']={'credentials':64,'rp_id_bytes':len(saved[0][1]),'rp_name_bytes':len(saved[0][3][0]),'user_id_bytes':32,'username_bytes':8,'display_name_bytes':8,'cred_blob_bytes':32,'hmac_secret':True,'large_blob_key':True,'large_blob_array_bytes':len(blob),'live_record_bytes':before_used,'free_after_compaction_estimate':LIB.storage_free_bytes()}
    def test_50_accounts_with_longer_email_and_display_names(self):
        saved=[]
        for i in range(50):
            rp='service-%03d.example.test'%i;names=('Service %03d long title'%i,'account-%03d@example.test'%i,'Example account number %03d'%i);status,cid,_,_=reg(hashlib.sha256(str(i).encode()).digest(),rp,rich=True,lengths=names);self.assertEqual(status,0);saved.append((cid,rp,names))
        blob=write_max_blob();LIB.host_reboot();self.assertEqual(LIB.credential_count(),50);v.setpin();tok=v.token(permissions=4,rp=None)
        for cid,rp,names in saved:
            row=t.decoded(v.management(tok,4,{1:hashlib.sha256(rp.encode()).digest()}));self.assertEqual(row[6]['name'],names[1]);self.assertEqual(row[6]['displayName'],names[2])
        REPORT['representative_50_distinct_rps']={'credentials':50,'rp_id_bytes':len(saved[0][1]),'rp_name_bytes':len(saved[0][2][0]),'user_id_bytes':32,'username_bytes':len(saved[0][2][1]),'display_name_bytes':len(saved[0][2][2]),'cred_blob_bytes':32,'large_blob_array_bytes':4096,'live_record_bytes':LIB.storage_live_bytes()}
    def test_64_small_credentials_with_unique_rps_and_full_blob(self):
        saved=[]
        for i in range(64):
            rp='r%03d.test'%i;status,cid,_,_=reg(bytes([i]),rp);self.assertEqual(status,0,(i,status));saved.append((cid,rp))
        self.assertEqual(LIB.credential_count(),64);self.assertEqual(reg(b'overflow')[0],0x28);blob=write_max_blob();LIB.host_reboot();self.assertEqual(LIB.credential_count(),64)
        for cid,rp in saved:self.assertEqual(verify(cid,rp)[0],0)
        self.assertEqual(b''.join(t.decoded(t.ctap(12,{1:960,3:off}))[1] for off in range(0,4096,960)),blob);REPORT['small_64_unique_rps']={'credentials':64,'large_blob_array_bytes':4096,'live_record_bytes':LIB.storage_live_bytes(),'all_handles_valid_after_reboot':True}
    def test_blob_staging_does_not_publish_via_counter_commit_and_aborts_cleanly(self):
        old=b''.join(t.decoded(t.ctap(12,{1:960,3:off}))[1] for off in range(0,17,960));blob=full_blob(b'y'*4070);self.assertEqual(len(blob),4096)
        t.decoded(t.ctap(12,{2:blob[:960],3:0,4:4096}));self.assertEqual(ctypes.c_uint.in_dll(LIB,'storage_blob_staging').value,1);LIB.host_set_counter(128);self.assertEqual(LIB.storage_commit(),1);self.assertEqual(t.decoded(t.ctap(12,{1:960,3:0}))[1],old)
        LIB.ctap_channel(99);self.assertEqual(ctypes.c_uint.in_dll(LIB,'storage_blob_staging').value,0);self.assertEqual(t.decoded(t.ctap(12,{1:960,3:0}))[1],old);LIB.host_reboot();self.assertEqual(t.decoded(t.ctap(12,{1:960,3:0}))[1],old);self.assertEqual(LIB.host_counter(),128)
    def test_full_blob_bank_power_cuts_are_old_or_new(self):
        old=write_max_blob();snapshot=image();new=full_blob(b'z'*4070)
        for budget in (0,1,4095,4096,4097,5000,8000,8191,8192,8193,8200,8239,8240,8250,8300,9000,13000):
            restore(snapshot)
            for off in range(0,3840,960):t.decoded(t.ctap(12,{2:new[off:off+960],3:off,**({4:4096} if off==0 else {})}))
            LIB.host_budget(ctypes.c_long(budget));t.ctap(12,{2:new[3840:],3:3840});LIB.host_reboot();self.assertTrue(LIB.host_storage_ok(),budget);actual=b''.join(t.decoded(t.ctap(12,{1:960,3:off}))[1] for off in range(0,4096,960));self.assertIn(actual,(old,new),budget)
    def test_64_same_rp_metadata_deduplication(self):
        for i in range(64):self.assertEqual(reg(str(i).encode(),rich=True)[0],0)
        used=LIB.storage_live_bytes();self.assertEqual(LIB.credential_count(),64);LIB.host_reboot();self.assertEqual(LIB.credential_count(),64);REPORT['same_rp_64']={'live_record_bytes':used,'credential_count':64}
    def test_worst_case_fields_are_preserved_not_silently_shortened(self):
        saved=[]
        for i in range(64):
            rp=('%03d'%i)+'a'*60+'.'+'b'*63+'.'+'c'*63+'.'+'d'*61;self.assertEqual(len(rp),253)
            status,cid,result,_=reg(bytes([i])*64,rp,rich=True,lengths=('R'*64,'N'*64,'D'*64))
            if status:self.assertEqual(status,0x28);break
            saved.append((cid,rp))
        self.assertGreater(len(saved),8);self.assertLess(len(saved),100);blob=write_max_blob();LIB.host_reboot();self.assertEqual(LIB.credential_count(),len(saved));self.assertEqual(b''.join(t.decoded(t.ctap(12,{1:960,3:off}))[1] for off in range(0,4096,960)),blob);v.setpin();tok=v.token(permissions=4,rp=None)
        row=t.decoded(v.management(tok,2));rows=[row]
        for _ in range(row[5]-1):rows.append(t.decoded(v.management(tok,3)))
        self.assertEqual({row[3]['id'] for row in rows},{rp for cid,rp in saved});self.assertTrue(all(row[3]['name']=='R'*64 for row in rows))
        for cid,rp in saved:
            r=t.decoded(v.management(tok,4,{1:hashlib.sha256(rp.encode()).digest()}));self.assertEqual(len(r[6]['id']),64);self.assertEqual(r[6]['name'],'N'*64);self.assertEqual(r[6]['displayName'],'D'*64)
        for cid,rp in saved:
            a=t.decoded(v.assertion(cid,rp=rp,extensions={'credBlob':True,'largeBlobKey':True})[0]);self.assertEqual(len(a[7]),32);import cbor2;self.assertEqual(cbor2.loads(a[2][37:])['credBlob'],bytes(range(32)))
        REPORT['maximum_metadata_unique_rps']={'credentials':len(saved),'rp_id_bytes':253,'rp_name_bytes':64,'user_id_bytes':64,'username_bytes':64,'display_name_bytes':64,'cred_blob_bytes':32,'hmac_secret':True,'large_blob_key':True,'large_blob_array_bytes':4096,'live_record_bytes':LIB.storage_live_bytes(),'free_after_compaction_estimate':LIB.storage_free_bytes()}
    def test_gc_delete_replace_and_same_user_overwrite(self):
        handles={}
        for i in range(64):status,cid,_,_=reg(str(i).encode(),rich=True);self.assertEqual(status,0);handles[i]=cid
        for round in range(8):
            for i in range(0,64,3):
                slot=i;self.assertEqual(LIB.credential_delete(slot),1);self.assertEqual(verify(handles[i])[0],0x2e);status,cid,_,_=reg(str(i).encode(),rich=True);self.assertEqual(status,0);handles[i]=cid
            self.assertEqual(LIB.credential_count(),64);LIB.host_reboot();self.assertEqual(LIB.credential_count(),64)
        old=handles[1];status,cid,_,_=reg(b'1',rich=True);self.assertEqual(status,0);self.assertEqual(LIB.credential_count(),64);self.assertEqual(verify(old)[0],0x2e);self.assertEqual(verify(cid)[0],0)
    def test_gc_power_cuts_preserve_existing_credentials(self):
        saved=[]
        for i in range(45):status,cid,_,_=reg(str(i).encode(),rp='r%d.example'%i,rich=True);self.assertEqual(status,0);saved.append((cid,'r%d.example'%i))
        # Dirty the journal to exercise GC rather than only an initial append.
        for i in range(150):LIB.host_set_counter(i*64);self.assertEqual(LIB.storage_commit(),1)
        snapshot=image()
        for budget in (0,1,11,12,60,100,300,500,1000,2000,4000,4095,4096,4200,4500,5000,7000,8200,10000):
            restore(snapshot);LIB.host_budget(ctypes.c_long(budget));reg(b'new',rp='new.example',rich=True);LIB.host_reboot();self.assertTrue(LIB.host_storage_ok(),budget)
            for cid,rp in (saved[0],saved[20],saved[44]):self.assertEqual(verify(cid,rp)[0],0,budget)
            self.assertIn(LIB.credential_count(),(45,46))
    def test_orphan_rp_records_are_retired_after_collection(self):
        for round in range(5):
            for i in range(40):self.assertEqual(reg(str(i).encode(),rp='round%d-r%d.example'%(round,i),rich=True)[0],0)
            for i in range(40):self.assertEqual(LIB.credential_delete(i),1)
            for i in range(70):LIB.host_set_counter((round*70+i)*64);self.assertEqual(LIB.storage_commit(),1)
            LIB.host_reboot();self.assertTrue(LIB.host_storage_ok());self.assertEqual(LIB.credential_count(),0)
        self.assertEqual(reg(rp='round0-r0.example',rich=True)[0],0);LIB.host_reboot();self.assertTrue(LIB.host_storage_ok());self.assertEqual(LIB.credential_count(),1)
    def test_signed_update_preserves_full_resident_database(self):
        handles=[]
        for i in range(64):status,cid,_,_=reg(str(i).encode(),rich=True);self.assertEqual(status,0);handles.append(cid)
        snapshot=image();boot=ctypes.CDLL(str(build(root=True)));boot.host_init();boot.host_load(BASE,snapshot,len(snapshot));key=ec.generate_private_key(ec.SECP256R1());boot.host_owner(key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:]);bundle=(BUILD/'bundle.bin').read_bytes();t.LIB=boot
        self.assertEqual(t.update(b'\1'+t.signed_manifest(key,bundle,1)),b'\0')
        for offset in range(0,len(bundle),256):self.assertEqual(t.update(b'\2'+struct.pack('<I',offset)+bundle[offset:offset+256]),b'\0')
        self.assertEqual(t.update(b'\3'),b'\0');self.assertEqual(v.flash(boot,BASE,SIZE),snapshot);restore(v.flash(boot,BASE,SIZE));self.assertEqual(LIB.credential_count(),64)
        for cid in handles:self.assertEqual(verify(cid)[0],0)
    def test_configuration_and_blob_power_cuts(self):
        reg(rich=True);v.setpin();snapshot=image()
        for budget in (0,1,11,12,20,50,100,300,339,340,500,1000,4096,5000):
            restore(snapshot);LIB.host_budget(ctypes.c_long(budget));LIB.host_set_counter(128);LIB.storage_commit();LIB.host_reboot();self.assertTrue(LIB.host_storage_ok());self.assertIn(LIB.host_counter(),(0,128));self.assertTrue(LIB.host_pin_set())
        old=t.decoded(t.ctap(12,{1:960,3:0}))[1];snapshot=image();new=full_blob()
        for budget in (0,1,11,12,100,500,875,876,892,1000,4096,5000):
            restore(snapshot);tok=v.token(permissions=16,rp=None);msg=bytes([255])*32+b'\x0c\0'+struct.pack('<I',0)+hashlib.sha256(new).digest();auth=v.mac(tok,msg)
            LIB.host_budget(ctypes.c_long(budget));t.ctap(12,{2:new,3:0,4:len(new),5:auth,6:2});LIB.host_reboot();self.assertTrue(LIB.host_storage_ok());self.assertIn(t.decoded(t.ctap(12,{1:960,3:0}))[1],(old,new))
    def test_first_initialization_cuts_preserve_blob_reservation_or_require_reset(self):
        for budget in (0,1,4095,4096,4112,4200,4440,4490,4500,5000,5499,5500,9000):
            LIB.host_budget(ctypes.c_long(-1));LIB.host_load(BASE,bytes([255])*SIZE,SIZE);LIB.host_budget(ctypes.c_long(budget));LIB.storage_load();LIB.host_reboot()
            if not LIB.host_storage_ok():ctypes.c_uint.in_dll(LIB,'boot_status').value=6;LIB.update_enter();t.decoded(t.ctap(7))
            self.assertTrue(LIB.host_storage_ok());self.assertEqual(LIB.credential_count(),0);self.assertEqual(LIB.storage_live_bytes(),492);self.assertEqual(reg(resident=False)[0],0)
    def test_hot_configuration_writes_rotate_cold_sectors(self):
        for i in range(50):self.assertEqual(reg(str(i).encode(),rich=True)[0],0)
        sectors=list(range(BASE//4096,JOURNAL_END//4096));initial=[LIB.host_erase_count(i) for i in sectors]
        for i in range(2500):LIB.host_set_counter(i*64);self.assertEqual(LIB.storage_commit(),1)
        counts=[LIB.host_erase_count(i)-n for i,n in zip(sectors,initial)];self.assertEqual(len(counts),6);self.assertTrue(all(n>0 for n in counts),counts);LIB.host_reboot();self.assertEqual(LIB.credential_count(),50);REPORT['gc_erase_distribution_after_2500_configuration_changes']={'sector_addresses':[hex(i*4096) for i in sectors],'erase_counts':counts,'all_journal_sectors_exercised':True}
    def test_utf8_truncates_only_at_code_point_boundary(self):
        status,cid,result,_=reg(lengths=('İ'*32,'x'*63+'€','🙂'*16));self.assertEqual(status,0);v.setpin();tok=v.token(permissions=4,rp=None);r=t.decoded(v.management(tok,4,{1:hashlib.sha256(b'example.com').digest()}));self.assertEqual(r[6]['name'],'x'*63);self.assertEqual(r[6]['displayName'],'🙂'*16)
    def test_u2f_250_registrations_no_resident_slots(self):
        saved=[];before=image()
        for i in range(250):
            challenge=hashlib.sha256(str(i).encode()).digest();rp=hashlib.sha256(('r%d'%i).encode()).digest();r=t.raw_call('u2f_request',b'\0\1\0\0\0\0\x40'+challenge+rp);self.assertEqual(r[-2:],b'\x90\0');self.assertEqual(r[66],64)
            if i in (0,249):saved.append((r[67:131],challenge,rp))
        self.assertEqual(image(),before);self.assertEqual(LIB.credential_count(),0);LIB.host_reboot()
        for cid,challenge,rp in saved:
            data=challenge+rp+b'\x40'+cid;r=t.raw_call('u2f_request',b'\0\2\3\0\0'+len(data).to_bytes(2,'big')+data);self.assertEqual(r[-2:],b'\x90\0')
        REPORT['u2f']={'registrations':250,'resident_slots_used':0,'registration_storage_bytes_changed':0}

if __name__=='__main__':
    LIB=ctypes.CDLL(str(build()));v.APP=LIB;t.LIB=LIB
    program=unittest.main(verbosity=2,exit=False)
    if program.result.wasSuccessful():(BUILD/'capacity-report.json').write_text(json.dumps(REPORT,indent=2)+'\n')
    raise SystemExit(0 if program.result.wasSuccessful() else 1)
