# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import hashlib,hmac,struct,time
import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,ed25519,utils
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from baseline import checked,u32,words
from hid_transport import Hid
TRACKED_PORTS=set()
LABELS=('p256-runtime','ed25519-runtime','symmetric-runtime','sha-runtime')
def usb_snapshot():
    from pathlib import Path
    devices=[];nodes=[]
    for p in Path('/sys/bus/usb/devices').glob('*'):
        try:
            vid=(p/'idVendor').read_text().strip();pid=(p/'idProduct').read_text().strip()
            if vid=='248a' and pid in ('8002','8003'):TRACKED_PORTS.add(p.name);devices.append({'sysfs':p.name,'vid':vid,'pid':pid,'endpoints':[{'sysfs':e.name,**{key:(e/key).read_text().strip() for key in ('bEndpointAddress','bmAttributes','wMaxPacketSize') if (e/key).exists()}} for e in p.glob('*:*/ep_*')]})
        except FileNotFoundError:continue
    for p in Path('/sys/class/hidraw').glob('hidraw*'):
        try:
            text=(p/'device/uevent').read_text().upper()
            if '0000248A:00008003' in text:nodes.append('/dev/'+p.name)
        except FileNotFoundError:continue
    ports=[]
    def attr(p,key):
        try:return (p/key).read_text().strip()
        except (FileNotFoundError,PermissionError):return None
    for name in sorted(TRACKED_PORTS):
        p=Path('/sys/bus/usb/devices')/name;ports.append({'sysfs':name,'exists':p.exists(),**{key:value for key in ('authorized','bConfigurationValue','speed','devnum','bDeviceClass') if (value:=attr(p,key)) is not None}})
    return {'usb_devices':devices,'matching_hidraw_nodes':nodes,'tracked_port_state':ports}
def connect_hid(path=None,observe=lambda x:None):
    from errors import DiagnosticError,exception_record
    deadline=time.monotonic()+12;began=time.monotonic();events=[];last=None;last_signature=None
    while time.monotonic()<deadline:
        snapshot=usb_snapshot();observe(snapshot)
        try:return Hid(path,init_timeout=min(1.5,max(0.05,deadline-time.monotonic())))
        except (OSError,RuntimeError,TimeoutError) as error:
            last=error;record=exception_record(error);signature=(record['type'],record['error'],getattr(error,'stage','unknown'))
            if signature!=last_signature and len(events)<16:events.append({'elapsed_seconds':round(time.monotonic()-began,3),'error':record,'usb':snapshot});last_signature=signature
            if time.monotonic()-began>4 and not snapshot['matching_hidraw_nodes'] and any(d['pid']=='8002' for d in snapshot['usb_devices']):break
            time.sleep(0.1)
    raise DiagnosticError(getattr(last,'stage','hid_discovery'),'Diagnostic HID connection failed',{'attempt_events':events,'last_usb_snapshot':usb_snapshot(),'elapsed_seconds':round(time.monotonic()-began,3)}) from last
def clock_health(h,command=b'\x36'):
    raw=h.update(command);v=words(raw);checked(len(v)==6,'Clock health response size');return {'passed':v[2]>0 and (v[1]-v[0])&0xffffffff==v[2] and v[3]&3==0 and v[4]&3==3,'before':v[0],'after':v[1],'delta_16mhz_ticks':v[2],'reset1':v[3],'clock1':v[4],'system_control':v[5]}
def info(h):
    raw=h.update(b'\0');v=words(raw);checked(len(v)==13 and v[0]==0x32445748,'Wrong SRAM diagnostic');return dict(zip(('magic','mode','startup_data_before_repair','startup_bss_before_repair','data_after_repair','ic_base','boundary','swire','bss_end','untouched_stack_bytes','crypto_boot_status','startup_data_crc32','startup_bss_nonzero'),v))
def exercise(mode,h,check,transport="hid"):
    cdc=transport=="cdc"
    def ping():
        for n in (0,1,57,58,116,512,576):
            data=bytes((i*29+n)&255 for i in range(n));checked(h.call(1,data)==data,'HID PING framing mismatch')
        return {'sizes':[0,1,57,58,116,512,576],'transport':'production polled USB HID INIT/PING/vendor; CTAP not exercised'}
    if not cdc:check('hid_framing_'+str(mode),ping)
    if mode==0:
        def sign():
            count=0
            for d in (1,2,0x123456789abcdef):
                key=ec.derive_private_key(d,ec.SECP256R1());digest=hashlib.sha256(b'U2C P256 target wrapper'+u32(count)).digest();raw=h.update(b'\x01'+d.to_bytes(32,'big')+digest);checked(len(raw)==128,'Wrong signature response');q=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:];checked(raw[:64]==q,'P256 public key mismatch');sig=raw[64:];der=utils.encode_dss_signature(int.from_bytes(sig[:32],'big'),int.from_bytes(sig[32:],'big'));key.public_key().verify(der,digest,ec.ECDSA(utils.Prehashed(hashes.SHA256())));checked(h.update(b'\x02'+q+digest+sig)==b'\x01','Target rejected valid signature');bad=bytes([sig[0]^1])+sig[1:];checked(h.update(b'\x02'+q+digest+bad)==b'\0','Target accepted altered signature');checked(h.update(b'\x02'+bytes(64)+digest+sig)==b'\0','Target accepted invalid point');count+=1
            return {'vectors':count,'sign_verify':'production SDK PKE wrappers; independent OpenSSL verification','negative':['altered signature','invalid public point']}
        check('complete_p256_sign_verify',sign)
        def ecdh():
            for d,peer in ((1,2),(0x123456789abcdef,0xfedcba987654321)):
                own=ec.derive_private_key(d,ec.SECP256R1());other=ec.derive_private_key(peer,ec.SECP256R1()).public_key();q=other.public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)[1:];checked(h.update(b'\x03'+d.to_bytes(32,'big')+q)==own.exchange(ec.ECDH(),other),'ECDH mismatch')
            raw=h.call(0x40,b'\x03'+(1).to_bytes(32,'big')+bytes(64));checked(raw==b'\x7f','Invalid ECDH point accepted');return {'vectors':2,'invalid_peer_rejected':True}
        check('complete_p256_ecdh',ecdh)
        def canonical_points():
            prime=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff;b=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
            for x in range(1,100):
                y=pow((x*x*x-3*x+b)%prime,(prime+1)//4,prime)
                if y*y%prime==(x*x*x-3*x+b)%prime:break
            valid=x.to_bytes(32,'big')+y.to_bytes(32,'big');d=(1).to_bytes(32,'big');checked(h.update(b'\x03'+d+valid)==x.to_bytes(32,'big'),'Canonical small-x control failed')
            for q in ((x+prime).to_bytes(32,'big')+y.to_bytes(32,'big'),prime.to_bytes(32,'big')+y.to_bytes(32,'big'),x.to_bytes(32,'big')+prime.to_bytes(32,'big'),bytes(64)):
                checked(h.call(0x40,b'\x03'+d+q)==b'\x7f','Noncanonical/invalid ECDH point accepted');checked(h.update(b'\x02'+q+bytes(32)+d+d)==b'\0','Noncanonical verification point accepted')
            checked(h.update(b'\x02'+valid+bytes(32)+bytes(64))==b'\0','Zero signature scalars accepted');return {'out_of_range_and_infinity_rejected':4,'canonical_small_x_control':True,'zero_signature_scalars_rejected':True}
        check('p256_canonical_point_rejection',canonical_points)
        def cose():
            key=ec.derive_private_key(1,ec.SECP256R1());body=cbor2.dumps({1:3,2:7,3:0,4:0x20000,5:bytes(32)},canonical=True);signed=cbor2.dumps(['Signature1',b'\xa1\x01\x26',b'',body],canonical=True);der=key.sign(signed,ec.ECDSA(hashes.SHA256()));r,s=utils.decode_dss_signature(der);sig=r.to_bytes(32,'big')+s.to_bytes(32,'big');checked(h.update(b'\x0c'+sig+body)==b'\x01','COSE verification failed');checked(h.update(b'\x0c'+sig+body[:-1]+bytes([body[-1]^1]))==b'\0','Altered COSE body accepted');return {'production_cose_verifier':True,'altered_payload_rejected':True,'scope':'verification primitive, no root installation or Flash update authorization','key':'public P-256 d=1 test vector only'}
        check('target_cose_signature',cose)
    elif mode==1:
        def ed():
            seeds=(bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),hashlib.sha256(b'U2C public test seed').digest());vectors=[]
            for index,(seed,msg) in enumerate(((seeds[0],b''),(seeds[1],b'abc'),(seeds[1],bytes(range(200 if cdc else 256))))):
                key=ed25519.Ed25519PrivateKey.from_private_bytes(seed);expected=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)+key.sign(msg);actual=h.update(b'\x01'+seed+msg)
                verified=altered_rejected=noncanonical_rejected=False
                if len(actual)==96 and actual==expected:
                    q=ed25519.Ed25519PublicKey.from_public_bytes(actual[:32]);sig=actual[32:96];q.verify(sig,msg);verified=True;bad=bytearray(sig);bad[0]^=1
                    try:q.verify(bytes(bad),msg)
                    except InvalidSignature:altered_rejected=True
                    try:q.verify(sig[:32]+b'\xff'*32,msg)
                    except InvalidSignature:noncanonical_rejected=True
                vectors.append({'index':index,'message_length':len(msg),'passed':actual==expected and verified and altered_rejected and noncanonical_rejected,'host_verification_passed':verified,'host_altered_signature_rejected':altered_rejected,'host_noncanonical_S_rejected':noncanonical_rejected,'public_key_matches':actual[:32]==expected[:32],'signature_R_matches':actual[32:64]==expected[32:64],'signature_S_matches':actual[64:96]==expected[64:96],'expected_public_and_signature':expected.hex(),'actual_public_and_signature':actual.hex(),'public_test_vector_only':True})
            selftest=h.update(b'\x02');return {'passed':all(v['passed'] for v in vectors) and selftest==b'\x01','vectors':vectors,'rfc8032_selftest_result':selftest.hex(),'production_wrapper':True,'host_altered_and_noncanonical_signatures_rejected':all(v['host_altered_signature_rejected'] and v['host_noncanonical_S_rejected'] for v in vectors),'hardware_point_backend':True,'target_signature_check':'deterministic re-sign and compare','independent_reference':'OpenSSL Ed25519/RFC8032'}
        check('complete_ed25519_sign',ed)
        def arithmetic():
            import random
            rng=random.Random(0x09ed);mask=(1<<64)-1;L=(1<<252)+27742317777372353535851937790883648493;cases=[(0,0),(1,mask),(0xffffffff,0xffffffff),(1<<32,1<<32),(mask,mask),(0x100000001,0x100000001)]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(32)]
            for a,b in cases:checked(h.update(b'\x03'+struct.pack('<QQ',a,b))==struct.pack('<Q',(a*b)&mask),'TC32 __muldi3 ABI result mismatch')
            for value in (0,1,L-1,L,L+1,(1<<256)-1,(1<<512)-1,*[rng.getrandbits(512) for _ in range(16)]):checked(h.update(b'\x05'+value.to_bytes(64,'little'))==(value%L).to_bytes(32,'little'),'Ed25519 512-bit reduction mismatch')
            for _ in range(24):
                a,b,c=[rng.getrandbits(256) for _ in range(3)];checked(h.update(b'\x06'+b''.join(x.to_bytes(32,'little') for x in (a,b,c)))==((a*b+c)%L).to_bytes(32,'little'),'Ed25519 scalar multiply/add mismatch')
            divisions=[(0,1),(1,1),(0xffffffff,3),(0x80000000,7),(0x80000000,0x80000000),(0x7fffffff,0xffffffff)]+[(rng.getrandbits(32),rng.randrange(1,1<<32)) for _ in range(32)]
            for a,b in divisions:
                x=a-(1<<32) if a>>31 else a;y=b-(1<<32) if b>>31 else b;quotient=(abs(x)//abs(y))*(-1 if (x<0)!=(y<0) else 1);expected=[a//b,a%b,quotient&0xffffffff,(x-quotient*y)&0xffffffff];checked(words(h.update(b'\x07'+u32(a,b)))==expected,'TC32 signed/unsigned division ABI mismatch')
            return {'division_vectors':len(divisions),'multiply_vectors':len(cases),'scalar_reduce_vectors':23,'scalar_muladd_vectors':24,'independent_reference':'Python arbitrary precision integer; modulo 2^64 / RFC8032 L','same_production_compiler_runtime':True}
        check('compiler_abi_and_ed25519_scalars',arithmetic)
    elif mode==2:
        def aes():
            key=bytes(range(32));iv=bytes(range(16));data=bytes(range(128));e=Cipher(algorithms.AES(key),modes.CBC(iv)).encryptor();expected=e.update(data)+e.finalize();actual=h.update(b'\x0a'+key+iv+data);checked(actual==expected,'AES256 CBC encrypt mismatch');checked(h.update(b'\x0b'+key+iv+actual)==data,'AES256 CBC decrypt mismatch');return {'bits':256,'software_backend':True,'encrypt_decrypt':True}
        check('production_aes256_cbc',aes)
        def ccm():
            key=bytes(range(32));nonce=bytes(range(12));aad=hashlib.sha256(b'U2C AAD').digest();data=bytes(range(32));expected=AESCCM(key).encrypt(nonce,data,aad);actual=h.update(b'\x0c'+key+nonce+aad+data);checked(actual==expected,'AES256 CCM encrypt/tag mismatch');good=h.update(b'\x0d'+key+nonce+aad+actual);checked(good==u32(0)+data,'AES256 CCM decrypt mismatch');bad=actual[:-1]+bytes([actual[-1]^1]);rejected=h.update(b'\x0d'+key+nonce+aad+bad);checked(len(rejected)==36 and rejected[:4]!=u32(0) and rejected[4:]==bytes(32),'CCM tamper rejection/plaintext wipe failed');return {'positive_decrypt':True,'tampered_tag_rejected_and_plaintext_zeroed':True,'generic_ccm_reference':True}
        check('generic_aes256_ccm',ccm)
        def credential_ccm():
            key=bytes(range(32));rp=hashlib.sha256(b'credential-profile').digest();ident=b'U\x03\x07\x01'+bytes(range(60));plain=bytes(range(32));packet=key+rp+ident;expected=AESCCM(key).encrypt(ident[4:16],plain,ident[:4]+rp);start=time.monotonic();actual=h.update(b'\x0e'+packet+plain);elapsed=time.monotonic()-start;checked(actual==expected,'Fixed credential CCM differs from independent AESCCM');checked(h.update(b'\x0f'+packet+actual[:32]+actual[32:])==u32(0)+plain,'Fixed credential CCM decrypt failed');bad=actual[:-1]+bytes([actual[-1]^1]);rejected=h.update(b'\x0f'+packet+bad);checked(len(rejected)==36 and rejected[:4]!=u32(0) and rejected[4:]==bytes(32),'Fixed credential CCM authentication/wipe failed');return {'encrypt_decrypt_and_tamper_wipe':True,'host_roundtrip_seconds':elapsed,'profile':'AES-256, nonce12, aad36, payload32, tag16'}
        check('fixed_credential_aes256_ccm',credential_ccm)
    elif mode==3:
        def sha512():
            lengths=(0,1,111,112,127,128,129,255,256,1025,4097)
            for n in lengths:
                data=bytes((i*37+11)&255 for i in range(n));h.update(b'\x14')
                for off in range(0,n,173):h.update(b'\x15'+u32(off)+data[off:off+173])
                checked(h.update(b'\x16')==hashlib.sha512(data).digest(),'SHA512 target streaming/finalization mismatch')
            return {'lengths':list(lengths),'padding_and_length_finalized_on_target':True}
        check('complete_tc32_sha512',sha512)
        def sha256():
            for n in (0,55,56,63,64,192 if cdc else 511):
                data=bytes(i&255 for i in range(n));checked(h.update(b'\x17'+data)==hashlib.sha256(data).digest(),'SHA256 mismatch');key=bytes(range(32));checked(h.update(b'\x18'+key+data)==hmac.new(key,data,hashlib.sha256).digest(),'HMACSHA256 mismatch')
            r=[h.update(b'\x19') for i in range(4)];checked(len(set(r))==4 and all(len(x)==64 and x!=bytes(64) for x in r),'Production entropy/DRBG repeated/failed');return {'sha256_hmac_vectors':6,'production_drbg_samples':4,'entropy_certification':False}
        check('production_sha256_hmac_drbg',sha256)
    def suspend():return timed_suspend(h)
    if mode==3 and not cdc:check('timed_suspend_resume_'+str(mode),suspend)

def timed_suspend(h,reconnect=None,pause=time.sleep):
    checked(h.update(b'\x30')==b'\x01','Suspend was not armed');h.close();pause(0.8);fresh=(connect_hid if reconnect is None else reconnect)()
    h.fd=fresh.fd;h.cid=fresh.cid;fresh.fd=-1;v=words(h.update(b'\x35'));checked(len(v)==8,'Bad suspend result size');state,status,elapsed,before,after,rst,clk,clean=v
    passed=state==5 and bool(status&2) and elapsed>0 and before&128==0 and after&128==0 and rst&0xb7==0xb7 and clk&0xb7==0 and clean==1
    ping=h.call(1,b'after-suspend')==b'after-suspend';return {'passed':passed and ping,'state':state,'sdk_wakeup_status':status,'elapsed_16mhz_ticks':elapsed,'requested_timer_microseconds':5000,'swire_before':before,'swire_after':after,'reset_gates_after':rst,'clock_gates_after':clk,'crypto_cleanup_before_and_after':bool(clean),'timer_wakeup_and_hid_after':passed and ping,'response_sent_before_sleep':True,'usb_reinitialized_after_wake':state==5,'host_usb_bus_suspend':False,'current_measured':False}
