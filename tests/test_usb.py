#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import ctypes, struct, unittest,os,sys,json
from build_host import build
import support as helpers
if '--shared' in sys.argv:sys.argv.remove('--shared');os.environ['U2C_HOST_FLAGS']=json.dumps(['-DU2C_COMMON_ROOT'])
LIB=None
def setup(request):
    out=ctypes.create_string_buffer(8);n=LIB.sim_setup(request,out)
    if n==256: raise AssertionError('Unexpected EP0 stall')
    return out.raw[:n]
def poll(): LIB.usb_poll_key()
def take(ep):
    out=ctypes.create_string_buffer(64);n=LIB.sim_take(ep,out)
    return None if n==0 else out.raw[:n-1]
def send(ep,data):
    for _ in range(100):
        if LIB.sim_out(ep,data,len(data)): return
        poll()
    raise AssertionError('Endpoint did not accept OUT packet')
def hid_send(cid,cmd,data):
    send(5,(struct.pack('>IBH',cid,cmd|128,len(data))+data[:57]).ljust(64,b'\0'));pos=57;seq=0
    while pos<len(data): send(5,(struct.pack('>IB',cid,seq)+data[pos:pos+59]).ljust(64,b'\0'));pos+=59;seq+=1
def hid_receive():
    data=bytearray();length=None;command=None;seq=0
    for _ in range(1000):
        poll();packet=take(1)
        if packet is None: continue
        if length is None: command=packet[4];length=int.from_bytes(packet[5:7],'big');data+=packet[7:]
        else:
            if packet[4]!=seq: raise AssertionError('Bad HID response sequence')
            seq+=1;data+=packet[5:]
        if len(data)>=length: poll();return command,bytes(data[:length])
    raise AssertionError('HID response missing')
class UsbTests(unittest.TestCase):
    def test_busy_backpressure_preserves_every_channel_and_empty_ping(self):
        ids=[]
        for i in range(4):hid_send(0xffffffff,6,i.to_bytes(8,'big'));_,r=hid_receive();ids.append(int.from_bytes(r[8:12],'big'))
        send(5,struct.pack('>IBH',ids[0],0x81,70)+b'x'*57)
        for cid in ids[1:]:hid_send(cid,1,b'busy')
        replies=[]
        for _ in range(20):
            poll();p=take(1)
            if p is not None:replies.append((int.from_bytes(p[:4],'big'),p[4:8]))
        self.assertEqual(replies,[(cid,b'\xbf\0\1\6') for cid in ids[1:]])
        send(5,(struct.pack('>IB',ids[0],0)+b'x'*13).ljust(64,b'\0'));self.assertEqual(hid_receive(),(0x81,b'x'*70))
        hid_send(ids[0],1,b'first');hid_send(ids[1],1,b'busy');first=take(1);self.assertEqual(first[4],0x81);poll();hid_send(ids[0],1,b'');self.assertEqual(hid_receive(),(0xbf,b'\6'));self.assertEqual(hid_receive(),(0x81,b''))
    def test_suspend_retains_allocated_channel(self):
        hid_send(0xffffffff,6,b'suspend1');_,r=hid_receive();cid=int.from_bytes(r[8:12],'big');LIB.usb_prepare_suspend();hid_send(cid,1,b'awake');self.assertEqual(hid_receive(),(0x81,b'awake'))
    def setUp(self):
        LIB.host_init();LIB.sim_init();setup(bytes.fromhex('0009010000000000'))
    def test_descriptors(self):
        first=setup(bytes.fromhex('800600020000ff00'));data=bytearray(first)
        for _ in range(30):
            if len(data)>=41: break
            out=ctypes.create_string_buffer(8);n=LIB.sim_control_in(out);self.assertLessEqual(n,8);data+=out.raw[:n]
        self.assertEqual(len(data),41);self.assertEqual(int.from_bytes(data[2:4],'little'),41);self.assertEqual(data[4],1)
        pos=0;endpoints=[]
        while pos<len(data):
            size=data[pos];self.assertGreater(size,0)
            if data[pos+1]==5: endpoints.append((data[pos+2],int.from_bytes(data[pos+4:pos+6],'little')))
            pos+=size
        self.assertEqual(pos,len(data));self.assertEqual(endpoints,[(0x81,64),(5,64)])
    def test_hid_init_ping_and_ctap(self):
        hid_send(0xffffffff,6,b'12345678');cmd,reply=hid_receive();self.assertEqual(cmd,0x86);self.assertEqual(reply[:8],b'12345678');cid=int.from_bytes(reply[8:12],'big');self.assertEqual(reply[16],4);self.assertEqual(reply[13:16],bytes(map(int,__import__('build').release_version().split('.'))))
        payload=bytes(range(256))*3;hid_send(cid,1,payload);self.assertEqual(hid_receive(),(0x81,payload));hid_send(cid,1,b'');self.assertEqual(hid_receive(),(0x81,b''));hid_send(cid,0x10,b'\x04');cmd,info=hid_receive();self.assertEqual(cmd,0x90);self.assertEqual(helpers.decoded(info)[1],['U2F_V2','FIDO_2_0','FIDO_2_1','FIDO_2_3'])
    def test_extended_message_boundaries_and_oversize_recovery(self):
        hid_send(0xffffffff,6,b'limits12');_,reply=hid_receive();cid=int.from_bytes(reply[8:12],'big')
        for n in (1024,1025,1536,2048):
            data=bytes(i%251 for i in range(n));hid_send(cid,1,data);self.assertEqual(hid_receive(),(0x81,data))
        send(5,(struct.pack('>IBH',cid,0x81,2049)+bytes(57)).ljust(64,b'\0'));self.assertEqual(hid_receive(),(0xbf,b'\x03'));hid_send(cid,1,b'after rejection');self.assertEqual(hid_receive(),(0x81,b'after rejection'))
    def test_hid_invalid_sequence_and_timeout(self):
        hid_send(0xffffffff,6,b'abcdefgh');_,r=hid_receive();cid=int.from_bytes(r[8:12],'big')
        send(5,struct.pack('>IBH',cid,0x81,70)+b'x'*57);send(5,(struct.pack('>IB',cid,1)+b'x'*13).ljust(64,b'\0'));self.assertEqual(hid_receive(),(0xbf,b'\x04'))
        send(5,struct.pack('>IBH',cid,0x81,70)+b'x'*57);LIB.host_advance(751);poll();self.assertEqual(hid_receive(),(0xbf,b'\x05'))
    def test_multiple_channels(self):
        ids=[]
        for i in range(100):
            hid_send(0xffffffff,6,i.to_bytes(8,'big'));_,v=hid_receive();ids.append(int.from_bytes(v[8:12],'big'))
        self.assertEqual(len(set(ids)),100)
        for cid in ids:hid_send(cid,1,b'ping');self.assertEqual(hid_receive(),(0x81,b'ping'))
    def test_fixed_direction_hardware_rejects_out_on_in_only_ep2(self):
        controls=(ctypes.c_uint8*8).in_dll(LIB,'sim_ctrl');controls[2]=1;self.assertEqual(LIB.sim_out(2,bytes(64),64),0)
    def test_bus_reset_invalidates_channels(self):
        hid_send(0xffffffff,6,b'abcdefgh');_,v=hid_receive();cid=int.from_bytes(v[8:12],'big');LIB.sim_bus_reset();setup(bytes.fromhex('0009010000000000'));hid_send(cid,1,b'old');self.assertEqual(hid_receive(),(0xbf,b'\x0b'))
    def test_bus_reset_during_assertion_lease_recovers_without_reboot(self):
        import cbor2
        for boundary in (1,2):
            with self.subTest(boundary=boundary):
                self.setUp();credential,public,_,_=helpers.mc(resident=True);hid_send(0xffffffff,6,b'lease001');_,r=hid_receive();cid=int.from_bytes(r[8:12],'big');request=b'\2'+cbor2.dumps({1:'example.com',2:bytes(32),3:[{'type':'public-key','id':credential}]},canonical=True)
                LIB.sim_schedule_bus_reset(boundary);hid_send(cid,0x10,request);poll();setup(bytes.fromhex('0009010000000000'));self.assertTrue(LIB.host_storage_ok());self.assertEqual(LIB.credential_count(),1)
                hid_send(0xffffffff,6,b'lease002');_,r=hid_receive();fresh=int.from_bytes(r[8:12],'big');self.assertNotEqual(cid,fresh);hid_send(fresh,0x10,request);command,response=hid_receive();self.assertEqual(command,0x90);result=helpers.decoded(response);self.assertGreater(int.from_bytes(result[2][33:37],'big'),0)
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import ec
                public.verify(result[3],result[2]+bytes(32),ec.ECDSA(hashes.SHA256()));LIB.host_reboot();self.assertTrue(LIB.host_storage_ok());self.assertEqual(LIB.credential_count(),1)
    def test_cancel_before_and_after_persistent_boundary(self):
        import cbor2
        hid_send(0xffffffff,6,b'cancel12');_,v=hid_receive();cid=int.from_bytes(v[8:12],'big');d={1:bytes(32),2:{'id':'example.com'},3:{'id':b'user'},4:[{'alg':-7,'type':'public-key'}],7:{'rk':True}};payload=b'\x01'+cbor2.dumps(d,canonical=True)
        LIB.sim_schedule_cancel(cid,1);hid_send(cid,0x10,payload);self.assertEqual(hid_receive(),(0x90,b'\x2d'));self.assertEqual(LIB.credential_count(),0);self.assertTrue(LIB.host_storage_ok())
        LIB.sim_schedule_cancel(cid,2);hid_send(cid,0x10,payload);cmd,r=hid_receive();self.assertEqual(cmd,0x90);self.assertEqual(r[0],0);self.assertEqual(LIB.credential_count(),1);LIB.host_reboot();self.assertEqual(LIB.credential_count(),1)
    def test_idle_and_nonactive_cancel_are_silent_and_keep_framing(self):
        ids=[]
        for nonce in (b'cancel01',b'cancel02'):hid_send(0xffffffff,6,nonce);_,r=hid_receive();ids.append(int.from_bytes(r[8:12],'big'))
        for cid in (*ids,0xffffffff,0):
            hid_send(cid,0x11,b'');poll();self.assertIsNone(take(1))
        cid=ids[0];send(5,struct.pack('>IBH',cid,0x81,70)+b'x'*57)
        for other in ids:hid_send(other,0x11,b'');poll();self.assertIsNone(take(1))
        send(5,(struct.pack('>IB',cid,0)+b'x'*13).ljust(64,b'\0'));self.assertEqual(hid_receive(),(0x81,b'x'*70));hid_send(cid,1,b'after cancel');self.assertEqual(hid_receive(),(0x81,b'after cancel'))
    def test_other_channel_gets_busy_during_processing_and_response(self):
        import cbor2
        ids=[]
        for nonce in (b'busy0001',b'busy0002'):hid_send(0xffffffff,6,nonce);_,r=hid_receive();ids.append(int.from_bytes(r[8:12],'big'))
        request={1:bytes(32),2:{'id':'busy.invalid'},3:{'id':b'u'},4:[{'alg':-7,'type':'public-key'}],7:{'rk':True}};packet=(struct.pack('>IBH',ids[1],0x81,4)+b'busy').ljust(64,b'\0');LIB.sim_schedule_hid(packet,1);hid_send(ids[0],0x10,b'\1'+cbor2.dumps(request,canonical=True));self.assertEqual(hid_receive(),(0xbf,b'\6'));command,response=hid_receive();self.assertEqual(command,0x90);self.assertEqual(response[0],0);self.assertEqual(LIB.credential_count(),1)
        hid_send(ids[0],1,b'x'*100);hid_send(ids[1],1,b'busy');first=take(1);self.assertEqual(int.from_bytes(first[:4],'big'),ids[0]);poll();error=take(1);self.assertEqual(int.from_bytes(error[:4],'big'),ids[1]);self.assertEqual(error[4:8],b'\xbf\0\1\6');poll();last=take(1);self.assertEqual(int.from_bytes(last[:4],'big'),ids[0]);self.assertEqual(last[4],0);self.assertEqual((first[7:]+last[5:])[:100],b'x'*100);poll()
    def test_init_resynchronizes_receiving_processing_and_response(self):
        import cbor2
        hid_send(0xffffffff,6,b'sync0001');_,r=hid_receive();cid=int.from_bytes(r[8:12],'big');nonce=b'syncdone'
        send(5,struct.pack('>IBH',cid,0x81,70)+b'x'*57);hid_send(cid,6,nonce);command,response=hid_receive();self.assertEqual(command,0x86);self.assertEqual(response[:8],nonce)
        request={1:bytes(32),2:{'id':'sync.invalid'},3:{'id':b'u'},4:[{'alg':-7,'type':'public-key'}],7:{'rk':True}};LIB.sim_schedule_hid((struct.pack('>IBH',cid,0x86,8)+nonce).ljust(64,b'\0'),1);hid_send(cid,0x10,b'\1'+cbor2.dumps(request,canonical=True));command,response=hid_receive();self.assertEqual(command,0x86);self.assertEqual(response[:8],nonce);self.assertEqual(LIB.credential_count(),0);self.assertTrue(LIB.host_storage_ok())
        hid_send(cid,1,b'x'*100);self.assertIsNotNone(take(1));hid_send(cid,6,nonce);command,response=hid_receive();self.assertEqual(command,0x86);self.assertEqual(response[:8],nonce);hid_send(cid,1,b'after-sync');self.assertEqual(hid_receive(),(0x81,b'after-sync'))
    def test_stateful_assertions_do_not_cross_channels(self):
        import cbor2
        for uid in (b'a',b'b'):helpers.ctap(1,{1:bytes(32),2:{'id':'example.com'},3:{'id':uid},4:[{'alg':-7,'type':'public-key'}],7:{'rk':True}})
        ids=[]
        for i in range(2):hid_send(0xffffffff,6,bytes([i])*8);_,r=hid_receive();ids.append(int.from_bytes(r[8:12],'big'))
        hid_send(ids[0],0x10,b'\x02'+cbor2.dumps({1:'example.com',2:bytes(32)},canonical=True));_,r=hid_receive();self.assertEqual(helpers.decoded(r)[5],2);hid_send(ids[1],0x10,b'\x08');self.assertEqual(hid_receive(),(0x90,b'\x30'))
    def test_storage_failure_allows_only_info_and_standard_reset(self):
        LIB.host_load(0x16000,bytes(0x8000),0x8000);LIB.host_reboot();self.assertFalse(LIB.host_storage_ok());ctypes.c_uint.in_dll(LIB,'boot_status').value=6;LIB.update_enter();LIB.sim_init();setup(bytes.fromhex('0009010000000000'))
        hid_send(0xffffffff,6,b'fault123');_,v=hid_receive();cid=int.from_bytes(v[8:12],'big');self.assertEqual(v[16],12);hid_send(cid,0x10,b'\x04');_,v=hid_receive();info=helpers.decoded(v);self.assertEqual(info[13],4);self.assertNotIn(25,info);self.assertNotIn(30,info)
        hid_send(cid,0x10,b'\x0b');self.assertEqual(hid_receive(),(0xbf,b'\x01'));hid_send(cid,0x10,b'\x07');self.assertEqual(hid_receive(),(0x90,b'\0'));self.assertTrue(LIB.host_storage_ok());self.assertEqual(ctypes.c_uint.in_dll(LIB,'boot_status').value,0);self.assertEqual(ctypes.c_int.in_dll(LIB,'recovery_mode').value,0)
if __name__=='__main__':
    LIB=ctypes.CDLL(str(build(usb=True)));helpers.LIB=LIB;unittest.main(verbosity=2)
