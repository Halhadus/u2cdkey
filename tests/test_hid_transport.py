#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise Linux hidraw framing and the complete archive workflow through it."""
import collections,contextlib,ctypes,os,struct,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import update
class Wire:
    def __init__(self,handler=lambda command,data:data):self.handler=handler;self.requests=[];self.writes=[];self.queue=collections.deque();self.pending=bytearray();self.total=None;self.noise=False;self.block_write=False;self.short_write=False
    def packets(self,command,payload):
        result=[struct.pack('>IBH',self.cid,command|128,len(payload))+payload[:57]]
        for i,at in enumerate(range(57,len(payload),59)):result.append(struct.pack('>IB',self.cid,i)+payload[at:at+59])
        return [p.ljust(64,b'\0') for p in result]
    def write(self,fd,report):
        if self.block_write:self.block_write=False;raise BlockingIOError()
        if self.short_write:return 64
        if fd!=303 or len(report)!=65 or report[0]!=0:raise AssertionError('Invalid hidraw report')
        packet=report[1:];self.writes.append(report)
        if self.total is None:
            self.cid,self.command,self.total=struct.unpack('>IBH',packet[:7]);self.pending=bytearray(packet[7:]);self.sequence=0
        else:
            if int.from_bytes(packet[:4],'big')!=self.cid or packet[4]!=self.sequence:raise AssertionError('Request CID/sequence mismatch')
            self.pending.extend(packet[5:]);self.sequence+=1
        if len(self.pending)>=self.total:
            payload=bytes(self.pending[:self.total]);self.requests.append((self.command&127,payload));answer=self.handler(self.command&127,payload)
            if self.noise:
                self.queue.append(struct.pack('>IBH',self.cid^1,self.command,1).ljust(64,b'\0'));self.queue.append(struct.pack('>IBH',self.cid,0xbb,1).ljust(64,b'\0'))
            self.queue.extend(self.packets(self.command,answer));self.total=None
        return 65
    def read(self,fd,count):
        if fd!=303 or count!=64:raise AssertionError('Invalid hidraw read')
        return self.queue.popleft() if self.queue else b''
    def select(self,read,write,error,timeout):return (read if self.queue else [],write,[])
    @contextlib.contextmanager
    def connected(self):
        with patch.object(update.os,'write',side_effect=self.write),patch.object(update.os,'read',side_effect=self.read),patch.object(update.select,'select',side_effect=self.select):yield
    def hid(self):
        h=update.Hid.__new__(update.Hid);h.fd=303;h.path='/dev/modeled-hidraw';h.cid=0x12345678;return h
class FramingTests(unittest.TestCase):
    def test_request_and_response_boundaries_preserve_every_byte(self):
        for n in (0,1,57,58,64,116,117,118,1024,1025,1536,2048):
            with self.subTest(length=n):
                wire=Wire();data=bytes(i%251 for i in range(n))
                with wire.connected():self.assertEqual(wire.hid().call(0x10,data),data)
                self.assertEqual(wire.requests,[(0x10,data)]);self.assertEqual(len(wire.writes),1+max(0,(n-57+58)//59))
    def test_oversized_request_rejected_before_any_io(self):
        wire=Wire()
        with wire.connected(),self.assertRaisesRegex(ValueError,'HID message too large'):wire.hid().call(0x10,bytes(2049))
        self.assertFalse(wire.writes)
    def test_response_capacity_and_oversize_rejection(self):
        for n in (2048,2128,2129):
            wire=Wire(lambda command,data:bytes(n))
            with wire.connected():
                if n<=2128:self.assertEqual(len(wire.hid().call(0x10)),n)
                else:
                    with self.assertRaisesRegex(RuntimeError,'Oversized HID response'):wire.hid().call(0x10)
    def test_init_uses_the_same_framing_and_assigns_the_channel(self):
        wire=Wire(lambda command,data:data+struct.pack('>I',0x10203040)+bytes([2,1,0,2,4]))
        with wire.connected(),patch.object(update.os,'open',return_value=303):h=update.Hid('/dev/modeled-hidraw')
        self.assertEqual(h.cid,0x10203040);self.assertEqual(wire.requests[0][0],6)
    def test_init_accepts_extended_responses_and_rejects_reserved_channels(self):
        for cid in (0x10203040,0,0xffffffff):
            wire=Wire(lambda command,data:data+struct.pack('>I',cid)+bytes([2,1,0,3,4])+b'extension')
            with wire.connected(),patch.object(update.os,'open',return_value=303),patch.object(update.os,'close') as close:
                if cid==0x10203040:self.assertEqual(update.Hid('/dev/modeled-hidraw').cid,cid);close.assert_not_called()
                else:
                    with self.assertRaisesRegex(RuntimeError,'Invalid HID initialization'):update.Hid('/dev/modeled-hidraw')
                    close.assert_called_once_with(303)
    def test_keepalive_other_channels_and_nonblocking_write(self):
        wire=Wire();wire.noise=wire.block_write=True;data=os.urandom(2048)
        with wire.connected():self.assertEqual(wire.hid().call(0x10,data),data)
    def test_repeated_eagain_cannot_outlive_the_write_deadline(self):
        wire=Wire()
        with wire.connected(),patch.object(update.os,'write',side_effect=BlockingIOError()),patch.object(update.time,'monotonic',side_effect=(0,0.001,0.002,0.02)),self.assertRaisesRegex(TimeoutError,'HID write timeout'):wire.hid().call(0x10,b'a',timeout=0.01)
        self.assertFalse(wire.requests)
    def test_bad_response_sequence_is_rejected(self):
        wire=Wire(lambda command,data:bytes(100));original=wire.read;index=0
        def read(fd,count):
            nonlocal index
            data=bytearray(original(fd,count));index+=1
            if index==2:data[4]=1
            return bytes(data)
        with wire.connected(),patch.object(update.os,'read',side_effect=read),self.assertRaisesRegex(RuntimeError,'continuation mismatch'):wire.hid().call(0x10)
    def test_short_write_is_rejected(self):
        wire=Wire();wire.short_write=True
        with wire.connected(),self.assertRaisesRegex(RuntimeError,'Short HID write'):wire.hid().call(0x10,b'a')
    def test_missing_response_times_out(self):
        wire=Wire();original=wire.write
        def write(fd,data):result=original(fd,data);wire.queue.clear();return result
        with wire.connected(),patch.object(update.os,'write',side_effect=write),self.assertRaises(TimeoutError):wire.hid().call(0x10,b'a',timeout=0.01)
class NativeArchiveTransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from build_host import build
        import support
        cls.lib=ctypes.CDLL(str(build()));support.LIB=cls.lib
    def test_complete_archive_workflow_crosses_the_hid_request_limit(self):
        import support
        from fido2.ctap2 import Ctap2
        from fido2.hid import CTAPHID
        from device_test import Transport
        from archive_test import run
        class Device(Transport):
            def __init__(self):self.hid=wire.hid()
            def close(self):pass
        def handler(command,data):
            if command==int(CTAPHID.CBOR):return support.raw_call('ctap_request',data)
            if command==int(CTAPHID.MSG):return support.raw_call('u2f_request',data)
            if command==int(CTAPHID.PING):return data
            raise AssertionError('Unexpected command')
        wire=Wire(handler)
        def reset(device):self.lib.host_init();return Device()
        def reboot(device):self.lib.host_reboot();return Device()
        with tempfile.TemporaryDirectory() as name,wire.connected():
            report={'checks':{}};run(Device(),reset,report,Path(name),continuation=reboot)
        self.assertTrue(all(row['passed'] for row in report['checks'].values()));self.assertGreater(max(len(data) for _,data in wire.requests),1024);self.assertLessEqual(max(len(data) for _,data in wire.requests),2048)
if __name__=='__main__':unittest.main(verbosity=2)
