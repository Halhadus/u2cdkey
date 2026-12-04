#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import errno,unittest
from unittest.mock import patch
from pathlib import Path
from hid_transport import Hid
from errors import exception_record,DiagnosticError
class TransportTests(unittest.TestCase):
    def test_cdc_crypto_timeout_is_bounded_and_restored_after_errors(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from cdc_rpc import CdcRpc
        client=SimpleNamespace(timeout=4);program=Mock();observed=[]
        def call(arg,data):observed.append(client.timeout);return {'return':0,'data':b'\0'*16}
        program.call.side_effect=call;workspace=SimpleNamespace(c=client,program=lambda name:program);rpc=CdcRpc(workspace);rpc.call(0x40,b'x',timeout=45);self.assertEqual(observed,[30,45]);self.assertEqual(client.timeout,4);program.call.side_effect=TimeoutError('diagnostic timed out')
        with self.assertRaises(TimeoutError):rpc.call(0x40,b'x')
        self.assertEqual(client.timeout,4)
        for data,timeout in ((b'x'*245,30),(b'',0),(b'',121)):
            with self.assertRaises(AssertionError):rpc.call(0x40,data,timeout)
        self.assertEqual(client.timeout,4)
    def test_init_timeout_closes_fd(self):
        with patch('hid_transport.os.open',return_value=123),patch('hid_transport.os.close') as close,patch.object(Hid,'call',side_effect=TimeoutError('INIT timeout')):
            with self.assertRaises(TimeoutError) as r:Hid('/dev/test')
            self.assertEqual(r.exception.stage,'ctaphid_init');close.assert_called_once_with(123)
    def test_permission_stage_is_preserved(self):
        with patch('hid_transport.os.open',side_effect=PermissionError(errno.EACCES,'denied')):
            with self.assertRaises(PermissionError) as r:Hid('/dev/test')
            self.assertEqual(r.exception.stage,'hidraw_open');self.assertEqual(exception_record(r.exception)['exception_chain'][0]['errno'],errno.EACCES)
    def test_invalid_init_closes_fd(self):
        with patch('hid_transport.os.open',return_value=123),patch('hid_transport.os.close') as close,patch.object(Hid,'call',return_value=b'bad'):
            with self.assertRaises(RuntimeError):Hid('/dev/test')
            close.assert_called_once_with(123)
    def test_extended_init_is_accepted_and_reserved_channels_are_rejected(self):
        import struct
        for cid in (0x10203040,0,0xffffffff):
            with patch('hid_transport.os.open',return_value=123),patch('hid_transport.os.close') as close,patch('hid_transport.os.urandom',return_value=b'12345678'),patch.object(Hid,'call',return_value=b'12345678'+struct.pack('>I',cid)+bytes([2,1,0,3,4])+b'extension'):
                if cid==0x10203040:self.assertEqual(Hid('/dev/test').cid,cid);close.assert_not_called()
                else:
                    with self.assertRaises(RuntimeError):Hid('/dev/test')
                    close.assert_called_once_with(123)
    def test_repeated_eagain_obeys_the_write_deadline(self):
        h=Hid.__new__(Hid);h.fd=123;h.cid=1
        with patch('hid_transport.select.select',return_value=([],[123],[])),patch('hid_transport.os.write',side_effect=BlockingIOError()),patch('hid_transport.time.monotonic',side_effect=(0,0.001,0.002,0.02)):
            with self.assertRaisesRegex(TimeoutError,'HID write timeout'):h.call(1,b'x',timeout=0.01)
    def test_close_is_idempotent(self):
        h=Hid.__new__(Hid);h.fd=123
        with patch('hid_transport.os.close') as close:h.close();h.close();close.assert_called_once_with(123)
    def test_exception_chain_carries_stage_and_details(self):
        try:
            try:raise PermissionError(errno.EACCES,'denied')
            except PermissionError as cause:raise DiagnosticError('hidraw_open','blocked',{'usb_seen':True}) from cause
        except DiagnosticError as error:
            record=exception_record(error);self.assertEqual(len(record['exception_chain']),2);self.assertEqual(record['exception_chain'][0]['stage'],'hidraw_open');self.assertTrue(record['exception_chain'][0]['details']['usb_seen'])
class HidTimeoutTests(unittest.TestCase):
    def test_crypto_update_uses_bounded_thirty_second_timeout(self):
        from unittest.mock import Mock
        from hid_transport import Hid
        h=Hid.__new__(Hid);h.call=Mock(return_value=b'\0result');self.assertEqual(h.update(b'input'),b'result');h.call.assert_called_once_with(0x40,b'input',timeout=30)
if __name__=='__main__':unittest.main(verbosity=2)
