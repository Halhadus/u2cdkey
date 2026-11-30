#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import errno,unittest
from unittest.mock import patch
from pathlib import Path
from hid_transport import Hid
from errors import exception_record,DiagnosticError
class TransportTests(unittest.TestCase):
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
    def test_close_is_idempotent(self):
        h=Hid.__new__(Hid);h.fd=123
        with patch('hid_transport.os.close') as close:h.close();h.close();close.assert_called_once_with(123)
    def test_exception_chain_carries_stage_and_details(self):
        try:
            try:raise PermissionError(errno.EACCES,'denied')
            except PermissionError as cause:raise DiagnosticError('hidraw_open','blocked',{'usb_seen':True}) from cause
        except DiagnosticError as error:
            record=exception_record(error);self.assertEqual(len(record['exception_chain']),2);self.assertEqual(record['exception_chain'][0]['stage'],'hidraw_open');self.assertTrue(record['exception_chain'][0]['details']['usb_seen'])
if __name__=='__main__':unittest.main(verbosity=2)
