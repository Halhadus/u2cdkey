#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import hashlib,json,signal,tempfile,unittest
from pathlib import Path
from unittest.mock import Mock,patch
import baseline,recovery_guard,runtime_checks,receiver_image
from recovery_guard import cleanup_guard,journal_progress,original_guard
from client import Client
class RecoveryTests(unittest.TestCase):
    def test_permission_race_retries_then_returns(self):
        c=Client.__new__(Client);c.timeout=4;c.reconnect=Mock(side_effect=[PermissionError(13,'udev pending'),None]);c.info=Mock(return_value={'abi':7})
        with patch('client.time.sleep'):self.assertEqual(c.wait_ready(10),{'abi':7})
        self.assertEqual(c.reconnect.call_count,2);self.assertEqual(c.timeout,4)
    def test_permission_deadline_preserves_cause(self):
        c=Client.__new__(Client);c.timeout=4;c.reconnect=Mock(side_effect=PermissionError(13,'denied'))
        with patch('client.time.monotonic',side_effect=[0,2]),self.assertRaises(TimeoutError) as error:c.wait_ready(1)
        self.assertIsInstance(error.exception.__cause__,PermissionError);self.assertEqual(c.timeout,4)
    def test_repeated_ctrl_c_is_deferred_during_cleanup(self):
        before=signal.getsignal(signal.SIGINT);report={}
        with cleanup_guard(report):signal.raise_signal(signal.SIGINT);signal.raise_signal(signal.SIGINT)
        self.assertEqual(report['deferred_cleanup_interrupts'],2);self.assertTrue(report['interrupted']);self.assertEqual(signal.getsignal(signal.SIGINT),before)
    def test_cleanup_exception_restores_handler(self):
        before=signal.getsignal(signal.SIGINT)
        with self.assertRaises(RuntimeError),cleanup_guard({}):raise RuntimeError('failure')
        self.assertEqual(signal.getsignal(signal.SIGINT),before)
    def test_modified_known_workspace_is_not_new_original(self):
        original=b'\xff'*0x6000+(WORKSPACE/'build/lab/standalone/application.bin').read_bytes()+b'\xff'*0x10000;changed=bytearray(original);changed[0x14000]=0
        with patch.object(receiver_image,'OEM_ROOTS',{hashlib.sha256(original[:0x6000]).hexdigest()}):
            original_guard(original,original)
            with self.assertRaises(recovery_guard.DiagnosticError):original_guard(changed,original)
    def test_journal_keeps_original_backup_and_private_mode(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'pending.json';report={'backup_path':'original.bin'};journal_progress(p,report,{'dirty':True});self.assertEqual(p.stat().st_mode&0o777,0o600)
            with self.assertRaises(AssertionError):journal_progress(p,{'backup_path':'new-staged-image.bin'},{'dirty':True})
            self.assertEqual(json.loads(p.read_text())['backup_path'],'original.bin');journal_progress(p,report,{'dirty':False});self.assertFalse(p.exists())
    def test_ed25519_mismatch_keeps_all_public_vectors(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        class Broken:
            def update(self,p):
                if p==b'\x02':return b'\0'
                key=Ed25519PrivateKey.from_private_bytes(p[1:33]);q=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw);return bytes([q[0]^1])+q[1:]+key.sign(p[33:])
        records={};runtime_checks.exercise(1,Broken(),lambda name,fn:records.update({name:fn()}) if name=='complete_ed25519_sign' else None,transport='cdc');r=records['complete_ed25519_sign'];self.assertFalse(r['passed']);self.assertEqual(len(r['vectors']),3);self.assertTrue(all(v['signature_S_matches'] and not v['public_key_matches'] for v in r['vectors']))
    def test_pending_journal_rejects_foreign_completion(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'pending.json';journal_progress(p,{'backup_path':'original.bin'},{'dirty':True})
            with self.assertRaises(AssertionError):journal_progress(p,{'backup_path':'other.bin'},{'dirty':False})
            self.assertTrue(p.exists())
if __name__=='__main__':unittest.main(verbosity=2)
