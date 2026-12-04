#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Source binding, suite accounting, CLI fixture routing and OEM HID framing."""
import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests/hardware'),str(ROOT/'third_party/u2c_customfw')]
import cli,source_binding
from transport import DeviceInfo
from transport.hidraw import HidrawChannel
class ReviewIntegrityTests(unittest.TestCase):
    def test_plugin_digest_covers_nested_local_c_and_headers(self):
        original=Path.read_bytes
        for plugin,name in (('edwards','tests/hardware/plugins/ed_curve.h'),('root_loader','tests/hardware/plugins/loader.c'),('root_loader','tests/hardware/firmware/trace.h')):
            target=ROOT/name;before=source_binding.plugin_source_digest(plugin)
            def changed(path):return original(path)+(b'\n/* changed source */\n' if path==target else b'')
            with patch.object(Path,'read_bytes',changed):self.assertNotEqual(source_binding.plugin_source_digest(plugin),before,name)
    def test_unnumbered_write_prefixes_zero_but_read_is_payload(self):
        for rid in (0,5):
            channel=HidrawChannel.__new__(HidrawChannel);channel.fd=3;channel.rid=rid;channel.dev=DeviceInfo(0x2dc8,0x310a,0,'USB','fixture','fixture');payload=b'\5'+bytes(63);wire=(b'\0' if rid==0 else b'')+payload
            with patch('transport.hidraw.os.write',return_value=len(wire)) as write,patch('transport.hidraw.select.select',return_value=([3],[],[])),patch('transport.hidraw.os.read',return_value=payload):self.assertEqual(channel.xfer(payload),payload)
            write.assert_called_once_with(3,wire)
            with patch('transport.hidraw.os.write',return_value=len(wire)-1),patch('transport.hidraw.os.read') as read:self.assertIsNone(channel.xfer(payload));read.assert_not_called()
    def test_root_cli_forwards_both_scope_fixtures(self):
        with tempfile.TemporaryDirectory() as name,patch.dict(os.environ),patch('workspace.initialize'),patch('workspace.configured',return_value=Path('/owner-public.pem')),patch('workspace.run') as run:
            scope=str(Path(name)/'scope.cose');recovery=str(Path(name)/'recovery.cose');cli.main(['--workspace',name,'test','root','--scope-signature',scope,'--recovery-signature',recovery]);args=run.call_args.args;self.assertEqual(args[args.index('--scope-signature')+1],scope);self.assertEqual(args[args.index('--recovery-signature')+1],recovery)
    def test_offline_report_counts_executed_cases(self):
        with tempfile.TemporaryDirectory() as name:
            report=Path(name)/'suite.json';subprocess.run([sys.executable,str(ROOT/'tests/hardware/validate.py'),'--suite','transport_test.py','--output',str(report)],check=True);row=json.loads(report.read_text());self.assertEqual(row['cases'],9);self.assertEqual(row['exit_code'],0);self.assertEqual(row['errors'],0)
if __name__=='__main__':unittest.main(verbosity=2)
