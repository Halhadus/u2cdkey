#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib,json,unittest
from pathlib import Path
class ScalarRegressionTests(unittest.TestCase):
    def test_incomplete_reduction_model_reproduces_public_regression_vectors(self):
        vectors=json.loads((Path(__file__).resolve().parent/'fixtures/ed25519-public-vectors.json').read_text())['vectors'];L=(1<<252)+27742317777372353535851937790883648493;mask=(1<<256)-1;seeds=(bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),hashlib.sha256(b'U2C public test seed').digest())
        for vector,(seed,message) in zip(vectors,((seeds[0],b''),(seeds[1],b'abc'),(seeds[1],bytes(range(200))))):
            expanded=hashlib.sha512(seed).digest();nonce=hashlib.sha512(expanded[32:]+message).digest();r=int.from_bytes(nonce[:32],'little');r-=L if r>=L else 0;s=(r-(L if r>=L else 0))&mask;actual=bytes.fromhex(vector['actual_public_and_signature']);self.assertEqual(s.to_bytes(32,'little'),actual[64:96]);self.assertGreaterEqual(s,L)
        self.assertEqual(len(vectors),3)
if __name__=='__main__':unittest.main(verbosity=2)
