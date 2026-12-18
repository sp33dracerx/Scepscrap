import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from pem_envelopes import inventory, MAX_BYTES, MAX_BLOCKS, MAX_DECODED_BYTES


def envelope(raw=b'abc', eol=b'\n'):
    encoded=base64.b64encode(raw)
    return eol.join([b'-----BEGIN CERTIFICATE-----']+[encoded[i:i+64] for i in range(0,len(encoded),64)]+[b'-----END CERTIFICATE-----'])+eol


class PemEnvelopeTests(unittest.TestCase):
    def test_lengths_lines_and_no_certificate_claim(self):
        raw=b'\n'+envelope()+b'\n'+envelope(bytes(range(100)),b'\r\n')
        r=inventory(raw)
        self.assertEqual([x['decoded_bytes'] for x in r['blocks']],[3,100])
        self.assertEqual(r['blocks'][0],dict(index=1,begin_line=2,end_line=4,decoded_bytes=3))
        self.assertEqual(r['blocks'][1]['index'],2)
        self.assertFalse(r['x509_verified']);self.assertFalse(r['trust_verified']);self.assertEqual(r['network_requests'],0)
        self.assertEqual(inventory(envelope()[:-1])['blocks'][0]['decoded_bytes'],3)

    def test_empty_truncated_mismatched_nested_and_outside(self):
        begin=b'-----BEGIN CERTIFICATE-----\n'
        end=b'-----END CERTIFICATE-----\n'
        for raw in (b'',b'\n',begin,begin+end,end,begin+b'YWJj\n',begin+envelope(),envelope()+b'junk',b'junk\n'+envelope(),envelope().replace(b'END CERTIFICATE',b'END PRIVATE KEY'),envelope().replace(b'CERTIFICATE',b'X509 CERTIFICATE')):
            with self.subTest(raw=raw),self.assertRaises(ValueError):inventory(raw)

    def test_strict_ascii_line_and_base64_policy(self):
        for body in (b'YW Jj',b'YWJj ',b'YWJj\t',b'YQ',b'YR==',b'YWJj=',b'YQ===',b'_w==',b'YWJj\nYWJj',b'YWJj\n\n',b'A'*68):
            raw=b'-----BEGIN CERTIFICATE-----\n'+body+b'\n-----END CERTIFICATE-----\n'
            with self.subTest(body=body),self.assertRaises(ValueError):inventory(raw)
        for raw in (envelope().replace(b'\n',b'\r'),b'\xef\xbb\xbf'+envelope(),b'\xff'+envelope(),envelope().replace(b'-----BEGIN',b' -----BEGIN')):
            with self.assertRaises(ValueError):inventory(raw)
        for raw in ('text',None,bytearray(envelope())):
            with self.assertRaises(ValueError):inventory(raw)

    def test_canonical_padding_and_duplicate_blocks(self):
        for raw in (b'a',b'ab',b'abc',b'abcd',b'\x00\xff'):
            self.assertEqual(inventory(envelope(raw))['blocks'][0]['decoded_bytes'],len(raw))
        self.assertEqual(len(inventory(envelope()+envelope())['blocks']),2)

    def test_decoded_limit(self):
        self.assertEqual(inventory(envelope(b'a'*MAX_DECODED_BYTES))['blocks'][0]['decoded_bytes'],MAX_DECODED_BYTES)
        with self.assertRaises(ValueError):inventory(envelope(b'a'*(MAX_DECODED_BYTES+1)))

    def test_input_and_block_limits(self):
        raw=envelope()*MAX_BLOCKS
        self.assertEqual(len(inventory(raw)['blocks']),MAX_BLOCKS)
        with self.assertRaises(ValueError):inventory(raw+envelope())
        self.assertEqual(len(inventory(envelope()+b'\n'*(MAX_BYTES-len(envelope())))['blocks']),1)
        with self.assertRaises(ValueError):inventory(b'\n'*(MAX_BYTES+1))

    def test_actual_cli_and_private_errors_immutable(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'sample.pem';raw=envelope();p.write_bytes(raw)
            cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/'pem_envelopes.py'),str(p)]
            r=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(json.loads(r.stdout),inventory(raw));self.assertEqual(p.read_bytes(),raw)
            for bad in (b'private invalid content',envelope()+b'junk',b'\xff',b'a'*(MAX_BYTES+1)):
                p.write_bytes(bad);r=subprocess.run(cmd,capture_output=True,text=True)
                self.assertEqual((r.returncode,r.stdout,r.stderr),(2,'','error: invalid or unreadable PEM envelope input\n'))
            p.unlink();r=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual((r.returncode,r.stdout,r.stderr),(2,'','error: invalid or unreadable PEM envelope input\n'))


if __name__=='__main__':unittest.main()
