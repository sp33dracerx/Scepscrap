import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from pem_envelopes import inventory, MAX_BLOCKS, MAX_DECODED_BYTES


def envelope(data=b'abc', newline=b'\n'):
    encoded=base64.b64encode(data)
    return newline.join([b'-----BEGIN CERTIFICATE-----', *[encoded[i:i+64] for i in range(0,len(encoded),64)], b'-----END CERTIFICATE-----'])+newline


class FingerprintTests(unittest.TestCase):
    def test_known_digest_and_default_schema(self):
        raw=envelope();before=raw[:]
        old=inventory(raw);new=inventory(raw,fingerprints=True)
        self.assertEqual(raw,before)
        self.assertNotIn('duplicate_groups',old)
        self.assertNotIn('sha256',old['blocks'][0])
        self.assertEqual(new['blocks'][0]['sha256'],'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertEqual(new['duplicate_groups'],[])
        self.assertFalse(new['trust_verified']);self.assertFalse(new['x509_verified'])
        self.assertEqual(new['network_requests'],0)

    def test_ordered_groups_and_line_endings(self):
        raw=envelope()+envelope(b'xyz')+envelope(newline=b'\r\n')+envelope(b'xyz')+envelope(b'only')
        out=inventory(raw,fingerprints=True)
        self.assertEqual([g['block_indices'] for g in out['duplicate_groups']],[[1,3],[2,4]])
        self.assertEqual([b['index'] for b in out['blocks']],list(range(1,6)))
        self.assertEqual(out['blocks'][0]['sha256'],out['blocks'][2]['sha256'])
        self.assertNotEqual(out['blocks'][0]['sha256'],out['blocks'][1]['sha256'])
        for group in out['duplicate_groups']:
            self.assertEqual(group['sha256'],out['blocks'][group['block_indices'][0]-1]['sha256'])

    def test_strict_keyword_boolean(self):
        for value in (0,1,None,'yes',[],{}):
            with self.subTest(value=value),self.assertRaises(ValueError):inventory(envelope(),fingerprints=value)
        with self.assertRaises(TypeError):inventory(envelope(),True)
        self.assertEqual(inventory(envelope()),inventory(envelope(),fingerprints=False))

    def test_existing_limits_and_malformed_input(self):
        good=envelope(b'x'*MAX_DECODED_BYTES)
        self.assertEqual(inventory(good,fingerprints=True)['blocks'][0]['decoded_bytes'],MAX_DECODED_BYTES)
        self.assertEqual(len(inventory(envelope()*MAX_BLOCKS,fingerprints=True)['blocks']),MAX_BLOCKS)
        for bad in (envelope()*(MAX_BLOCKS+1),envelope(b'x'*(MAX_DECODED_BYTES+1)),envelope()+b'invalid',b''):
            with self.assertRaises(ValueError):inventory(bad,fingerprints=True)

    def test_actual_cli_opt_in_and_private_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'input.pem';raw=envelope()*2;path.write_bytes(raw)
            cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/'pem_envelopes.py'),str(path)]
            for flags in ([],['--fingerprints']):
                r=subprocess.run(cmd+flags,text=True,capture_output=True)
                self.assertEqual(r.returncode,0,r.stderr)
                self.assertEqual(json.loads(r.stdout),inventory(raw,fingerprints=bool(flags)))
                self.assertNotIn(str(path),r.stdout)
            self.assertEqual(path.read_bytes(),raw)
            path.write_bytes(raw+b'bad')
            r=subprocess.run(cmd+['--fingerprints'],text=True,capture_output=True)
            self.assertEqual(r.returncode,2);self.assertEqual(r.stdout,'')
            self.assertEqual(r.stderr,'error: invalid or unreadable PEM envelope input\n')


if __name__=='__main__':unittest.main()
