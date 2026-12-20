import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cert_links import inventory, MAX_BYTES, MAX_ANCHORS

BASE = 'https://example.test/certs/index.html'


class ResourceBoundTests(unittest.TestCase):
    def test_oversized_text_rejects_before_encoding(self):
        class Oversized(str):
            def encode(self, *args, **kwargs):
                raise AssertionError('oversized input must not be encoded')
        with self.assertRaises(ValueError):
            inventory(Oversized('x' * (MAX_BYTES + 1)), BASE)

    def test_exact_utf8_boundaries_and_invalid_surrogate(self):
        self.assertEqual(inventory('x' * MAX_BYTES, BASE)['urls'], [])
        self.assertEqual(inventory('\u00e9' * (MAX_BYTES // 2), BASE)['urls'], [])
        for html in ('\u00e9' * (MAX_BYTES // 2 + 1), '\ud800', None):
            with self.subTest(kind=type(html)), self.assertRaises(ValueError):
                inventory(html, BASE)

    def test_anchor_and_unique_output_boundaries(self):
        html = ''.join('<a href="%d.pem">' % i for i in range(MAX_ANCHORS))
        r = inventory(html, BASE)
        self.assertEqual((r['anchors_seen'], len(r['urls'])), (MAX_ANCHORS, MAX_ANCHORS))
        self.assertEqual(r['urls'], sorted(set(r['urls'])))
        self.assertTrue(all(len(u) <= 2048 for u in r['urls']))
        self.assertEqual(r['network_requests'], 0)
        self.assertFalse(r['certificate_contents_verified'])
        with self.assertRaises(ValueError):
            inventory(html + '<a>', BASE)

    def test_actual_cli_exact_limit_and_no_partial_over_limit(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'input.html'
            cmd = [sys.executable, str(Path(__file__).resolve().parents[1] / 'cert_links.py'),
                   str(path), '--base-url', BASE]
            for raw, code in [(b'x' * MAX_BYTES, 0), (b'x' * (MAX_BYTES+1), 2),
                              (b'<a>' * (MAX_ANCHORS+1), 2)]:
                path.write_bytes(raw)
                p = subprocess.run(cmd, capture_output=True)
                self.assertEqual(p.returncode, code, p.stderr)
                self.assertEqual(path.read_bytes(), raw)
                if code:
                    self.assertEqual(p.stdout, b'')
                    self.assertNotIn(b'Traceback', p.stderr)
                else:
                    self.assertEqual(json.loads(p.stdout)['urls'], [])
