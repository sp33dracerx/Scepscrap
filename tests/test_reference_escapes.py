import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cert_links import inventory

BASE = 'https://example.test/certs/index.html'


class ReferenceEscapeTests(unittest.TestCase):
    def test_removed_segments_still_reject_invalid_escapes(self):
        for href in ('bad%zz/../a.pem', 'bad%/../a.pem', 'bad%2/../a.pem',
                     '../bad%GG/../a.pem', '/bad%2x/../a.pem',
                     'bad%zz/../../a.pem', 'bad%zz/../a.pem?q=ok#ok'):
            with self.subTest(href=href):
                r = inventory('<a href="'+href+'">', BASE)
                self.assertEqual(r['urls'], [])
                self.assertEqual(r['rejected_anchors'], 1)
                self.assertEqual(r['rejection_reasons']['invalid_url'], 1)

    def test_valid_escape_spellings_and_resolution_unchanged(self):
        html = ('<a href="good%20/../a.pem"><a href="good%2f/../a.pem">'
                '<a href="b%25.pem?q=%2F#%20"><a href="b%25.pem?q=%2F#other">'
                '<a href="good%zz/../a.pem" href="good.pem">')
        r = inventory(html, BASE)
        self.assertEqual(r['urls'], ['https://example.test/certs/a.pem',
                                     'https://example.test/certs/b%25.pem?q=%2F'])
        self.assertEqual(r['anchors_seen'], 5)
        self.assertEqual(r['rejected_anchors'], 1)
        self.assertEqual(r['rejection_reasons']['duplicate_href'], 1)
        self.assertEqual(r['rejection_reasons']['invalid_url'], 0)
        self.assertEqual(r['network_requests'], 0)
        self.assertFalse(r['certificate_contents_verified'])

    def test_invalid_query_fragment_and_entity_decoded_percent(self):
        for href in ('a.pem?q=%', 'a.pem#%zz', 'bad&#37;zz/../a.pem',
                     'https://example.test/bad%zz/../a.pem',
                     '//other.test/bad%zz/../a.pem'):
            with self.subTest(href=href):
                r = inventory('<a href="'+href+'">', BASE)
                self.assertEqual(r['urls'], [])
                self.assertEqual(sum(r['rejection_reasons'].values()), 1)
                self.assertEqual(r['rejection_reasons']['invalid_url'], 1)

    def test_actual_cli_partition_and_input_immutable(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixture.html'
            raw = b'<a href="bad%zz/../a.pem"><a href="good%20/../a.pem">'
            path.write_bytes(raw)
            cmd = [sys.executable, str(Path(__file__).resolve().parents[1] / 'cert_links.py'),
                   str(path), '--base-url', BASE]
            run = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            r = json.loads(run.stdout)
            self.assertEqual(r['urls'], ['https://example.test/certs/a.pem'])
            self.assertEqual((r['anchors_seen'], r['rejected_anchors']), (2, 1))
            self.assertEqual(r['rejection_reasons']['invalid_url'], 1)
            self.assertEqual(path.read_bytes(), raw)
            run = subprocess.run(cmd[:-1]+[BASE+'?'], capture_output=True, text=True)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(run.stdout, '')
            self.assertNotIn('Traceback', run.stderr)


if __name__ == '__main__':
    unittest.main()
