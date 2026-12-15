import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cert_links import inventory, MAX_BYTES

BASE = 'https://example.test/certs/index.html'


class LinkTests(unittest.TestCase):
    def test_resolution_dedup_sort_fragments_and_entities(self):
        html = '<a href="b.pem#one"><a href="./b.pem#two"><a href="../a.PEM?q=1&amp;x=2">'
        r = inventory(html, BASE)
        self.assertEqual(r['urls'], ['https://example.test/a.PEM?q=1&x=2', 'https://example.test/certs/b.pem'])
        self.assertEqual(r['anchors_seen'], 3)
        self.assertEqual(r['rejected_anchors'], 0)
        self.assertEqual(r['network_requests'], 0)
        self.assertFalse(r['certificate_contents_verified'])

    def test_origin_ports_credentials_and_schemes(self):
        urls = ['http://example.test/a.pem', 'https://other.test/a.pem', '//evil.test/a.pem',
                'javascript:a.pem', 'https://user@example.test/a.pem', 'https://example.test:444/a.pem']
        r = inventory(''.join('<a href="'+u+'">' for u in urls), BASE)
        self.assertEqual(r['urls'], [])
        self.assertEqual(r['rejected_anchors'], len(urls))
        self.assertEqual(inventory('<a href="https://EXAMPLE.test:443/a.pem">', BASE)['urls'],
                         ['https://example.test/a.pem'])

    def test_ignore_html_base_nonanchors_scripts_and_suffixes(self):
        html = '<base href="https://evil.test/"><script>var x="<a href=\'x.pem\'>";</script>'
        html += '<link href="x.pem"><a href="x.txt"><a href="good.pem">'
        self.assertEqual(inventory(html, BASE)['urls'], ['https://example.test/certs/good.pem'])

    def test_reject_ambiguous_and_malformed_hrefs(self):
        html = '<a><a href><a href="a.pem" href="b.pem"><a href="a%zz.pem">'
        html += '<a href=" a.pem"><a href="a&#10;.pem"><a href="https://example.test:bad/a.pem">'
        r = inventory(html, BASE)
        self.assertEqual(r['urls'], [])
        self.assertEqual(r['rejected_anchors'], 7)

    def test_invalid_base(self):
        for base in ('ftp://example.test', 'https://u:p@example.test', 'https://example.test?q=x',
                     'https://example.test#x', 'https://a..test/', 'https://example.test:0/', '\nhttps://example.test'):
            with self.subTest(base=base), self.assertRaises(ValueError):
                inventory('', base)

    def test_empty_and_bounded_input(self):
        self.assertEqual(inventory('', BASE)['urls'], [])
        for html in ('x'*(MAX_BYTES+1), '<a>'*10001, None):
            with self.assertRaises(ValueError):
                inventory(html, BASE)

    def test_cli_success_and_invalid_utf8(self):
        script = Path(__file__).resolve().parents[1] / 'cert_links.py'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.html'
            path.write_text('<a href="a.pem">')
            cmd = [sys.executable, str(script), str(path), '--base-url', BASE]
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)['urls'], ['https://example.test/certs/a.pem'])
            path.write_bytes(b'\xff')
            r = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)
            self.assertEqual(r.stdout, '')
            self.assertNotIn('Traceback', r.stderr)


if __name__ == '__main__':
    unittest.main()
