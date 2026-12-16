import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cert_links import inventory

BASE = 'https://example.test/certs/index.html'


class URLBoundaryTests(unittest.TestCase):
    def test_empty_ports_are_not_default_ports(self):
        for base in ('https://example.test:/', 'http://example.test:/'):
            with self.subTest(base=base), self.assertRaises(ValueError): inventory('', base)
        r = inventory('<a href="https://example.test:/a.pem"><a href="//example.test:/b.pem">', BASE)
        self.assertEqual(r['urls'], [])
        self.assertEqual(r['rejected_anchors'], 2)

    def test_explicit_authorities_validated_before_join(self):
        hrefs = ['https:a.pem', 'https:/a.pem', 'https:///a.pem', 'https:////a.pem',
                 '//', '///a.pem', '////a.pem']
        # PEM base makes an empty authority falling back to base observable too.
        r = inventory(''.join('<a href="'+h+'">' for h in hrefs), 'https://example.test/base.pem')
        self.assertEqual(r['urls'], [])
        self.assertEqual(r['rejected_anchors'], len(hrefs))

    def test_empty_base_query_and_fragment_delimiters(self):
        for suffix in ('?', '#', '?#', '#?'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError): inventory('', BASE+suffix)
        self.assertEqual(inventory('<a href="a.pem">', 'https://example.test/a%3Fb%23c/')['urls'],
                         ['https://example.test/a%3Fb%23c/a.pem'])

    def test_credentials_malformed_ports_and_cross_origin_counted(self):
        hrefs = ['https://user:pass@example.test/a.pem', 'https://@example.test/a.pem',
                 '//example.test:0/a.pem', '//example.test:65536/a.pem', '//example.test:bad/a.pem',
                 '//[broken/a.pem', '//other.test/a.pem', 'http://example.test/a.pem']
        r = inventory(''.join('<a href="'+h+'">' for h in hrefs)+'<a href="//EXAMPLE.test:443/good.pem?q=1&amp;b=2#x">', BASE)
        self.assertEqual(r['urls'], ['https://example.test/good.pem?q=1&b=2'])
        self.assertEqual((r['anchors_seen'], r['rejected_anchors']), (9, 8))
        self.assertEqual(r['network_requests'], 0)

    def test_multiple_base_elements_are_ignored_and_fragments_deduplicate(self):
        html = '<base href="https://other.test/"><base href="https://example.test:bad/">'
        html += '<base href="/different/"><a href="a.pem#one"/><a href="./a.pem#two">'
        r = inventory(html, BASE)
        self.assertEqual(r['urls'], ['https://example.test/certs/a.pem'])
        self.assertEqual((r['anchors_seen'], r['rejected_anchors']), (2, 0))

    def test_actual_cli_invalid_base_and_rejected_anchor(self):
        script = Path(__file__).resolve().parents[1]/'cert_links.py'
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'input.html'
            raw = b'<a href="https:/bad.pem"><a href="good.pem">'
            path.write_bytes(raw)
            for base, code in ((BASE,0), ('https://example.test:/',2), (BASE+'?',2)):
                r = subprocess.run([sys.executable,str(script),str(path),'--base-url',base],capture_output=True,text=True)
                self.assertEqual(r.returncode, code, r.stderr)
                self.assertEqual(path.read_bytes(),raw)
                self.assertNotIn('Traceback',r.stderr)
                if code: self.assertEqual(r.stdout,'')
                else:
                    result = json.loads(r.stdout)
                    self.assertEqual(result['urls'],['https://example.test/certs/good.pem'])
                    self.assertEqual(result['rejected_anchors'],1)


if __name__ == '__main__': unittest.main()
