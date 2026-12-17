import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cert_links import inventory

BASE = 'https://example.test/certs/index.html'
ZERO = dict.fromkeys(('missing_href', 'duplicate_href', 'invalid_url',
                      'outside_origin', 'non_pem_suffix'), 0)


class RejectionReasonTests(unittest.TestCase):
    def test_partition_and_accepted_url_semantics(self):
        html = ('<a><a href="a.pem" HREF="b.pem"><a href><a href="a%zz.pem">'
                '<a href="https://other.test/a.pem"><a href="readme.txt">'
                '<a href="b.pem#one"><a href="./b.pem#two">'
                '<a href="https://EXAMPLE.test:443/a.PEM?q=1&amp;b=2#x">')
        result = inventory(html, BASE)
        self.assertEqual(result['rejection_reasons'], {
            'missing_href': 1, 'duplicate_href': 1, 'invalid_url': 2,
            'outside_origin': 1, 'non_pem_suffix': 1})
        self.assertEqual(result['urls'], ['https://example.test/a.PEM?q=1&b=2',
                                         'https://example.test/certs/b.pem'])
        self.assertEqual((result['anchors_seen'], result['rejected_anchors']), (9, 6))
        self.assertEqual(sum(result['rejection_reasons'].values()), 6)
        self.assertEqual(result['network_requests'], 0)
        self.assertFalse(result['certificate_contents_verified'])

    def test_one_reason_precedence_for_compound_failures(self):
        cases = [('<a href="https://other.test/a.txt" href="">', 'duplicate_href'),
                 ('<a href="https://other.test:bad/a.txt">', 'invalid_url'),
                 ('<a href="javascript:a.txt">', 'invalid_url'),
                 ('<a href="https://other.test/a.txt">', 'outside_origin'),
                 ('<a href="/a.txt">', 'non_pem_suffix')]
        for html, reason in cases:
            with self.subTest(reason=reason, html=html):
                expected = dict(ZERO, **{reason: 1})
                result = inventory(html, BASE)
                self.assertEqual(result['rejection_reasons'], expected)
                self.assertEqual(result['rejected_anchors'], 1)
                self.assertEqual(result['urls'], [])

    def test_fixed_zero_keys_and_independent_calls(self):
        inventory('<a>', BASE)
        for html in ('', '<script>"<a>"</script><link href="a.txt">',
                     '<a href="a.pem"><a href="./a.pem#duplicate">'):
            with self.subTest(html=html):
                result = inventory(html, BASE)
                self.assertEqual(result['rejection_reasons'], ZERO)
                self.assertEqual(list(result['rejection_reasons']), list(ZERO))
                self.assertEqual(result['rejected_anchors'], 0)

    def test_permutations_keep_counts_and_sorted_candidates(self):
        anchors = ['<a>', '<a href="a.pem" href="b.pem">', '<a href="//">',
                   '<a href="http://example.test/a.pem">', '<a href="a.txt">',
                   '<a href="z.pem">', '<a href="a.pem">']
        expected = inventory(''.join(anchors), BASE)
        self.assertEqual(expected['rejection_reasons'], dict.fromkeys(ZERO, 1))
        for index in range(len(anchors)):
            self.assertEqual(inventory(''.join(anchors[index:]+anchors[:index]), BASE), expected)

    def test_actual_cli_counts_and_invalid_base_no_partial_json(self):
        script = Path(__file__).resolve().parents[1] / 'cert_links.py'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.html'
            raw = b'<a><a href="//other.test/a.txt"><a href="good.pem">'
            path.write_bytes(raw)
            cmd = [sys.executable, str(script), str(path), '--base-url']
            run = subprocess.run(cmd+[BASE], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            result = json.loads(run.stdout)
            self.assertEqual(result['rejection_reasons'],
                             dict(ZERO, missing_href=1, outside_origin=1))
            self.assertEqual(result['rejected_anchors'], 2)
            self.assertEqual(result['urls'], ['https://example.test/certs/good.pem'])
            bad = subprocess.run(cmd+[BASE+'?'], capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(bad.stdout, '')
            self.assertNotIn('Traceback', bad.stderr)
            self.assertEqual(path.read_bytes(), raw)


if __name__ == '__main__':
    unittest.main()
