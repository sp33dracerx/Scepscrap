import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cert_links import inventory, MAX_BYTES, MAX_ANCHORS

BASE = 'https://example.test/certs/index.html'
ERROR = b'error: invalid or unreadable HTML input\n'


class DiagnosticTests(unittest.TestCase):
    def command(self, path, base=BASE, *extra):
        return [sys.executable, str(Path(__file__).resolve().parents[1]/'cert_links.py'),
                str(path), '--base-url', base, *extra]

    def test_input_and_read_errors_are_fixed_private_and_immutable(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'synthetic-sensitive-marker.html'
            for raw in (b'\xffSYNTHETIC_INPUT_MARKER', b'x'*(MAX_BYTES+1), b'<a>'*(MAX_ANCHORS+1)):
                path.write_bytes(raw)
                p = subprocess.run(self.command(path), capture_output=True)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', ERROR))
                self.assertEqual(path.read_bytes(), raw)
            path.unlink()
            p = subprocess.run(self.command(path), capture_output=True)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', ERROR))
            p = subprocess.run(self.command(Path(root)), capture_output=True)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', ERROR))

    def test_invalid_base_cannot_echo_port_fragment(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'input.html'; path.write_bytes(b'<a href="good.pem">')
            p = subprocess.run(self.command(path, 'https://example.test:SYNTHETIC_PORT_MARKER/'),
                               capture_output=True)
            self.assertEqual((p.returncode, p.stdout, p.stderr), (2, b'', ERROR))
            self.assertEqual(path.read_bytes(), b'<a href="good.pem">')
        with self.assertRaises(ValueError): inventory('', BASE+'?')

    def test_success_modes_preserve_api_json_and_source(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'input.html'
            raw = b'<a href="a.pem?"><a href="b.pem">';path.write_bytes(raw)
            for strict in (False, True):
                p = subprocess.run(self.command(path, BASE, *(['--reject-query'] if strict else [])),
                                   capture_output=True)
                self.assertEqual((p.returncode, p.stderr), (0, b''))
                self.assertEqual(json.loads(p.stdout), inventory(raw.decode(), BASE, reject_query=strict))
                self.assertEqual(path.read_bytes(), raw)

    def test_argparse_usage_and_help_still_work(self):
        script = str(Path(__file__).resolve().parents[1]/'cert_links.py')
        p = subprocess.run([sys.executable, script], capture_output=True)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(p.stdout, b'')
        self.assertIn(b'usage:', p.stderr)
        self.assertNotEqual(p.stderr, ERROR)
        p = subprocess.run([sys.executable, script, '--help'], capture_output=True)
        self.assertEqual((p.returncode, p.stderr), (0, b''))
        self.assertIn(b'usage:', p.stdout)
