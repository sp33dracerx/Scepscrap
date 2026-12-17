import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from cert_links import inventory

BASE='https://example.test/certs/index.html'


class QueryPolicyTests(unittest.TestCase):
    def test_default_result_contract_and_explicit_false(self):
        html='<a href="a.pem?x=1"><a href="b.pem?">'
        default=inventory(html,BASE)
        self.assertEqual(default,inventory(html,BASE,reject_query=False))
        self.assertNotIn('query_disallowed',default['rejection_reasons'])
        self.assertEqual(default['urls'],['https://example.test/certs/a.pem?x=1','https://example.test/certs/b.pem'])

    def test_relative_absolute_empty_and_entity_queries_rejected(self):
        hrefs=['a.pem?x=1','a.pem?','https://example.test/a.pem?',
               '//example.test/a.pem?q=2','./a.pem?x=1#fragment','a.pem&#63;x=1']
        r=inventory(''.join('<a href="'+x+'">' for x in hrefs),BASE,reject_query=True)
        self.assertEqual(r['urls'],[]);self.assertEqual(r['anchors_seen'],6)
        self.assertEqual(r['rejected_anchors'],6);self.assertEqual(r['rejection_reasons']['query_disallowed'],6)
        self.assertEqual(r['network_requests'],0);self.assertFalse(r['certificate_contents_verified'])

    def test_fragment_encoded_delimiter_dedup_and_reason_precedence(self):
        html='<a href="a.pem#?x=1"><a href="./a.pem#other"><a href="a%3Fb.pem">'
        html+='<a href="https://other.test/a.pem?x=1"><a href="a%zz.pem?x=1"><a href="a.txt?x=1"><a href="a.txt">'
        r=inventory(html,BASE,reject_query=True)
        self.assertEqual(r['urls'],['https://example.test/certs/a%3Fb.pem','https://example.test/certs/a.pem'])
        self.assertEqual(r['rejection_reasons']['outside_origin'],1)
        self.assertEqual(r['rejection_reasons']['invalid_url'],1)
        self.assertEqual(r['rejection_reasons']['query_disallowed'],1)
        self.assertEqual(r['rejection_reasons']['non_pem_suffix'],1)
        self.assertEqual(sum(r['rejection_reasons'].values()),r['rejected_anchors'])

    def test_strict_boolean_and_existing_base_rules(self):
        for v in (None,0,1,'true',[],{}):
            with self.subTest(v=v),self.assertRaises(ValueError):inventory('',BASE,reject_query=v)
        for base in (BASE+'?',BASE+'#x'):
            with self.assertRaises(ValueError):inventory('',base,reject_query=True)
        r=inventory('',BASE,reject_query=True)
        self.assertEqual(r['rejection_reasons']['query_disallowed'],0)

    def test_actual_cli_modes_and_source_immutability(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'input.html';raw=b'<a href="a.pem?"><a href="b.pem#?x=1">';p.write_bytes(raw)
            cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/'cert_links.py'),str(p),'--base-url',BASE]
            a=subprocess.run(cmd,capture_output=True,text=True);b=subprocess.run(cmd+['--reject-query'],capture_output=True,text=True)
            self.assertEqual(a.returncode,0,a.stderr);self.assertEqual(b.returncode,0,b.stderr)
            self.assertEqual(len(json.loads(a.stdout)['urls']),2)
            r=json.loads(b.stdout);self.assertEqual(r['urls'],['https://example.test/certs/b.pem'])
            self.assertEqual(r['rejection_reasons']['query_disallowed'],1);self.assertEqual(raw,p.read_bytes())
            bad=subprocess.run(cmd+['--reject-query','extra'],capture_output=True,text=True)
            self.assertEqual(bad.returncode,2);self.assertEqual(bad.stdout,'');self.assertNotIn('Traceback',bad.stderr)
