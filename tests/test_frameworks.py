"""Scenario tests: CORS policies the way real frameworks implement them."""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from core.tests import active_tests, make_origin
from core.utils import host

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def cors(self):
        o = self.headers.get('Origin', ''); host = self.headers.get('Host', '').split(':')[0]; p = self.path
        own = o.split('//')[-1].split(':')[0] == host
        if p.startswith('/spring'):      # same-origin requests get no CORS headers; endswith check is bypassable
            if o and not own and o.split('//')[-1].split(':')[0].endswith(host): return [('Access-Control-Allow-Origin', o), ('Access-Control-Allow-Credentials', 'true')]
        elif p.startswith('/subdomains'): # trusts every subdomain
            h = o.split('//')[-1].split(':')[0]
            if h == host or h.endswith('.' + host): return [('Access-Control-Allow-Origin', o), ('Access-Control-Allow-Credentials', 'true')]
        elif p.startswith('/nocreds'):    # reflects anything, but never with credentials
            if o: return [('Access-Control-Allow-Origin', o)]
        return []
    def do_GET(self):
        hs = self.cors() if not self.path.startswith('/preflight') else []
        self.send_response(200)
        for k, v in hs: self.send_header(k, v)
        self.end_headers(); self.wfile.write(b'ok')
    def do_OPTIONS(self):
        o = self.headers.get('Origin', '')
        self.send_response(204)
        if self.path.startswith('/preflight') and o:
            self.send_header('Access-Control-Allow-Origin', o); self.send_header('Access-Control-Allow-Credentials', 'true')
            self.send_header('Access-Control-Allow-Methods', 'GET, PUT, DELETE'); self.send_header('Access-Control-Allow-Headers', 'Authorization, Content-Type')
        self.end_headers()

@pytest.fixture(scope='module')
def fw():
    s = ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield 'http://127.0.0.1:%d' % s.server_address[1]
    s.shutdown()


def scan(base, path):
    r = active_tests(base + path, host(base + path), 'http', {'User-Agent': 'corsy-tests'}, 0, 5)
    return next(iter(r.values())) if r else None


def test_spring_style_silence_on_same_origin_does_not_stop_the_scan(fw):
    # Spring sends no CORS headers to same-origin requests; Corsy used to give up right there
    r = scan(fw, '/spring')
    assert r and r['class'] == 'pre-domain wildcard' and r['severity'] == 'high'


def test_trusting_every_subdomain_is_its_own_finding(fw):
    r = scan(fw, '/subdomains')
    assert r['class'] == 'any subdomain allowed'


def test_reflection_without_credentials_is_low(fw):
    r = scan(fw, '/nocreds')
    assert r['class'] == 'origin reflected' and r['severity'] == 'low'


def test_preflight_only_policy_is_checked(fw):
    r = scan(fw, '/preflight')
    assert r['class'] == 'preflight origin reflected' and r['acac header'] == 'true'


def test_ports_stay_at_the_end_of_test_origins():
    assert make_origin('http', 'api.target.com', 8080, after='.example.com') == 'http://api.target.com.example.com:8080'
    assert make_origin('https', 'target.com', None, before='corsy-test.') == 'https://corsy-test.target.com'
