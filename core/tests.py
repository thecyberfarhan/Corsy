import os
import time
from urllib.parse import urlparse

from core.requester import requester, preflight
from core.utils import host, load_json

# resolve the database relative to this file so Corsy works no matter the current
# directory or how it is imported (previously broke when not run as ./corsy.py)
_HERE = os.path.dirname(os.path.abspath(__file__))
details = load_json(os.path.join(_HERE, os.pardir, 'db', 'details.json'))

# classes where the impact depends on whether the browser will send cookies
CREDENTIAL_SENSITIVE = {'origin reflected', 'post-domain wildcard', 'pre-domain wildcard', 'null origin allowed',
                        'unrecognized underscore', 'broken parser', 'unescaped regex', 'any subdomain allowed',
                        'http origin allowed', 'third party allowed', 'preflight origin reflected'}


def finding(url, key, acao_header, acac_header):
    # copy the template so concurrent scans never mutate the shared db entry
    info = dict(details[key])
    info['acao header'] = acao_header
    info['acac header'] = acac_header
    if key in CREDENTIAL_SENSITIVE and str(acac_header).lower() != 'true':
        # without Allow-Credentials the browser sends no cookies, so only public data is exposed
        info['severity'] = 'low'
        info['description'] += ' No Access-Control-Allow-Credentials: true, so browsers send no cookies: only data readable without a login is exposed.'
    return {url: info}


def passive_tests(url, headers):
    root = host(url)
    acao_header, acac_header = headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)
    if acao_header == '*':
        return finding(url, 'wildcard value', acao_header, acac_header)
    if root:
        if host(acao_header) and root != host(acao_header):
            return finding(url, 'third party allowed', acao_header, acac_header)


def make_origin(scheme, hostname, port, before='', after=''):
    # build "scheme://<before><hostname><after>[:port]": the port always goes at the end, so a
    # target on :8080 yields http://target.example.com:8080, never http://target:8080.example.com
    return '%s://%s%s%s%s' % (scheme, before, hostname, after, ':%d' % port if port else '')


def active_tests(url, root, scheme, header_dict, delay, timeout=10, proxies=None):
    parsed = urlparse(url)
    hostname, port = parsed.hostname or root, parsed.port

    def probe(origin, probe_scheme=scheme):
        headers = requester(url, probe_scheme, header_dict, origin, timeout, proxies)
        time.sleep(delay)
        return headers, headers.get('access-control-allow-origin', None), headers.get('access-control-allow-credentials', None)

    # The same-origin request only tells us whether the target speaks CORS at all. Spring and other
    # frameworks send no CORS headers to same-origin requests, so a silent answer here is NOT a reason
    # to stop: every cross-origin probe still runs.
    probe(make_origin(scheme, hostname, port))

    checks = [
        ('origin reflected', make_origin(scheme, 'example.com', None), None),
        ('post-domain wildcard', make_origin(scheme, hostname, port, after='.example.com'), None),
        ('pre-domain wildcard', make_origin(scheme, hostname, port, before='d3v'), None),
        ('null origin allowed', 'null', None),
        ('unrecognized underscore', make_origin(scheme, hostname, port, after='_.example.com'), None),
        ('broken parser', make_origin(scheme, hostname, port, after='%60.example.com'), '`.example.com'),
    ]
    if hostname.count('.') > 1:
        checks.append(('unescaped regex', make_origin(scheme, hostname.replace('.', 'x', 1), port), None))
    checks.append(('any subdomain allowed', make_origin(scheme, hostname, port, before='corsy-test.'), None))

    for key, origin, contains in checks:
        _, acao, acac = probe(origin, '' if origin == 'null' else scheme)
        if acao and (acao == origin or (contains and contains in acao)):
            return finding(url, key, acao, acac)

    headers, acao, acac = probe(make_origin('http', hostname, port), 'http')
    if acao and acao.startswith('http://') and scheme == 'https':
        return finding(url, 'http origin allowed', acao, acac)

    # APIs often put their CORS policy only on the preflight that guards PUT/DELETE/JSON requests
    evil = make_origin(scheme, 'example.com', None)
    pre = preflight(url, header_dict, evil, timeout, proxies)
    if pre.get('access-control-allow-origin') == evil:
        return finding(url, 'preflight origin reflected', evil, pre.get('access-control-allow-credentials'))
    time.sleep(delay)
    return passive_tests(url, headers)
