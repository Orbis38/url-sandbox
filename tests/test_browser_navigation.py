"""The target is inspected through the browser's own navigation, never by a second client,
and the browser presents a coherent identity."""
import json
import sys
from base64 import b64decode, b64encode
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from tinydb import TinyDB
from tinydb.storages import MemoryStorage

from test_performance import load_functions

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'box'))
from navigation import main_document, describe_net_error, answered, notice_page  # noqa: E402
from profiles import resolve, accept_language  # noqa: E402
from stealth import patch_chromedriver, CDC_KEY  # noqa: E402

FRAME = 'MAIN'


def event(method, **params):
    return {'message': json.dumps({'message': {'method': method, 'params': params}})}


def request(rid, url, frame=FRAME, redirect=None, kind='Document'):
    params = {'requestId': rid, 'type': kind, 'frameId': frame, 'request': {'url': url, 'headers': {'User-Agent': 'x'}}}
    if redirect:
        params['redirectResponse'] = redirect
    return event('Network.requestWillBeSent', **params)


def response(rid, status, headers=None, security=None):
    body = {'status': status, 'headers': headers or {}}
    if security:
        body['securityDetails'] = security
    return event('Network.responseReceived', requestId=rid, type='Document', response=body)


# --- reading the browser's navigation ------------------------------------------------------

def test_redirect_chain_keeps_the_first_answer_and_raw_headers():
    logs = [
        request('1', 'https://short.example/a'),
        event('Network.requestWillBeSentExtraInfo', requestId='1', headers={'sec-ch-ua': '"Chromium"', 'Host': 'short.example'}),
        event('Network.responseReceivedExtraInfo', requestId='1', headers={'location': '/b', 'set-cookie': 'a=1'}),
        request('1', 'https://short.example/b', redirect={'status': 302, 'headers': {'location': '/b'}}),
        request('9', 'https://cdn.example/x.js', kind='Script'),
        request('7', 'https://frame.example/', frame='CHILD'),
        response('1', 200, {'server': 'x'}, security={'subjectName': 'short.example'}),
        event('Network.requestWillBeSentExtraInfo', requestId='1', headers={'Host': 'short.example', 'cookie': 'a=1'}),
    ]
    nav = main_document(logs, FRAME)
    assert [h['url'] for h in nav['hops']] == ['https://short.example/a', 'https://short.example/b']
    first = nav['hops'][0]
    assert first['status'] == 302 and first['response_headers'] == {'location': '/b', 'set-cookie': 'a=1'}
    assert first['request_headers']['sec-ch-ua'] == '"Chromium"'
    assert nav['hops'][1]['status'] == 200 and nav['hops'][1]['security']['subjectName'] == 'short.example'
    assert answered(nav) and nav['error'] is None and nav['final_url'] == 'https://short.example/b'


def test_failed_navigation_reports_the_browser_error():
    nav = main_document([request('1', 'https://gone.example/'),
                         event('Network.loadingFailed', requestId='1', errorText='net::ERR_NAME_NOT_RESOLVED')], FRAME)
    assert not answered(nav) and nav['error'] == 'net::ERR_NAME_NOT_RESOLVED'
    assert main_document([{'message': 'not json'}], FRAME) is None


@pytest.mark.parametrize('text,kind', [
    ('net::ERR_NAME_NOT_RESOLVED', 'dns'), ('net::ERR_CONNECTION_REFUSED', 'refused'),
    ('net::ERR_CONNECTION_TIMED_OUT', 'timeout'), (None, 'timeout'), ('net::ERR_SSL_PROTOCOL_ERROR', 'tls'),
    ('net::ERR_CERT_AUTHORITY_INVALID', 'tls'), ('net::ERR_SOCKS_CONNECTION_FAILED', 'proxy'),
    ('net::ERR_PROXY_CONNECTION_FAILED', 'proxy'), ('net::ERR_CONNECTION_RESET', 'connection')])
def test_browser_errors_are_explained(text, kind):
    assert describe_net_error(text)[0] == kind


def test_notice_page_escapes_the_location():
    page = notice_page(302, 'https://x.example/"><script>alert(1)</script>')
    assert '<script>alert' not in page and '&lt;script&gt;' in page


# --- navigation with https -> http fallback ------------------------------------------------

class Browser:
    def __init__(self, outcomes):
        self.outcomes, self.visited, self.pending = outcomes, [], []

    def get(self, url):
        self.visited.append(url)
        self.pending = self.outcomes[url]

    def get_log(self, kind):
        logs, self.pending = self.pending, []
        return logs


def navigate_function():
    return load_functions('box/qbsandbox.py', ['drain_log', 'navigate'], {
        'main_document': main_document, 'answered': answered, 'describe_net_error': describe_net_error})['navigate']


def failed(url, error):
    return [request('1', url), event('Network.loadingFailed', requestId='1', errorText=error)]


def test_assumed_https_falls_back_to_http_in_the_browser():
    browser = Browser({'https://example.com': failed('https://example.com', 'net::ERR_SSL_PROTOCOL_ERROR'),
                       'http://example.com': [request('2', 'http://example.com'), response('2', 200)]})
    parsed = {'buffer': 'https://example.com', 'scheme_fallback': True}
    events = []
    nav = navigate_function()(browser, parsed, None, FRAME, events)
    assert browser.visited == ['https://example.com', 'http://example.com']
    assert answered(nav) and parsed['buffer'] == 'http://example.com' and len(events) == 4


@pytest.mark.parametrize('parsed,error', [
    ({'buffer': 'https://example.com', 'scheme_fallback': False}, 'net::ERR_SSL_PROTOCOL_ERROR'),
    ({'buffer': 'https://example.com', 'scheme_fallback': True}, 'net::ERR_CONNECTION_TIMED_OUT')])
def test_no_fallback_when_https_was_typed_or_the_site_is_only_slow(parsed, error):
    browser = Browser({'https://example.com': failed('https://example.com', error)})
    navigate_function()(browser, parsed, None, FRAME, [])
    assert browser.visited == ['https://example.com']


# --- records -----------------------------------------------------------------------------

def record_functions(tor_answer=(True, '')):
    calls = []

    def check_tor(proxies, headers):
        calls.append(proxies)
        return tor_answer
    namespace = load_functions('box/qbsandbox.py', ['record_unreachable', 'record_navigation'], {
        'describe_net_error': describe_net_error, 'answered': answered, 'check_tor': check_tor})
    return namespace, calls


def test_unreachable_target_is_diagnosed_and_tor_checked_without_the_target():
    namespace, calls = record_functions()
    table = TinyDB(storage=MemoryStorage).table('extracted_table')
    parsed = {'use_proxy': True, 'proxy': 'socks5://10.0.0.2:9050', 'requests_proxy': 'socks5h://t:x@10.0.0.2:9050'}
    nav = main_document(failed('https://pippo.example', 'net::ERR_SOCKS_CONNECTION_FAILED'), FRAME)
    namespace['record_navigation'](parsed, table, nav)
    record = table.all()[0]['reachability']
    assert record['kind'] == 'proxy' and record['via_tor'] and record['tor_ok'] is True
    assert calls == [{'http': 'socks5h://t:x@10.0.0.2:9050', 'https': 'socks5h://t:x@10.0.0.2:9050'}]


def test_answered_navigation_records_first_hop_headers():
    namespace, _ = record_functions()
    table = TinyDB(storage=MemoryStorage).table('extracted_table')
    nav = main_document([request('1', 'https://a.example/'), response('1', 200, {'server': 'nginx'})], FRAME)
    namespace['record_navigation']({}, table, nav)
    rows = table.all()
    assert rows[0] == {'reachability': {'reachable': True, 'http_status': 200}}
    assert rows[1] == {'Request_Headers': {'User-Agent': 'x'}}
    assert rows[2] == {'Response_Headers': {'server': 'nginx', 'response_status': 200}}


def test_final_status_is_the_page_the_browser_ended_on():
    namespace, _ = record_functions()
    table = TinyDB(storage=MemoryStorage).table('extracted_table')
    nav = main_document([request('1', 'https://a.example/'),
                         request('1', 'https://a.example/gone', redirect={'status': 302, 'headers': {}}),
                         response('1', 404)], FRAME)
    namespace['record_navigation']({}, table, nav)
    assert table.all()[0] == {'reachability': {'reachable': True, 'http_status': 404}}
    assert table.all()[2]['Response_Headers']['response_status'] == 302


def test_redirect_not_followed_is_recorded_from_the_guard():
    namespace, _ = record_functions()
    table = TinyDB(storage=MemoryStorage).table('extracted_table')
    nav = main_document([request('1', 'https://a.example/'), response('1', 200)], FRAME)
    guard = SimpleNamespace(blocked={'status': 302, 'location': 'https://b.example/', 'headers': {'Location': '/x'}},
                            client_redirects=['https://c.example/'])
    parsed = {}
    namespace['record_navigation'](parsed, table, nav, guard)
    assert parsed['_blocked_redirect'] == {'status': 302, 'location': 'https://b.example/'}
    assert parsed['_client_redirect'] == 'https://c.example/'
    assert {'Response_Headers': {'Location': '/x', 'response_status': 302}} in table.all()


def test_certificate_comes_from_the_browser(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'a.example'), x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'A')])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    asked = []

    class Driver:
        def execute_cdp_cmd(self, method, params):
            asked.append((method, params))
            return {'tableNames': [b64encode(der).decode()]}
    from urllib.parse import urlparse
    namespace = load_functions('box/qbsandbox.py', ['describe_certificate', 'record_certificate'], {
        'urlparse': urlparse, 'b64decode': b64decode,
        'CERT_NAMES': {b'CN': 'Common Name', b'O': 'Organization'}})
    table = TinyDB(storage=MemoryStorage).table('extracted_table')
    nav = main_document([request('1', 'http://a.example/'), request('1', 'https://a.example:8443/', redirect={'status': 301}),
                         response('1', 200, security={'subjectName': 'a.example'})], FRAME)
    namespace['record_certificate'](Driver(), nav, table)
    assert asked == [('Network.getCertificate', {'origin': 'https://a.example:8443'})]
    details = table.all()[0]['Certificate']
    assert details['Subjects'] == [{'Common Name': 'a.example'}, {'Organization': 'A'}]
    assert details['Serial Number'] == 7 and details['Expired'] is False


# --- no redirect: the DevTools guard -------------------------------------------------------

def guard_with(sent):
    from cdpguard import RedirectGuard
    guard = RedirectGuard.__new__(RedirectGuard)
    guard.frame_id, guard.navigated, guard.blocked, guard.client_redirects = FRAME, False, None, []
    guard.answer = lambda method, params, **extra: sent.append((method, params['requestId'], extra))
    return guard


def paused(rid, url, frame=FRAME, status=None, headers=()):
    params = {'requestId': rid, 'frameId': frame, 'request': {'url': url}, 'resourceType': 'Document'}
    if status is not None:
        params['responseStatusCode'] = status
        params['responseHeaders'] = [{'name': k, 'value': v} for k, v in headers]
    return params


def test_guard_never_lets_the_browser_request_a_redirect_target():
    sent = []
    guard = guard_with(sent)
    guard.paused(paused('a', 'https://t.example/start'))
    guard.paused(paused('a', 'https://t.example/start', status=302, headers=[('Location', '/private')]))
    assert sent[0][0] == 'Fetch.continueRequest'
    method, _, extra = sent[1]
    assert method == 'Fetch.fulfillRequest' and extra['responseCode'] == 200
    assert 'Redirect not followed' in b64decode(extra['body']).decode()
    assert guard.blocked['location'] == 'https://t.example/private' and guard.blocked['status'] == 302


def test_guard_keeps_the_page_when_a_script_navigates_away():
    sent = []
    guard = guard_with(sent)
    guard.paused(paused('a', 'https://t.example/'))
    guard.paused(paused('a', 'https://t.example/', status=200))
    guard.paused(paused('b', 'https://evil.example/next'))          # location.href / meta refresh
    guard.paused(paused('c', 'https://ads.example/frame', frame='CHILD'))
    assert [m for m, _, _ in sent] == ['Fetch.continueRequest', 'Fetch.continueRequest',
                                       'Fetch.fulfillRequest', 'Fetch.continueRequest']
    assert sent[2][2]['responseCode'] == 204 and guard.client_redirects == ['https://evil.example/next']
    # the http fallback after a failed https attempt is the target again, not a client redirect
    guard.restart_navigation()
    guard.paused(paused('d', 'http://t.example/'))
    assert sent[-1][0] == 'Fetch.continueRequest'


# --- identity ------------------------------------------------------------------------------

BRANDS = [{'brand': 'Chromium', 'version': '156'}, {'brand': 'Not.A/Brand', 'version': '99'}]


def test_default_profile_is_the_unmodified_browser():
    profile = resolve('Chrome', '156.0.8078.149', BRANDS, 'it-IT')
    assert profile['user_agent_override'] is None and profile['script'] is None
    assert profile['accept_language'] == 'it-IT,it,en-US,en'


def test_spoofed_chromium_profiles_carry_matching_client_hints():
    override = resolve('Chrome (Windows)', '156.0.8078.149', BRANDS, 'en-US')['user_agent_override']
    assert 'Chrome/156.0.0.0' in override['userAgent'] and 'Windows NT 10.0' in override['userAgent']
    meta = override['userAgentMetadata']
    assert meta['platform'] == 'Windows' and override['platform'] == 'Win32' and not meta['mobile']
    assert meta['brands'] == [{'brand': 'Not:A-Brand', 'version': '8'}, {'brand': 'Chromium', 'version': '156'},
                              {'brand': 'Google Chrome', 'version': '156'}]
    assert {'brand': 'Chromium', 'version': '156.0.8078.149'} in meta['fullVersionList']
    assert override['acceptLanguage'] == accept_language('en-US') == 'en-US,en'
    android = resolve('Chrome (Android)', '156.0.1.2', BRANDS, 'en-US')['user_agent_override']
    assert android['userAgentMetadata']['mobile'] and 'Android 10; K' in android['userAgent']
    edge = resolve('Edge', '156.0.1.2', BRANDS, 'en-US')['user_agent_override']
    assert 'Edg/156.0.0.0' in edge['userAgent']
    assert {'brand': 'Microsoft Edge', 'version': '156'} in edge['userAgentMetadata']['brands']


def test_non_chromium_profiles_hide_chromium_only_properties():
    profile = resolve('Firefox', '156.0.1.2', BRANDS, 'en-US')
    assert 'Firefox/' in profile['user_agent_override']['userAgent']
    assert 'userAgentMetadata' not in profile['user_agent_override']
    assert 'userAgentData' in profile['script']


# --- automation key ------------------------------------------------------------------------

def test_chromedriver_copy_has_no_known_automation_key(tmp_path):
    source = tmp_path / 'chromedriver'
    source.write_bytes(b'\x7fELF..' + CDC_KEY + b'Array..' + CDC_KEY + b'Promise')
    patched = Path(patch_chromedriver(str(source), str(tmp_path)))
    data = patched.read_bytes()
    assert patched != source and CDC_KEY not in data and b'cdc_' not in data
    assert len(data) == source.stat().st_size and patched.stat().st_mode & 0o100
    key = data[6:6 + len(CDC_KEY)]
    assert data.count(key) == 2  # the same replacement everywhere, so the driver stays consistent
    other = Path(patch_chromedriver(str(source), str(tmp_path))).read_bytes()
    assert other != data  # a different key in every analysis


def test_chromedriver_without_the_key_is_used_as_is(tmp_path):
    source = tmp_path / 'chromedriver'
    source.write_bytes(b'no key here')
    assert patch_chromedriver(str(source), str(tmp_path)) == str(source)


def test_brand_list_matches_what_chrome_sends():
    from profiles import brand_list
    # Chrome 131 sent: "Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"
    assert brand_list(131, 'Google Chrome') == [{'brand': 'Google Chrome', 'version': '131'},
                                                {'brand': 'Chromium', 'version': '131'},
                                                {'brand': 'Not_A Brand', 'version': '24'}]
    # Chromium 156 in the sandbox sends "Not:A-Brand";v="8", "Chromium";v="156"
    assert [b for b in brand_list(156, 'X') if b['brand'] != 'X'] == [{'brand': 'Not:A-Brand', 'version': '8'},
                                                                      {'brand': 'Chromium', 'version': '156'}]
