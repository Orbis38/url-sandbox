"""What the browser's own navigation tells about the target: request and response headers,
redirects, failures. Built from DevTools Network events (the "performance" log), so the
site is contacted once, by the browser, and never by a second, non-browser client.
"""
from html import escape
from json import loads

REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def messages(performance_logs):
    '''
    DevTools messages ({method, params}) of a WebDriver performance log, malformed ones skipped
    '''
    found = []
    for event in performance_logs or []:
        try:
            message = loads(event['message'])['message']
            if isinstance(message.get('params'), dict) and message.get('method'):
                found.append(message)
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return found


def main_document(performance_logs, frame_id=None):
    '''
    the first main-frame document request (the target) with its redirect hops:
      {'hops': [{'url', 'request_headers', 'status', 'response_headers', 'security'}],
       'error': net error text or None, 'final_url': url of the last hop}
    None when the browser never requested a document.
    '''
    target, hops, error = None, [], None
    extra_requests, extra_responses = {}, {}
    for message in messages(performance_logs):
        method, params = message['method'], message['params']
        request_id = params.get('requestId')
        if method == 'Network.requestWillBeSentExtraInfo':
            extra_requests.setdefault(request_id, []).append(params.get('headers') or {})
        elif method == 'Network.responseReceivedExtraInfo':
            extra_responses.setdefault(request_id, []).append(params.get('headers') or {})
        elif method == 'Network.requestWillBeSent' and params.get('type') == 'Document' \
                and (frame_id is None or params.get('frameId') == frame_id):
            if target is None:
                target = request_id
            if request_id != target:
                continue
            if params.get('redirectResponse') and hops:
                _set_response(hops[-1], params['redirectResponse'])
            request = params.get('request') or {}
            hops.append({'url': request.get('url', ''), 'request_headers': dict(request.get('headers') or {}),
                         'status': None, 'response_headers': {}, 'security': None})
        elif method == 'Network.responseReceived' and request_id == target and target and hops:
            _set_response(hops[-1], params.get('response') or {})
        elif method == 'Network.loadingFailed' and request_id == target and target:
            error = params.get('blockedReason') and 'net::ERR_BLOCKED_BY_CLIENT' or params.get('errorText')
    if target is None:
        return None
    # raw headers (cookies, client hints, Host) arrive in ExtraInfo events, one per hop
    for index, headers in enumerate(extra_requests.get(target, [])[:len(hops)]):
        hops[index]['request_headers'] = dict(headers)
    for index, headers in enumerate(extra_responses.get(target, [])[:len(hops)]):
        if hops[index]['status'] is not None:
            hops[index]['response_headers'] = dict(headers)
    return {'hops': hops, 'error': error if not any(h['status'] for h in hops[-1:]) else None,
            'final_url': hops[-1]['url'] if hops else ''}


def _set_response(hop, response):
    hop['status'] = response.get('status')
    hop['response_headers'] = dict(response.get('headers') or {})
    hop['security'] = response.get('securityDetails')


def answered(navigation):
    return bool(navigation and any(hop['status'] for hop in navigation['hops']))


def describe_net_error(error_text):
    '''
    (kind, analyst-facing reason) for a Chromium net error such as net::ERR_NAME_NOT_RESOLVED
    '''
    text = (error_text or '').upper()
    if not text or 'TIMED_OUT' in text or 'TIMEOUT' in text:
        return 'timeout', 'the site did not answer in time'
    if 'NAME_NOT_RESOLVED' in text or 'NAME_RESOLUTION' in text or 'DNS' in text:
        return 'dns', 'the domain could not be resolved'
    if 'CONNECTION_REFUSED' in text:
        return 'refused', 'the connection was refused'
    if 'SSL' in text or 'CERT' in text:
        return 'tls', 'the TLS handshake failed'
    if 'PROXY' in text or 'SOCKS' in text or 'TUNNEL' in text:
        return 'proxy', 'the proxy could not open the connection'
    return 'connection', 'the connection failed'


def notice_page(status, location):
    '''
    the page shown instead of a redirect that was not followed (no script, no subresource)
    '''
    return ('<!DOCTYPE html><meta charset="utf-8"><title>Redirect not followed</title>'
            '<body style="font:16px sans-serif;margin:40px"><h1>Redirect not followed</h1>'
            '<p>The target answered HTTP {} and asked to go to:</p><pre>{}</pre></body>'
            ).format(int(status), escape(location or ''))
