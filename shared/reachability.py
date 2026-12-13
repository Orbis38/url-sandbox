"""Turn the sandbox's reachability record into analyst-facing text (shared by worker and web)."""


def explain(record):
    '''
    None when the page loaded; otherwise {'title', 'message', 'tor_ok', 'suggest_direct'}
    '''
    if not record or record.get('page_loaded', record.get('reachable', True)):
        return None
    reason = record.get('reason') or 'the page did not load in the browser'
    if record.get('via_tor'):
        if record.get('tor_ok'):
            return {'title': 'The site did not respond through Tor',
                    'message': 'Tor itself is working (the control check through Tor succeeded), but ' + reason +
                               '. The site most likely blocks Tor exit nodes, or is down.',
                    'tor_ok': True, 'suggest_direct': True}
        if 'tor_ok' in record:
            return {'title': 'Tor is not routing traffic',
                    'message': 'The control check through Tor failed too, so the problem is the Tor proxy, '
                               'not the site. Check the proxy container.',
                    'tor_ok': False, 'suggest_direct': False}
    return {'title': 'The site could not be reached',
            'message': reason[0].upper() + reason[1:] + '.',
            'tor_ok': None, 'suggest_direct': False}


def failure_message(record):
    '''
    one line for the task's error field, or None when the page loaded
    '''
    info = explain(record)
    return '{}: {}'.format(info['title'], info['message']) if info else None


def availability(record, heuristics=None):
    '''
    was the page actually there? {'available', 'kind', 'reason', 'http_status', 'takedown'}.
    Unavailable when the browser could not load it, when its final answer is an HTTP error
    (4xx/5xx), or when it is a hosting provider's suspension/takedown page. Phishing pages
    are often taken down within hours, so this is worth a flag. A 403/404 can also be
    anti-bot cloaking: the flag says "no page was served", not why.
    '''
    record = record or {}
    heuristics = heuristics or {}
    status = record.get('http_status')
    takedown = heuristics.get('takedown_notice')
    result = {'available': True, 'kind': 'ok', 'reason': '', 'http_status': status, 'takedown': takedown}
    if not record.get('page_loaded', record.get('reachable', True)):
        result.update(available=False, kind=record.get('kind') or 'not_loaded',
                      reason=record.get('reason') or 'the page did not load in the browser')
    elif isinstance(status, int) and status >= 400:
        result.update(available=False, kind='http_error', reason='the site answered HTTP {}'.format(status))
    elif takedown:
        result.update(available=False, kind='takedown_page',
                      reason='the page is a hosting suspension/takedown notice ({})'.format(takedown))
    return result


def with_availability(summary):
    '''
    add the page_unavailable flag, its details and the page_unavailable indicator to a
    summary (idempotent; works on summaries stored before the flag existed)
    '''
    info = availability(summary.get('reachability'), summary.get('page_content'))
    summary['page_unavailable'] = not info['available']
    summary['availability'] = info
    indicators = list(summary.get('threat_indicators') or [])
    if not info['available'] and 'page_unavailable' not in indicators:
        indicators.append('page_unavailable')
    summary['threat_indicators'] = indicators
    return summary
