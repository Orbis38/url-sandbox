"""Phishing heuristics computed from what the browser saw. Pure functions (no browser), so
that they can be tested; qbsandbox.extract_phishing_heuristics feeds them.

They aim at few false positives: a brand counts only as a whole word, a brand mismatch only
on a page that asks for credentials or payment (or names the brand in its title), a redirect
is cross-domain only when the site changes, and the ClickFix lure needs the actual
instructions (Run dialog plus paste or a shell), not a mention of PowerShell.
"""
import re
from urllib.parse import urlparse, urljoin

# brand -> (pattern, registrable base names, extra legitimate domains). Patterns are whole
# words; brands that are also ordinary words (UPS, Meta, Apple) must be written as a brand.
BRANDS = {
    'Microsoft': (r'\bmicrosoft\b|\boffice\s?365\b|\boutlook\b|\bonedrive\b|\bsharepoint\b',
                  ('microsoft', 'live', 'office', 'office365', 'microsoftonline', 'sharepoint', 'azure',
                   'msn', 'windows', 'outlook', 'onedrive', 'msauth', 'msftauth'), ()),
    'Google': (r'\bgoogle\b|\bgmail\b', ('google', 'gmail', 'youtube', 'googleusercontent', 'gstatic'), ()),
    'Apple': (r'(?i:\bapple\s?id\b|\bicloud\b)|\bApple\b(?=\s+(?:Store|Pay|Account|Support|Inc))',
              ('apple', 'icloud'), ()),
    'PayPal': (r'\bpaypal\b', ('paypal', 'paypalobjects'), ('paypal.me',)),
    'Amazon': (r'\bamazon\b', ('amazon', 'amazonaws', 'media-amazon'), ()),
    'Netflix': (r'\bnetflix\b', ('netflix',), ()),
    'DHL': (r'\bDHL\b', ('dhl', 'dhl-express'), ()),
    'FedEx': (r'\bfedex\b', ('fedex',), ()),
    'UPS': (r'\bUPS\b', ('ups',), ()),
    'Poste Italiane': (r'\bposte\s+italiane\b|\bpostepay\b|\bbancoposta\b', ('poste', 'postepay'), ()),
    'Intesa Sanpaolo': (r'\bintesa\s+sanpaolo\b', ('intesasanpaolo',), ()),
    'UniCredit': (r'\bunicredit\b', ('unicredit',), ()),
    'DocuSign': (r'\bdocusign\b', ('docusign',), ()),
    'Meta': (r'(?i:\bfacebook\b|\binstagram\b)|\bMeta\b(?=\s+(?:Business|Platforms|Verified|Account|Ads|Support))',
             ('facebook', 'meta', 'instagram', 'fb', 'fbcdn'), ()),
    'Adobe': (r'\badobe\b', ('adobe',), ()),
}
# patterns of these brands are case-sensitive (with (?i:...) parts where case does not matter):
# "ups", "Apple pie" or "meta" are words
CASE_SENSITIVE = {'DHL', 'UPS', 'Apple', 'Meta'}

# second-level labels under which country domains register names (example.co.uk)
_SECOND_LEVEL = {'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go'}


def host_of(url):
    try:
        return (urlparse(url or '').hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def site_of(host):
    '''
    the registrable part of a host, approximately (no public-suffix list in the sandbox):
    login.example.com -> example.com, www.example.co.uk -> example.co.uk. IP addresses and
    single labels are returned unchanged.
    '''
    host = (host or '').lower().rstrip('.')
    labels = host.split('.')
    if len(labels) < 2 or re.fullmatch(r'[\d.]+', host) or ':' in host:
        return host
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def _legitimate(host, bases, extra):
    '''
    host belongs to the brand: <base>.<tld>, <base>.<cc>, <base>.co(m).<cc> or a subdomain
    '''
    host = (host or '').lower()
    if any(host == d or host.endswith('.' + d) for d in extra):
        return True
    site = site_of(host)
    base, _, suffix = site.partition('.')
    if base not in bases:
        return False
    return suffix in ('com', 'net', 'org') or bool(re.fullmatch(r'[a-z]{2}|(?:co|com)\.[a-z]{2}', suffix))


def detect_brands(text):
    found = []
    for name, (pattern, _, _) in BRANDS.items():
        flags = 0 if name in CASE_SENSITIVE else re.IGNORECASE
        if re.search(pattern, text or '', flags):
            found.append(name)
    return found


def same_document(first, second):
    '''
    the same page, ignoring a fragment, a trailing slash and an http -> https upgrade
    '''
    def key(url):
        try:
            parts = urlparse(url or '')
            port = parts.port
        except ValueError:
            return (url,)
        if port in (80, 443):
            port = None
        return ((parts.hostname or '').lower(), port, parts.path.rstrip('/') or '', parts.query)
    return key(first) == key(second)


_RUN_DIALOG = re.compile(r'(?:windows|win|⊞)\s*(?:key\s*)?\+\s*r\b|\bwin\s*\+\s*r\b', re.IGNORECASE)
_PASTE_OR_SHELL = re.compile(r'ctrl\s*\+\s*v\b|\bpowershell\b|\bmshta\b|\bcmd(?:\.exe)?\b|\bterminal\b',
                             re.IGNORECASE)


def clickfix_lure(text):
    '''
    the ClickFix pattern: the page tells the visitor to open the Run dialog and paste or run
    a command. A page that only mentions PowerShell (documentation) is not a lure.
    '''
    return bool(_RUN_DIALOG.search(text or '')) and bool(_PASTE_OR_SHELL.search(text or ''))


# pages hosting providers put in place of a site they took down or suspended (often served
# with status 200): distinctive wording only, so ordinary pages do not match
_TAKEDOWN = [
    ('account suspended', r'\b(?:this\s+)?account\s+has\s+been\s+suspended\b'),
    ('site suspended', r'\b(?:web\s?)?site\s+(?:has\s+been|is|was)\s+(?:suspended|disabled|deactivated)\b'),
    ('domain suspended', r'\bdomain\s+(?:has\s+been|is)\s+suspended\b'),
    ('removed for abuse', r'\b(?:removed|taken\s+down|disabled)\s+(?:for|due\s+to)\s+(?:violating|a\s+violation|'
                          r'violations?|abuse|phishing)\b'),
    ('phishing warning', r'\bsuspected\s+phishing\b|\bphishing\s+(?:site|page)\s+(?:detected|ahead)\b'),
    ('deployment disabled', r'\bdeployment\s+(?:has\s+been\s+disabled|is\s+(?:temporarily\s+)?paused)\b'),
    ('site not found', r'^\s*site\s+not\s+found\b'),
]


def takedown_notice(title, text):
    '''
    the kind of hosting takedown/suspension page this looks like, else None. "Site not found"
    counts only as the page title (hosting platforms' unknown-site page).
    '''
    for label, pattern in _TAKEDOWN:
        sources = [title or ''] if label == 'site not found' else [title or '', text or '']
        if any(re.search(pattern, source, re.IGNORECASE | re.MULTILINE) for source in sources):
            return label
    return None


def assess(submitted_url, final_url, title, dom):
    '''
    indicators and fields of the ai_heuristics record (field names are part of the API)
    '''
    dom = dom or {}
    initial_domain, final_domain = host_of(submitted_url), host_of(final_url)
    redirected = bool(final_url) and not same_document(submitted_url, final_url)
    cross_domain = redirected and bool(final_domain) and site_of(initial_domain) != site_of(final_domain)
    is_punycode = any(label.startswith('xn--') for label in final_domain.split('.'))

    sample = (title or '') + '\n' + (dom.get('body_sample') or '')
    brands = detect_brands(sample)
    asks_secrets = bool(dom.get('has_password') or dom.get('has_credit_card'))
    title_brands = set(detect_brands(title or ''))
    mismatched = [name for name in brands
                  if not _legitimate(final_domain, BRANDS[name][1], BRANDS[name][2])
                  and (asks_secrets or name in title_brands)]

    form_actions = [a for a in (f.get('action') for f in dom.get('forms') or []) if a]
    foreign_forms = []
    for action in form_actions:
        target = urljoin(final_url or submitted_url, action.strip())
        if urlparse(target).scheme in ('http', 'https'):
            target_host = host_of(target)
            if target_host and site_of(target_host) != site_of(final_domain):
                foreign_forms.append(target_host)

    indicators = []
    if dom.get('has_password'):
        indicators.append('credential_input_present')
    if dom.get('has_credit_card'):
        indicators.append('credit_card_input_present')
    if mismatched:
        indicators.append('brand_domain_mismatch')
    if is_punycode:
        indicators.append('punycode_homograph_domain')
    if cross_domain:
        indicators.append('cross_domain_redirect')
    if foreign_forms:
        indicators.append('cross_domain_form_submission')
    if clickfix_lure(sample):
        indicators.append('clickfix_powershell_lure')
    takedown = takedown_notice(title, dom.get('body_sample') or '')
    if takedown:
        indicators.append('hosting_takedown_page')

    return {
        'submitted_url': submitted_url,
        'final_url': final_url,
        'initial_domain': initial_domain,
        'final_domain': final_domain,
        'redirected': redirected,
        'cross_domain_redirect': cross_domain,
        'is_punycode': is_punycode,
        'page_title': title or '',
        'has_password_field': dom.get('has_password', False),
        'password_field_count': dom.get('password_count', 0),
        'has_credential_inputs': dom.get('has_credentials', False),
        'has_credit_card_inputs': dom.get('has_credit_card', False),
        'form_actions': form_actions,
        'detected_brands': brands,
        'mismatched_brands': mismatched,
        'brand_domain_mismatch': bool(mismatched),
        'takedown_notice': takedown,
        'threat_indicators': indicators,
    }
