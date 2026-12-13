"""Browser identities the sandbox can present, kept coherent with the real engine.

The default profile is the sandbox's own browser, unchanged: Chromium on Linux, so the User
Agent, Client Hints, navigator.platform, fonts and graphics all agree. Other Chromium-family
profiles rewrite the User Agent *and* the Client Hints / navigator.platform with the real
engine version, so they do not contradict each other. Firefox, Safari and Googlebot profiles
can only change what the page is told; the Chromium engine underneath remains detectable.
"""

# key: (kind, user agent template, Client Hints platform, platform version, navigator.platform,
#       mobile, architecture, model, brand added to the Chromium ones)
_CHROMIUM = {
    'Chrome (Windows)': ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
                         'Chrome/{major}.0.0.0 Safari/537.36', 'Windows', '15.0.0', 'Win32', False, 'x86', '',
                         'Google Chrome'),
    'Chrome (macOS)': ('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) '
                       'Chrome/{major}.0.0.0 Safari/537.36', 'macOS', '14.6.1', 'MacIntel', False, 'arm', '',
                       'Google Chrome'),
    'Edge': ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
             'Chrome/{major}.0.0.0 Safari/537.36 Edg/{major}.0.0.0', 'Windows', '15.0.0', 'Win32', False, 'x86',
             '', 'Microsoft Edge'),
    'Chrome (Android)': ('Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) '
                         'Chrome/{major}.0.0.0 Mobile Safari/537.36', 'Android', '14.0.0', 'Linux armv81', True,
                         '', 'Pixel 8', 'Google Chrome'),
}

_OTHER = {
    'Firefox': ('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{firefox}.0) Gecko/20100101 Firefox/{firefox}.0',
                'Win32', ''),
    'Safari (macOS)': ('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) '
                       'Version/18.1 Safari/605.1.15', 'MacIntel', 'Apple Computer, Inc.'),
    'Safari (iPhone)': ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like '
                        'Gecko) Version/18.1 Mobile/15E148 Safari/604.1', 'iPhone', 'Apple Computer, Inc.'),
    'Googlebot (Desktop)': ('Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
                            'Linux x86_64', 'Google Inc.'),
    'Googlebot (Smartphone)': ('Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 '
                               '(KHTML, like Gecko) Chrome/{major}.0.0.0 Mobile Safari/537.36 (compatible; '
                               'Googlebot/2.1; +http://www.google.com/bot.html)', 'Linux armv81', 'Google Inc.'),
}

# the sandbox's own browser: no override at all
NATIVE = {'Chrome', 'Chrome (Linux)', '', None}

# pages of non-Chromium profiles must not see Chromium-only properties
_HIDE_CHROMIUM_JS = """
(function (vendor) {
  try { Object.defineProperty(Navigator.prototype, 'userAgentData', {get: function () { return undefined; }}); } catch (e) {}
  try { Object.defineProperty(Navigator.prototype, 'vendor', {get: function () { return vendor; }}); } catch (e) {}
})(%s);
"""


def accept_language(language):
    '''
    the browser's language list (Chrome adds the q-values itself):
    it-IT -> "it-IT,it,en-US,en"; en-US -> "en-US,en"
    '''
    language = language or 'en-US'
    primary = language.split('-')[0]
    tags = [language] + ([primary] if primary != language else [])
    for extra in ('en-US', 'en'):
        if extra not in tags:
            tags.append(extra)
    return ','.join(tags)


_GREASE_CHARS = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_']
_GREASE_VERSIONS = ['8', '99', '24']
_ORDERS = [(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)]


def brand_list(major, brand):
    '''
    Chrome's own brand list for a major version (its "GREASE" algorithm, seeded by the major
    version): e.g. 131 -> Google Chrome, Chromium, "Not_A Brand" 24; 156 -> "Not:A-Brand" 8,
    Chromium, Google Chrome. A list Chrome would never send is itself a tell.
    '''
    seed = int(major) if str(major).isdigit() else 0
    grease = {'brand': 'Not' + _GREASE_CHARS[seed % 11] + 'A' + _GREASE_CHARS[(seed + 1) % 11] + 'Brand',
              'version': _GREASE_VERSIONS[seed % 3]}
    entries = [grease, {'brand': 'Chromium', 'version': str(major)}, {'brand': brand, 'version': str(major)}]
    ordered = [None] * 3
    for entry, position in zip(entries, _ORDERS[seed % 6]):
        ordered[position] = entry
    return ordered


def resolve(name, full_version, native_brands, language):
    '''
    the overrides for profile name, given the engine's full version ("156.0.8078.149") and
    the page language (native_brands is kept for callers; the list is derived like Chrome does). Returns None for the native
    profile (nothing to change except the language), else a dict with:
      user_agent_override: parameters of Emulation.setUserAgentOverride
      script: JavaScript to run in every document before the page (or None)
    '''
    major = (full_version or '0').split('.')[0]
    languages = accept_language(language)
    if name in NATIVE or (name not in _CHROMIUM and name not in _OTHER):
        return {'user_agent_override': None, 'accept_language': languages, 'script': None}
    if name in _CHROMIUM:
        template, platform, platform_version, nav_platform, mobile, arch, model, brand = _CHROMIUM[name]
        brands = brand_list(major, brand)
        full = [{'brand': b['brand'], 'version': full_version if b['brand'] in ('Chromium', brand)
                 else '{}.0.0.0'.format(b['version'])} for b in brands]
        metadata = {'brands': brands, 'fullVersionList': full, 'fullVersion': full_version,
                    'platform': platform, 'platformVersion': platform_version, 'architecture': arch,
                    'model': model, 'mobile': mobile, 'bitness': '' if mobile else '64', 'wow64': False}
        return {'user_agent_override': {'userAgent': template.format(major=major), 'acceptLanguage': languages,
                                        'platform': nav_platform, 'userAgentMetadata': metadata},
                'accept_language': languages, 'script': None}
    template, nav_platform, vendor = _OTHER[name]
    user_agent = template.format(major=major, firefox=max(int(major) - 13, 115) if major.isdigit() else 133)
    return {'user_agent_override': {'userAgent': user_agent, 'acceptLanguage': languages, 'platform': nav_platform},
            'accept_language': languages,
            'script': _HIDE_CHROMIUM_JS % ('"' + vendor.replace('"', '') + '"')}
