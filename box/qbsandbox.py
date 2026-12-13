'''
    __G__ = "(G)bd249ce4"
    box -> sandbox
'''

from time import sleep
from base64 import b64decode
from math import ceil
from json import loads, dumps
from warnings import filterwarnings
from subprocess import Popen, DEVNULL, PIPE
import os
import signal
from urllib.parse import urlparse
from pyvirtualdisplay import Display
from selenium import webdriver
from selenium.webdriver.chrome.options import Options as ChromeOptions
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from tinydb import TinyDB
from bs4 import BeautifulSoup
from requests import get as rget
from networkx import Graph, circular_layout
from io import BytesIO
from dns.resolver import resolve
from concurrent.futures import ThreadPoolExecutor
from shared.artifacts import save_image, preview_jpeg
from heuristics import assess
from navigation import main_document, answered, describe_net_error
from cdpguard import RedirectGuard
from stealth import patch_chromedriver, simulate_presence
from profiles import resolve as resolve_profile
import matplotlib.pyplot as plt

filterwarnings("ignore", category=DeprecationWarning)
DISPLAY = Display(visible=0, size=(1280, 720))


def get_dns(parsed, extracted_table):
    try:
        def lookup(records):
            try:
                answer = resolve(parsed['domain'], records, raise_on_no_answer=False, lifetime=5)
                if answer.rrset is not None:
                    return {records: answer.rrset.to_text()}
            except BaseException:
                pass
            return None
        records = ['A', 'AAAA', 'CNAME', 'MX', 'SRV', 'TXT', 'SOA', 'NS']
        with ThreadPoolExecutor(max_workers=8) as pool:
            temp_list = [answer for answer in pool.map(lookup, records) if answer is not None]
        if len(temp_list) > 0:
            extracted_table.insert({'dns_records': temp_list})
    except Exception as e:
        print(e)
        print("[SandBox] get_dns failed")

def request_host(item):
    '''
    host contacted by one recorded request: from its URL (always present on
    Network.requestWillBeSent), else from a Host/:authority header (older rows)
    '''
    url = item.get('url')
    if url:
        parts = urlparse(url)
        if parts.scheme not in ('http', 'https', 'ws', 'wss') or not parts.hostname:
            return None  # data:, blob:, chrome-extension: … never reach the network
        try:
            return parts.hostname + (':{}'.format(parts.port) if parts.port else '')
        except ValueError:
            return parts.hostname
    headers = item.get('headers') or {}
    return headers.get('Host') or headers.get(':authority')


def make_network(analyzer_table, network_graph, task_dir):
    try:
        list_domain_counters = set()
        dict_domain_counters = {}
        domain_counter = 0
        for item in analyzer_table.all():
            try:
                host = request_host(item)
                if host and host not in list_domain_counters:
                    list_domain_counters.add(host)
                    dict_domain_counters.update({domain_counter: host})
                    domain_counter += 1
            except BaseException:
                pass
        if not list_domain_counters:
            print("[SandBox] make_network: no request hosts recorded, graph skipped")

        G = Graph()
        if len(list_domain_counters) > 0:
            for key, value in dict_domain_counters.items():
                G.add_node(key, text=value)
                if key != 0:
                    G.add_edge(0, key)

            pos = circular_layout(G)
            fig = plt.figure(figsize=(10, 5), facecolor='w')
            ax = fig.add_subplot(111)
            plt.xlim(-1.5, 1.5)
            plt.ylim(-1.5, 1.5)

            for edges in G.edges:
                ax.annotate("",
                            xy=pos[edges[0]], xycoords='data',
                            xytext=pos[edges[1]], textcoords='data',
                            arrowprops=dict(arrowstyle='-', color="r", shrinkA=7, shrinkB=7, patchA=None, patchB=None, connectionstyle="arc3,rad=-0.1",),)
            for node in G:
                x, y = pos[node]
                ax.text(x, y, G.nodes[node]['text'], fontsize=10, bbox=dict(boxstyle='round', facecolor='#D3D3D3', alpha=1, linewidth=0), zorder=99)
            ax.axis('off')
            buf = BytesIO()
            fig.savefig(buf, bbox_inches='tight', dpi=100)
            plt.close(fig)
            buf.seek(0)
            network_graph.insert({'circular_layout': save_image(task_dir, 'circular_layout', buf.read())})
            print("[SandBox] saved network graph")
    except BaseException:
        print("[SandBox] make_network failed")


TOR_CHECK_URL = 'https://check.torproject.org/api/ip'


def check_tor(proxies, headers):
    '''
    is Tor itself routing traffic? asks the Tor Project, never the target
    '''
    try:
        answer = rget(TOR_CHECK_URL, proxies=proxies, headers=headers, timeout=15).json()
        return bool(answer.get('IsTor')), ''
    except Exception as error:
        return False, '{}: {}'.format(type(error).__name__, str(error)[:200])


def record_unreachable(parsed, extracted_table, error_text):
    '''
    save why the browser could not reach the target, and with Tor whether Tor itself works,
    so the report can tell "Tor is down" apart from "the site refuses Tor". The Tor check
    asks the Tor Project, never the target.
    '''
    kind, reason = describe_net_error(error_text)
    via_tor = bool(parsed.get('use_proxy') and parsed.get('proxy'))
    record = {'reachable': False, 'via_tor': via_tor, 'kind': kind, 'reason': reason,
              'detail': (error_text or 'no answer before the page load timeout')[:300]}
    if via_tor:
        proxy_url = parsed.get('requests_proxy') or parsed.get('proxy')
        record['tor_ok'], record['tor_detail'] = check_tor({'http': proxy_url, 'https': proxy_url}, {})
    extracted_table.insert({'reachability': record})
    print("[SandBox] target unreachable: {} ({}){}".format(
        reason, record['detail'][:160], '' if not via_tor else ' | Tor working: {}'.format(record['tor_ok'])))
    return record


def record_navigation(parsed, extracted_table, navigation, guard=None):
    '''
    request/response headers of the target's first answer, a redirect not followed, or why
    the target did not answer: all from the browser's own navigation
    '''
    blocked = guard.blocked if guard is not None else None
    if blocked:
        parsed['_blocked_redirect'] = {'status': blocked['status'], 'location': blocked['location']}
        extracted_table.insert({'blocked_redirect': parsed['_blocked_redirect']})
    if guard is not None and guard.client_redirects:
        parsed['_client_redirect'] = guard.client_redirects[0]
    if not navigation or not (answered(navigation) or blocked):
        record_unreachable(parsed, extracted_table, navigation and navigation.get('error'))
        return
    first = navigation['hops'][0]
    # the status of the page the browser ended on (a 404/5xx is an answer, but no page)
    final_status = blocked['status'] if blocked else next(
        (hop['status'] for hop in reversed(navigation['hops']) if hop['status']), None)
    extracted_table.insert({'reachability': {'reachable': True, 'http_status': final_status}})
    if blocked:
        response_headers = dict(blocked['headers'], response_status=blocked['status'])
    else:
        response_headers = dict(first['response_headers'], response_status=first['status'])
    extracted_table.insert_multiple([
        {'Request_Headers': first['request_headers']},
        {'Response_Headers': response_headers},
    ])
    print("[SandBox] extracted request and response headers")


CERT_NAMES = {b'CN': 'Common Name', b'OU': 'Organizational Unit', b'O': 'Organization', b'L': 'Locality',
              b'ST': 'State Or Province Name', b'C': 'Country Name'}


def describe_certificate(der):
    '''
    the report's Certificate section for one DER certificate
    '''
    import OpenSSL.crypto
    X509 = OpenSSL.crypto.load_certificate(OpenSSL.crypto.FILETYPE_ASN1, der)

    def names(components):
        return [{CERT_NAMES[key]: value.decode('utf-8')} for key, value in components if key in CERT_NAMES]
    details = {'Subjects': names(X509.get_subject().get_components()), 'Subject Hash': X509.get_subject().hash(),
               'Issuer': names(X509.get_issuer().get_components()), 'Issuer Hash': X509.get_issuer().hash(),
               'Extensions': []}
    for extension in X509.to_cryptography().extensions:
        name = extension.oid._name or extension.oid.dotted_string
        details['Extensions'].append({name: str(extension.value)})
    details.update({
        'Expired': X509.has_expired(), 'Valid From': X509.get_notBefore().decode('utf-8'),
        'Valid Until': X509.get_notAfter().decode('utf-8'),
        'Signature Algorithm': X509.get_signature_algorithm().decode('utf-8'),
        'Serial Number': X509.get_serial_number()})
    for digest in ('md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512'):
        details['{} Digest'.format(digest.upper())] = X509.digest(digest).decode('utf-8')
    return details


def record_certificate(driver, navigation, extracted_table):
    '''
    certificate of the page the browser ended on (else the first https hop), as the browser
    received it: DevTools hands out the DER chain of an origin it has connected to
    '''
    try:
        hops = [hop for hop in (navigation or {}).get('hops', []) if hop['url'].startswith('https://')]
        if not hops:
            return
        hop = hops[-1] if hops[-1]['security'] else hops[0]
        parts = urlparse(hop['url'])
        origin = 'https://' + parts.netloc
        chain = driver.execute_cdp_cmd('Network.getCertificate', {'origin': origin}).get('tableNames') or []
        if chain:
            extracted_table.insert({'Certificate': describe_certificate(b64decode(chain[0]))})
        elif hop['security']:
            details = hop['security']
            extracted_table.insert({'Certificate': {
                'Subjects': [{'Common Name': details.get('subjectName', '')}],
                'Issuer': [{'Common Name': details.get('issuer', '')}],
                'Valid From': details.get('validFrom'), 'Valid Until': details.get('validTo'),
                'Subject Alternative Names': details.get('sanList', []),
                'Protocol': details.get('protocol'), 'Cipher': details.get('cipher')}})
        else:
            return
        print("[SandBox] extracted certificate")
    except BaseException as error:
        print("[SandBox] get_cert failed: {}".format(str(error)[:200]))


def get_all_links(soup, extracted_table):
    try:
        seen = set()
        parsed_table = []
        for a_tag in soup.find_all("a", href=True):
            entry = (a_tag['href'], a_tag.text)
            if entry not in seen:
                seen.add(entry)
                parsed_table.append({"link": a_tag['href'], "text": a_tag.text})
        if len(parsed_table) > 0:
            extracted_table.insert({"extracted_links": parsed_table})
            print("[SandBox] extracted links")
    except BaseException:
        print("[SandBox] get_all_links failed")


def get_all_scripts(soup, extracted_table):
    try:
        seen = set()
        parsed_table = []
        for script in soup.find_all("script"):
            text = str(script)
            if text not in seen:
                seen.add(text)
                parsed_table.append({"script": text})
        if len(parsed_table) > 0:
            extracted_table.insert({"extracted_scripts": parsed_table})
            print("[SandBox] extracted scripts")
    except BaseException:
        print("[SandBox] get_all_scripts failed")


def make_ai_screenshot_jpeg(png_bytes, max_size=(1280, 800), quality=82):
    '''
    Create a compressed, downscaled JPEG specifically optimized for local AI vision models (Gemma)
    '''
    try:
        return preview_jpeg(png_bytes, max_size, quality)
    except Exception as e:
        print(f"[SandBox] make_ai_screenshot_jpeg failed: {e}", flush=True)
        return None


def take_normal_screen_shot(driver, screenshot_table, task_dir):
    '''
    get normal screenshot and generate lightweight JPEG for AI vision (Gemma)
    '''
    try:
        screenshot = driver.get_screenshot_as_png()
        entry = {'normal_image': save_image(task_dir, 'normal_image', screenshot)}
        ai_jpeg = make_ai_screenshot_jpeg(screenshot)
        if ai_jpeg:
            entry['ai_image_jpeg'] = save_image(task_dir, 'ai_image_jpeg', ai_jpeg)
        screenshot_table.insert(entry)
        print("[SandBox] Screenshot saved (including AI vision JPEG)")
    except BaseException:
        print("[SandBox] take_normal_screen_shot failed")


def extract_phishing_heuristics(driver, parsed, extracted_table):
    '''
    Extract high-signal security heuristics for AI triage (Gemma) and playbooks
    '''
    try:
        blocked = parsed.get('_blocked_redirect') if parsed.get('no_redirect') else None
        current_url = parsed.get('buffer', '') if blocked else (driver.current_url or parsed.get('buffer', ''))
        title = '' if blocked else (driver.title or '')
        
        dom_probe_js = """
        try {
            var forms = [];
            var formEls = document.querySelectorAll('form');
            for (var i = 0; i < formEls.length; i++) {
                var f = formEls[i];
                var action = f.getAttribute('action') || '';
                var method = (f.getAttribute('method') || 'GET').toUpperCase();
                forms.push({ action: action, method: method });
            }
            var pwds = document.querySelectorAll('input[type="password"]');
            var emails = document.querySelectorAll('input[type="email"], input[name*="email" i], input[name*="user" i], input[name*="login" i], input[name*="usr" i]');
            var ccs = document.querySelectorAll('input[name*="card" i], input[name*="cvv" i], input[name*="cvc" i], input[name*="exp" i]');
            var bodyText = (document.body ? (document.body.innerText || document.body.textContent || '') : '').slice(0, 3000);
            return {
                forms: forms,
                has_password: pwds.length > 0,
                password_count: pwds.length,
                has_credentials: (pwds.length > 0 || emails.length > 0),
                has_credit_card: ccs.length > 0,
                body_sample: bodyText
            };
        } catch(e) {
            return { forms: [], has_password: false, password_count: 0, has_credentials: false, has_credit_card: false, body_sample: '' };
        }
        """
        dom_data = driver.execute_script(dom_probe_js) or {}

        heuristics = assess(parsed.get('buffer', ''), current_url, title, dom_data)
        indicators = heuristics['threat_indicators']
        if blocked:
            indicators.append('http_redirect_not_followed')
        if parsed.get('_client_redirect'):
            indicators.append('client_redirect_not_followed')
        if blocked:
            heuristics['blocked_redirect'] = blocked
        if parsed.get('_client_redirect'):
            heuristics['client_redirect'] = parsed['_client_redirect']
        extracted_table.insert({'ai_heuristics': heuristics})
        print(f"[SandBox] Extracted AI heuristics (indicators: {indicators})", flush=True)
        return heuristics
    except Exception as e:
        print(f"[SandBox] extract_phishing_heuristics failed: {e}", flush=True)
        return {}


FULL_PAGE_MAX_HEIGHT = 16000


def capture_full_page_png(driver):
    '''
    the whole document, not just the viewport: WebDriver element screenshots are
    clipped to the visible window, so DevTools captures beyond the viewport instead
    '''
    try:
        metrics = driver.execute_cdp_cmd('Page.getLayoutMetrics', {})
        size = metrics.get('cssContentSize') or metrics['contentSize']
        width = max(1, int(ceil(size['width'])))
        height = max(1, min(int(ceil(size['height'])), FULL_PAGE_MAX_HEIGHT))
        shot = driver.execute_cdp_cmd('Page.captureScreenshot', {
            'format': 'png', 'captureBeyondViewport': True, 'fromSurface': True,
            'clip': {'x': 0, 'y': 0, 'width': width, 'height': height, 'scale': 1}})
        return b64decode(shot['data'])
    except Exception as error:
        print(f"[SandBox] full-page capture via DevTools failed ({error}), using the viewport", flush=True)
        return driver.find_element(By.TAG_NAME, 'html').screenshot_as_png


def got_document_response(performance_logs):
    '''
    did the site answer the page request at all? (any HTTP status counts as an answer)
    '''
    for event in performance_logs or []:
        try:
            message = loads(event['message'])['message']
            if message['method'] == 'Network.responseReceived' and message['params'].get('type') == 'Document':
                return True
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return False


def record_page_load(driver, extracted_table, performance_logs, loaded_anyway=False):
    '''
    did the page load? On a load timeout Chrome stays on data:, but on a network error it
    shows its own error page, which WebDriver may report under the target URL, so the
    URL alone is not enough: the site must also have answered the document request.
    '''
    try:
        url = driver.current_url or ''
    except Exception:
        url = ''
    left_start_page = bool(url) and not url.startswith(('data:', 'about:blank', 'chrome-error:'))
    # a redirect deliberately not followed is an answer from the site, not a failure
    loaded = loaded_anyway or (left_start_page and got_document_response(performance_logs))
    found = extracted_table.search(lambda row: 'reachability' in row)
    if found:
        record = dict(found[0]['reachability'], page_loaded=loaded)
        extracted_table.update({'reachability': record}, doc_ids=[found[0].doc_id])
    else:
        extracted_table.insert({'reachability': {'reachable': loaded, 'page_loaded': loaded}})
    if not loaded:
        print("[SandBox] page did not load in the browser (still on {})".format(url or 'its start page'))


def take_full_screen_shot(driver, screenshot_table, task_dir):
    '''
    capture full screenshot
    '''
    try:
        screenshot = capture_full_page_png(driver)
        screenshot_table.insert({'full_image': save_image(task_dir, 'full_image', screenshot)})
        print("[SandBox] Screenshot saved")
    except BaseException:
        print("[SandBox] take_full_screen_shot failed")


def find_key(key, data):
    '''
    recursive key checking
    '''
    for k, v in data.items():
        if k == key:
            return v
        elif isinstance(v, list):
            for i in v:
                if isinstance(i, dict):
                    result = find_key(key, i)
                    if result is not None:
                        return result
        elif isinstance(v, dict):
            result = find_key(key, v)
            if result is not None:
                return result


def parse_ouput(logs, table):
    try:
        rows = []
        for event in logs:
            try:
                message = loads(event['message'])['message']
                method = message['method']
                if method not in ('Network.responseReceived', 'Network.requestWillBeSent'):
                    continue
                rec = find_key('headers', message)
                # requestWillBeSent headers omit Host/:authority (only the ExtraInfo
                # event has them), so keep the request URL for make_network.
                url = message['params']['request'].get('url') if method == 'Network.requestWillBeSent' \
                    and isinstance(message.get('params', {}).get('request'), dict) else None
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            if rec or url:
                row = {'type': 'Received' if method == 'Network.responseReceived' else 'Sent', 'headers': rec or {}}
                if url:
                    row['url'] = url
                rows.append(row)
        if rows:
            table.insert_multiple(rows)
        print("[SandBox] parsed output")
    except BaseException:
        print("[SandBox] parse_ouput failed")


COOKIE_DISMISS_JS = r"""
try {
  // Common accept/reject wording across CMPs and languages.
  var WORDS = ['accept all','accept','agree','i agree','allow all','allow',
               'got it','ok','understand','continue','reject all','reject',
               'decline','deny','refuse','only necessary','necessary only',
               'accetta','accetto','rifiuta','consenti','ho capito',
               'akzeptieren','ablehnen','zustimmen','accepter','refuser',
               'aceptar','rechazar'];
  function txt(el){ return (el.innerText || el.textContent || '').trim().toLowerCase(); }
  var clicked = false;
  var candidates = document.querySelectorAll(
    'button, a, [role=button], input[type=button], input[type=submit]');
  for (var i = 0; i < candidates.length && !clicked; i++) {
    var el = candidates[i];
    if (el.offsetParent === null) continue;         // not visible
    var t = txt(el);
    if (!t || t.length > 40) continue;
    for (var j = 0; j < WORDS.length; j++) {
      if (t === WORDS[j] || t.indexOf(WORDS[j]) === 0) { try { el.click(); clicked = true; } catch(e){} break; }
    }
  }
  // Hide known consent containers and any leftover fixed/sticky overlays.
  var SEL = ['#onetrust-consent-sdk','#onetrust-banner-sdk','.ot-sdk-container',
             '#CybotCookiebotDialog','#cookiebanner','.cookie-banner','.cookie-consent',
             '[id*="cookie"]','[class*="cookie"]','[id*="consent"]','[class*="consent"]',
             '.qc-cmp2-container','#usercentrics-root','[aria-label*="cookie" i]',
             '[aria-label*="consent" i]'];
  SEL.forEach(function(s){
    document.querySelectorAll(s).forEach(function(el){
      var r = el.getBoundingClientRect();
      var pos = getComputedStyle(el).position;
      if ((pos === 'fixed' || pos === 'sticky' || pos === 'absolute') && r.height > 0) {
        el.style.setProperty('display','none','important');
      }
    });
  });
  // Restore scrolling that banners often lock.
  document.documentElement.style.setProperty('overflow','auto','important');
  document.body.style.setProperty('overflow','auto','important');
} catch (e) {}
"""


def dismiss_cookie_banners(driver, settle=0.6):
    '''
    click common cookie-consent accept/reject buttons and hide leftover
    banners so they do not appear in the captured screenshot.

    The hide step is synchronous, so a single pass already clears banners.
    The optional second pass (after `settle`) only catches banners that
    animate in after the accept click. Interactive mode passes settle=0 so
    this never delays the control-socket startup the worker is waiting on.
    '''
    try:
        driver.execute_script(COOKIE_DISMISS_JS)
        if settle:
            sleep(settle)
            driver.execute_script(COOKIE_DISMISS_JS)
        print("[SandBox] Cookie banners dismissed")
    except BaseException:
        print("[SandBox] dismiss_cookie_banners failed")


SCREEN = (1280, 720)


def drain_log(driver, events):
    '''
    append the DevTools events collected since the last call (reading the log empties it)
    '''
    try:
        events.extend(driver.get_log('performance'))
    except Exception:
        pass
    return events


def browser_profile(parsed):
    '''
    the identity to present (see profiles.py), computed before the browser starts: the
    engine version comes from the binary
    '''
    from subprocess import run
    try:
        version = run(['/usr/bin/google-chrome', '--version'], capture_output=True, text=True,
                      timeout=10).stdout.split()[1]
    except Exception:
        version = '0'
    parsed['_browser_version'] = version
    locale = parsed.get('browser_locale') or {}
    return resolve_profile(parsed.get('useragent'), version, None, locale.get('language') or 'en-US')


def apply_profile(driver, parsed, profile):
    '''
    give the page the profile's User Agent, Client Hints and navigator.platform, and return
    the main frame id (of the blank start page, which the navigation then reuses)
    '''
    frame_id = None
    try:
        driver.get('about:blank')
        frame_id = driver.execute_cdp_cmd('Page.getFrameTree', {})['frameTree']['frame']['id']
        if profile['user_agent_override']:
            driver.execute_cdp_cmd('Emulation.setUserAgentOverride', profile['user_agent_override'])
            if profile['script']:
                driver.execute_cdp_cmd('Page.addScriptToEvaluateOnNewDocument', {'source': profile['script']})
            print("[SandBox] Browser profile: {}".format(parsed.get('useragent')), flush=True)
    except Exception as error:
        print("[SandBox] browser profile not applied: {}".format(error), flush=True)
    return frame_id


def navigate(driver, parsed, guard, frame_id, events):
    '''
    open the target in the browser, falling back from an assumed https:// to http:// when
    the site does not answer over TLS (never on a timeout: "slow" is not "no https")
    '''
    try:
        driver.get(parsed["buffer"])
    except BaseException:
        pass
    navigation = main_document(drain_log(driver, events), frame_id)
    if not answered(navigation) and not (guard is not None and guard.blocked) \
            and parsed.get('scheme_fallback') and parsed['buffer'].startswith('https://') \
            and describe_net_error(navigation and navigation.get('error'))[0] != 'timeout':
        fallback = 'http://' + parsed['buffer'][len('https://'):]
        print("[SandBox] https failed ({}), falling back to http".format(navigation and navigation.get('error')))
        if guard is not None:
            guard.restart_navigation()
        try:
            driver.get(fallback)
        except BaseException:
            pass
        retry = drain_log(driver, [])
        events.extend(retry)
        navigation = main_document(retry, frame_id)
        parsed['buffer'] = fallback
    return navigation


def chrome_driver(parsed, analyzer_db):
    '''
    init webdriver and submit parsed options
    '''
    DISPLAY.start()
    vnc_processes = []
    vnc_token = None
    ffmpeg_proc = None
    video_file = os.path.join(parsed['locations']['box_output'], parsed['task'], "session.mp4")
    task_dir = os.path.dirname(video_file)

    if parsed.get('interactive'):
        disp = getattr(DISPLAY, 'new_display_var', None) or os.environ.get("DISPLAY", ":0")
        os.environ["DISPLAY"] = disp
        print(f"[SandBox] Starting X11 desktop environment on {disp} for live 30 FPS interactive session", flush=True)
        try:
            ob_proc = Popen(["openbox"], stdout=DEVNULL, stderr=DEVNULL)
            vnc_processes.append(ob_proc)
        except Exception as e:
            print(f"[SandBox] Warning starting openbox: {e}", flush=True)
        try:
            vnc_proc = Popen([
                "x11vnc",
                "-display", disp,
                "-rfbport", "5900",
                "-shared",
                "-forever",
                "-nopw",
                "-localhost",
                "-wait", "33",
                "-defer", "20",
                "-repeat",
                "-cursor", "arrow"
            ], stdout=DEVNULL, stderr=DEVNULL)
            vnc_processes.append(vnc_proc)
        except Exception as e:
            print(f"[SandBox] Warning starting x11vnc: {e}", flush=True)
        try:
            from secrets import token_urlsafe
            vnc_token = token_urlsafe(32)
            token_dir = os.path.join(parsed['locations']['box_output'], parsed['task'])
            os.makedirs(token_dir, exist_ok=True)
            token_path = os.path.join(token_dir, 'vnc.tokens')
            with open(token_path, 'w') as token_file:
                token_file.write(f'{vnc_token}: localhost:5900\n')
            os.chmod(token_path, 0o600)
            ws_proc = Popen([
                "websockify",
                "--token-plugin", "TokenFile",
                "--token-source", token_path,
                "--web", "/usr/share/novnc",
                "6080"
            ], stdout=DEVNULL, stderr=DEVNULL)
            vnc_processes.append(ws_proc)
        except Exception as e:
            print(f"[SandBox] Warning starting websockify: {e}", flush=True)

        if parsed.get('record_vnc'):
            try:
                task_dir = os.path.join(parsed['locations']['box_output'], parsed['task'])
                os.makedirs(task_dir, exist_ok=True)
                print(f"[SandBox] Starting ffmpeg recording of {disp} to {video_file}", flush=True)
                ffmpeg_proc = Popen([
                    "ffmpeg", "-y",
                    "-video_size", "1280x720",
                    "-framerate", "15",
                    "-f", "x11grab",
                    "-i", f"{disp}.0",
                    "-c:v", "libx264",
                    "-preset", "ultrafast",
                    "-crf", "28",
                    "-pix_fmt", "yuv420p",
                    "-movflags", "+frag_keyframe+empty_moov+default_base_moof",
                    video_file
                ], stdin=PIPE, stdout=DEVNULL, stderr=DEVNULL)
            except Exception as e:
                print(f"[SandBox] Warning starting ffmpeg: {e}", flush=True)

        # Write initial session metadata for the web interface
        try:
            task_dir = os.path.join(parsed['locations']['box_output'], parsed['task'])
            os.makedirs(task_dir, exist_ok=True)
            session_meta_path = os.path.join(task_dir, "vnc_session.json")
            with open(session_meta_path, "w") as smf:
                smf.write(dumps({
                    "task": parsed['task'],
                    "vnc_port": parsed.get('vnc_port'),
                    "vnc_token": vnc_token,
                    "status": "active",
                    "record_vnc": bool(parsed.get('record_vnc')),
                    "has_video": False
                }))
        except Exception as e:
            print(f"[SandBox] Warning writing vnc_session.json: {e}", flush=True)

    analyzer_table = analyzer_db.table('analyzer_table')
    extracted_table = analyzer_db.table('extracted_table')
    screenshot_table = analyzer_db.table('screenshot_table')
    network_table = analyzer_db.table('network_table')
    get_dns(parsed, extracted_table)
    profile = browser_profile(parsed)
    locale = parsed.get('browser_locale') or {}
    language = locale.get('language') or 'en-US'
    # the browser's clock and languages match where its traffic leaves (its own environment:
    # the sandbox's timestamps stay as they are)
    browser_env = dict(os.environ, TZ=locale.get('timezone') or 'UTC', LANGUAGE=language.replace('-', '_'))
    chrome_options = ChromeOptions()
    # Return control at DOMContentLoaded rather than waiting for every image,
    # font and tracker to finish — big speedup on heavy pages, screenshot still
    # captures the rendered document.
    chrome_options.page_load_strategy = 'eager'
    # A real (not headless) browser on the virtual 1280x720 display, in every mode: the
    # window fills the screen, as a maximised browser does, and headless traces are gone.
    for argument in ('--window-size={},{}'.format(*SCREEN), '--window-position=0,0', '--start-maximized',
                     '--disable-dev-shm-usage', '--no-first-run', '--no-default-browser-check',
                     '--lang=' + language,
                     # the "unsupported command-line flag: --no-sandbox" bar would cover the page
                     '--test-type',
                     # no GPU on the virtual display: software WebGL, as headless had (a browser
                     # without WebGL at all is a bot signal of its own)
                     '--use-angle=swiftshader', '--enable-unsafe-swiftshader'):
        chrome_options.add_argument(argument)
    chrome_options.add_argument('--no-sandbox')
    override = profile['user_agent_override']
    if override:
        # also covers workers; the page itself gets the full override (Client Hints) below
        chrome_options.add_argument('--user-agent={}'.format(override['userAgent']))
    if parsed.get('use_proxy') and parsed.get('proxy'):
        chrome_options.add_argument('--proxy-server=%s' % parsed['proxy'])
    # Always deny permission prompts (notifications, geolocation, camera/mic) so
    # they never steal focus or appear in the captured screenshot. 2 == block.
    chrome_options.add_argument('--deny-permission-prompts')
    # Anti-bot detection / stealth: hide navigator.webdriver
    chrome_options.add_argument('--disable-blink-features=AutomationControlled')
    chrome_options.add_experimental_option('excludeSwitches', ['enable-automation'])
    chrome_options.add_experimental_option('useAutomationExtension', False)
    chrome_options.add_experimental_option('prefs', {
        'profile.default_content_setting_values.notifications': 2,
        'profile.default_content_setting_values.geolocation': 2,
        'profile.default_content_setting_values.media_stream_mic': 2,
        'profile.default_content_setting_values.media_stream_camera': 2,
        'intl.accept_languages': profile['accept_language'],
    })
    chrome_options.binary_location = "/usr/bin/google-chrome"
    chrome_options.set_capability("goog:loggingPrefs", {"performance": "ALL"})
    service = Service(executable_path=patch_chromedriver(), env=browser_env)
    chromebrowser = webdriver.Chrome(options=chrome_options, service=service)
    chromebrowser.set_window_size(*SCREEN)
    frame_id = apply_profile(chromebrowser, parsed, profile)
    # Bind the interactive control socket BEFORE the (potentially long) page
    # analysis so the file exists immediately. The backend only waits for the
    # socket to appear within analyzer_timeout; binding late (after page load +
    # screenshots) risked that wait expiring, which killed the container and
    # left a stale socket the frontend could not connect to (Errno 111).
    # A bound+listening socket queues any early connect in its backlog until
    # the accept loop starts at the end of this function.
    interactive_server = None
    if parsed.get('interactive'):
        interactive_server = create_interactive_socket(parsed)
    # Bound how long a navigation may block. Without this, get() uses Chrome's
    # 300s default and a slow target (especially over Tor) stalls the whole
    # analysis past the worker/celery time limits. On timeout get() raises and
    # we simply screenshot whatever loaded. page_load_strategy='eager' returns
    # at DOMContentLoaded instead of waiting for every sub-resource/tracker.
    try:
        chromebrowser.set_page_load_timeout(int(parsed["url_timeout"]))
    except BaseException:
        pass
    guard = None
    if parsed.get("no_redirect"):
        chromebrowser.implicitly_wait(0.1)
        try:
            guard = RedirectGuard(chromebrowser, frame_id).start()
        except Exception as error:
            print("[SandBox] no-redirect could not be enforced: {}".format(error), flush=True)
            parsed['_no_redirect_unenforced'] = True
    else:
        chromebrowser.implicitly_wait(int(parsed["url_timeout"]))
    performance_logs = []
    navigation = navigate(chromebrowser, parsed, guard, frame_id, performance_logs)
    blocked = guard is not None and guard.blocked is not None
    if answered(navigation) and not blocked:
        simulate_presence(chromebrowser, *SCREEN)
    if parsed.get('block_cookies'):
        dismiss_cookie_banners(chromebrowser, settle=0 if parsed.get('interactive') else 0.6)
    drain_log(chromebrowser, performance_logs)
    record_navigation(parsed, extracted_table, navigation, guard)
    record_certificate(chromebrowser, navigation, extracted_table)
    record_page_load(chromebrowser, extracted_table, performance_logs, loaded_anyway=blocked)
    # one DOM snapshot and one parse serve both extractions
    try:
        soup = BeautifulSoup(chromebrowser.page_source, 'html.parser')
    except BaseException:
        soup = BeautifulSoup('', 'html.parser')
    get_all_links(soup, extracted_table)
    get_all_scripts(soup, extracted_table)
    extract_phishing_heuristics(chromebrowser, parsed, extracted_table)
    should_take_normal = parsed.get('take_screenshot', False) or (parsed.get('take_screenshot') is None and parsed.get('take_full_screenshot'))
    should_take_full = parsed.get('take_full_screenshot', False)
    if should_take_full:
        take_full_screen_shot(chromebrowser, screenshot_table, task_dir)
    if should_take_normal:
        take_normal_screen_shot(chromebrowser, screenshot_table, task_dir)
    parse_ouput(performance_logs, analyzer_table)
    make_network(analyzer_table, network_table, task_dir)
    if parsed.get('interactive') and interactive_server is not None:
        # Signal the backend that the initial analysis (screenshots, cert,
        # network graph, …) is fully written to the shared output, so it can
        # build a COMPLETE report before we hand off to the interactive loop.
        # The control socket is bound early (for connection reliability), so it
        # cannot double as the "analysis done" signal any more.
        if guard is not None:
            guard.stop()  # the analyst navigates freely in the live session
            guard = None
        signal_analysis_done(parsed)
        serve_interactive(interactive_server, chromebrowser, parsed, analyzer_db)
    if guard is not None:
        guard.stop()
    chromebrowser.quit()

    if ffmpeg_proc is not None:
        try:
            print("[SandBox] Finalizing video recording...", flush=True)
            try:
                ffmpeg_proc.communicate(input=b'q', timeout=4)
            except Exception:
                ffmpeg_proc.send_signal(signal.SIGINT)
                ffmpeg_proc.wait(timeout=3)
        except Exception as e:
            print(f"[SandBox] Warning stopping ffmpeg: {e}", flush=True)
            try:
                ffmpeg_proc.kill()
            except Exception:
                pass

    if parsed.get('interactive'):
        try:
            task_dir = os.path.join(parsed['locations']['box_output'], parsed['task'])
            session_meta_path = os.path.join(task_dir, "vnc_session.json")
            has_vid = os.path.exists(video_file) and os.path.getsize(video_file) > 1000
            with open(session_meta_path, "w") as smf:
                smf.write(dumps({
                    "task": parsed['task'],
                    "vnc_port": parsed.get('vnc_port'),
                    "status": "ended",
                    "record_vnc": bool(parsed.get('record_vnc')),
                    "has_video": has_vid
                }))
        except Exception as e:
            print(f"[SandBox] Warning updating vnc_session.json: {e}", flush=True)

    for p in vnc_processes:
        try:
            p.terminate()
            p.wait(timeout=2)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    DISPLAY.stop()
    print("[SandBox] main logic done")


def signal_analysis_done(parsed):
    '''
    write a marker file once the initial analysis output is saved, so the
    backend knows it is safe to build the report even though the interactive
    container stays alive afterwards
    '''
    import os
    try:
        marker = os.path.join(parsed['locations']['box_output'], parsed['task'], "analysis.done")
        with open(marker, 'w') as fh:
            fh.write("done")
        print("[SandBox] Analysis-complete marker written", flush=True)
    except Exception as e:
        print(f"[SandBox] signal_analysis_done failed: {e}", flush=True)


def create_interactive_socket(parsed):
    '''
    create, bind and listen the interactive control socket early so the file
    exists before the page analysis runs. Returns the listening server socket,
    or None on failure. Connections that arrive before serve_interactive() runs
    queue in the listen backlog and are handled once accept() is called.
    '''
    import socket
    import os

    try:
        task_id = parsed['task']
        socket_dir = os.path.join(parsed['locations']['box_output'], task_id)
        if not os.path.exists(socket_dir):
            os.makedirs(socket_dir, exist_ok=True)
        socket_path = os.path.join(socket_dir, "control.sock")

        if os.path.exists(socket_path):
            try:
                os.remove(socket_path)
            except Exception:
                pass

        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(socket_path)
        server.listen(8)
        print(f"[SandBox] Interactive Unix socket bound at {socket_path}", flush=True)
        return server
    except Exception as e:
        print(f"[SandBox] create_interactive_socket failed: {e}", flush=True)
        return None


def serve_interactive(server, driver, parsed, analyzer_db):
    import socket
    import os
    import json
    import time
    from base64 import b64encode

    socket_path = os.path.join(parsed['locations']['box_output'], parsed['task'], "control.sock")
    # idle timeout for the interactive session, chosen by the user (default 5 min)
    idle_timeout = float(parsed.get('interactive_timeout', 300) or 300)
    # absolute lifetime: activity on the socket keeps a session from idling out, never alive
    # beyond this (it bounds what one user can hold, whatever they send)
    lifetime = float(parsed.get('interactive_max_lifetime', 1800) or 1800)
    hard_deadline = time.time() + max(lifetime, 60.0)
    server.settimeout(idle_timeout)

    print(f"[SandBox] Interactive Unix socket server accepting connections (idle timeout {int(idle_timeout)}s)", flush=True)
    screenshot_table = analyzer_db.table('screenshot_table')
    last_interaction_time = time.time()

    while True:
        try:
            if time.time() - last_interaction_time > idle_timeout:
                print("[SandBox] Interactive session timed out.", flush=True)
                break
            if time.time() >= hard_deadline:
                print("[SandBox] Interactive session reached its maximum lifetime.", flush=True)
                break

            server.settimeout(max(1.0, min(idle_timeout - (time.time() - last_interaction_time),
                                           hard_deadline - time.time())))
            try:
                conn, addr = server.accept()
            except socket.timeout:
                continue
                
            conn.settimeout(10.0)
            try:
                data = conn.recv(4096)
            except OSError:
                data = b''
            if not data:
                conn.close()
                continue

            try:
                req = json.loads(data.decode('utf-8'))
                if not isinstance(req, dict):
                    raise ValueError('Expected a JSON object')
                action = req.get('action')
                if action not in ('click', 'scroll', 'close', 'screenshot'):
                    raise ValueError('Unknown action')
                print(f"[SandBox] Received action: {action}", flush=True)
                
                if action == 'click':
                    x = int(req.get('x', 0))
                    y = int(req.get('y', 0))
                    is_full = req.get('is_full', False)
                    
                    if is_full:
                        scroll_y = max(0, y - 300)
                        driver.execute_script("window.scrollTo(0, arguments[0]);", scroll_y)
                        time.sleep(0.2)
                        actual_y = y - driver.execute_script("return window.pageYOffset;")
                        actual_x = x
                    else:
                        actual_x = x
                        actual_y = y
                        
                    viewport = driver.execute_script(
                        "return [window.innerWidth, window.innerHeight];")
                    actual_x = max(0, min(actual_x, viewport[0] - 1))
                    actual_y = max(0, min(actual_y, viewport[1] - 1))

                    print(f"[SandBox] Dispatching mouse click at ({actual_x}, {actual_y})", flush=True)
                    try:
                        driver.execute_cdp_cmd("Input.dispatchMouseEvent", {
                            "type": "mouseMoved",
                            "x": actual_x, "y": actual_y})
                        time.sleep(0.1)
                        driver.execute_cdp_cmd("Input.dispatchMouseEvent", {
                            "type": "mousePressed",
                            "x": actual_x, "y": actual_y,
                            "button": "left", "clickCount": 1})
                        driver.execute_cdp_cmd("Input.dispatchMouseEvent", {
                            "type": "mouseReleased",
                            "x": actual_x, "y": actual_y,
                            "button": "left", "clickCount": 1})
                    except Exception as e:
                        print(f"[SandBox] CDP click failed: {e}", flush=True)
                    time.sleep(1.0)
                    
                elif action == 'scroll':
                    amount = int(req.get('amount', 0))
                    driver.execute_script("window.scrollBy(0, arguments[0]);", amount)
                    time.sleep(0.2)
                    
                elif action == 'close':
                    print("[SandBox] Close requested. Capturing final state & shutting down interactive server.", flush=True)
                    try:
                        screenshot = driver.get_screenshot_as_png()
                        screenshot_table.truncate()
                        screenshot_table.insert({'normal_image': save_image(os.path.dirname(socket_path), 'normal_image', screenshot)})
                        img_base64 = b64encode(screenshot).decode('utf-8')
                        conn.sendall(json.dumps({"status": "ok", "message": "closed", "screenshot": img_base64}).encode('utf-8'))
                    except Exception as se:
                        conn.sendall(json.dumps({"status": "ok", "message": "closed"}).encode('utf-8'))
                    conn.close()
                    break
                    
                last_interaction_time = time.time()
                if action != 'screenshot' and not req.get('screenshot'):
                    # clicks and scrolls are seen live over VNC: no PNG round trip per action
                    conn.sendall(json.dumps({"status": "ok"}).encode('utf-8'))
                    continue

                screenshot = driver.get_screenshot_as_png()
                screenshot_table.truncate()

                take_full = parsed.get('take_full_screenshot', False)
                full_img_base64 = None
                
                if take_full:
                    try:
                        full_screenshot = capture_full_page_png(driver)
                        screenshot_table.insert({
                            'normal_image': save_image(os.path.dirname(socket_path), 'normal_image', screenshot),
                            'full_image': save_image(os.path.dirname(socket_path), 'full_image', full_screenshot)
                        })
                        full_img_base64 = b64encode(full_screenshot).decode('utf-8')
                    except Exception as fe:
                        print(f"[SandBox] Interactive full screenshot failed: {fe}", flush=True)
                        screenshot_table.insert({'normal_image': save_image(os.path.dirname(socket_path), 'normal_image', screenshot)})
                else:
                    screenshot_table.insert({'normal_image': save_image(os.path.dirname(socket_path), 'normal_image', screenshot)})
                
                img_base64 = b64encode(screenshot).decode('utf-8')
                response = {
                    "status": "ok",
                    "screenshot": img_base64
                }
                if full_img_base64:
                    response["full_screenshot"] = full_img_base64
                    
                conn.sendall(json.dumps(response).encode('utf-8'))
                
            except Exception as ex:
                print(f"[SandBox] Error processing request: {ex}", flush=True)
                try:
                    conn.sendall(json.dumps({"status": "error", "message": str(ex)}).encode('utf-8'))
                except:
                    pass
            finally:
                conn.close()
                
        except Exception as e:
            print(f"[SandBox] Socket server exception: {e}", flush=True)
            break
            
    server.close()
    if os.path.exists(socket_path):
        try:
            os.remove(socket_path)
        except Exception:
            pass
    print("[SandBox] Interactive socket server stopped.", flush=True)
