"""'No redirect' enforced inside the browser, with the DevTools Fetch domain.

A second DevTools connection to the page pauses main-frame document requests:
  * the target's own answer: a 3xx is not followed. Its status, Location and headers are
    kept, and the browser gets a static notice page instead, so the Location is never
    requested;
  * any later main-frame navigation (meta refresh, location.href, a form submitted by a
    script, at load time or later) is answered "204 No Content", which browsers treat as
    "stay on the current page": the target page remains, the new URL is never contacted.
Subframes and subresources are not touched. Every paused request is answered, even on
errors, so the page can never hang on the guard.
"""
import json
from base64 import b64encode
from threading import Thread, Event, Lock
from urllib.parse import urljoin
from urllib.request import urlopen

import websocket

from navigation import REDIRECT_STATUSES, notice_page


def page_websocket(driver):
    '''
    DevTools WebSocket URL of the page WebDriver controls
    '''
    address = driver.capabilities['goog:chromeOptions']['debuggerAddress']
    with urlopen('http://{}/json'.format(address), timeout=5) as answer:
        targets = json.loads(answer.read().decode('utf-8'))
    pages = [t for t in targets if t.get('type') == 'page' and t.get('webSocketDebuggerUrl')]
    if not pages:
        raise RuntimeError('No DevTools page target')
    return pages[0]['webSocketDebuggerUrl']


class RedirectGuard(Thread):
    def __init__(self, driver, frame_id):
        super().__init__(daemon=True, name='redirect-guard')
        # no Origin header: DevTools accepts such clients without --remote-allow-origins
        self.socket = websocket.create_connection(page_websocket(driver), timeout=5, suppress_origin=True)
        self.socket.settimeout(0.5)
        self.frame_id = frame_id
        self.lock = Lock()
        self.stopping = Event()
        self.ready = Event()
        self.next_id = 0
        self.navigated = False   # the target's own navigation has been seen
        self.blocked = None      # {'status', 'location', 'headers'} of a redirect not followed
        self.client_redirects = []

    # -- DevTools plumbing -------------------------------------------------------------
    def send(self, method, params=None):
        with self.lock:
            self.next_id += 1
            self.socket.send(json.dumps({'id': self.next_id, 'method': method, 'params': params or {}}))
            return self.next_id

    def start(self):
        super().start()
        self.send('Fetch.enable', {'patterns': [
            {'urlPattern': '*', 'resourceType': 'Document', 'requestStage': 'Request'},
            {'urlPattern': '*', 'resourceType': 'Document', 'requestStage': 'Response'}]})
        if not self.ready.wait(5):
            raise RuntimeError('DevTools did not confirm request interception')
        return self

    def run(self):
        while not self.stopping.is_set():
            try:
                message = json.loads(self.socket.recv())
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                break
            if message.get('id') == 1:
                self.ready.set()
            elif message.get('method') == 'Fetch.requestPaused':
                params = message.get('params') or {}
                try:
                    self.paused(params)
                except Exception as error:
                    print('[SandBox] redirect guard: {}'.format(error), flush=True)
                    self.answer('Fetch.continueRequest', params)

    def answer(self, method, params, **extra):
        try:
            self.send(method, dict({'requestId': params['requestId']}, **extra))
        except Exception:
            pass

    # -- policy ------------------------------------------------------------------------
    def paused(self, params):
        main_frame = params.get('frameId') == self.frame_id
        at_response = 'responseStatusCode' in params or 'responseErrorReason' in params
        url = (params.get('request') or {}).get('url', '')
        if not main_frame:
            return self.answer('Fetch.continueRequest', params)
        if not at_response:
            if not self.navigated:
                return self.answer('Fetch.continueRequest', params)
            # a navigation away from the target: keep the page, never contact the URL
            self.client_redirects.append(url)
            print('[SandBox] no-redirect: navigation to {} not followed'.format(url[:200]), flush=True)
            return self.answer('Fetch.fulfillRequest', params, responseCode=204, responseHeaders=[])
        self.navigated = True
        status = params.get('responseStatusCode')
        headers = {h.get('name', ''): h.get('value', '') for h in params.get('responseHeaders') or []}
        location = next((v for k, v in headers.items() if k.lower() == 'location'), '')
        if status in REDIRECT_STATUSES and location and self.blocked is None:
            self.blocked = {'status': status, 'location': urljoin(url, location), 'headers': headers}
            print('[SandBox] no-redirect: HTTP {} to {} not followed'.format(status, self.blocked['location'][:200]),
                  flush=True)
            body = notice_page(status, self.blocked['location']).encode('utf-8')
            return self.answer('Fetch.fulfillRequest', params, responseCode=200,
                               responseHeaders=[{'name': 'Content-Type', 'value': 'text/html; charset=utf-8'}],
                               body=b64encode(body).decode('ascii'))
        return self.answer('Fetch.continueRequest', params)

    def restart_navigation(self):
        '''
        the next main-frame navigation is the target again (http fallback after https failed)
        '''
        self.navigated = False

    def stop(self):
        try:
            self.send('Fetch.disable')
        except Exception:
            pass
        self.stopping.set()
        self.join(timeout=2)
        try:
            self.socket.close()
        except Exception:
            pass
