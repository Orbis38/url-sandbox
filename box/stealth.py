"""Make the automated browser look less automated.

* ChromeDriver injects helper objects named cdc_<fixed key>_Array, _Promise, ... into every
  page: one line of JavaScript finds them. The key is replaced, in a private copy of the
  driver, by a random one of the same length (different in every analysis).
* A real visitor moves the mouse, scrolls and takes a moment; a script loads and leaves.
"""
import os
import random
import secrets
import string
import time

CDC_KEY = b'cdc_adoQpoasnfa76pfcZLmcfl_'


def patch_chromedriver(source='/usr/bin/chromedriver', folder=None):
    '''
    path of a private ChromeDriver copy without the well-known cdc_ key, or source itself
    when the key is not in this build (nothing to hide) or the copy cannot be made
    '''
    try:
        with open(os.path.realpath(source), 'rb') as original:
            binary = original.read()
    except OSError as error:
        print('[SandBox] chromedriver not readable ({}), using it as is'.format(error), flush=True)
        return source
    if CDC_KEY not in binary:
        print('[SandBox] chromedriver has no known automation key', flush=True)
        return source
    letters = string.ascii_letters
    key = ''.join(secrets.choice(string.ascii_lowercase) for _ in range(3)) + '_' + \
        ''.join(secrets.choice(letters) for _ in range(len(CDC_KEY) - 5)) + '_'
    folder = folder or os.environ.get('HOME') or '/tmp'
    target = os.path.join(folder, '.chromedriver-' + secrets.token_hex(4))
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(descriptor, 'wb') as patched:
            patched.write(binary.replace(CDC_KEY, key.encode('ascii')))
    except OSError as error:
        print('[SandBox] chromedriver copy failed ({}), using it as is'.format(error), flush=True)
        return source
    return target


def _move(driver, start, end, steps):
    for i in range(1, steps + 1):
        t = i / steps
        # ease in/out with a slight curve, like a hand
        eased = t * t * (3 - 2 * t)
        x = start[0] + (end[0] - start[0]) * eased + random.uniform(-2, 2)
        y = start[1] + (end[1] - start[1]) * eased + random.uniform(-2, 2) + 12 * (t - t * t)
        driver.execute_cdp_cmd('Input.dispatchMouseEvent', {'type': 'mouseMoved', 'x': max(0, x), 'y': max(0, y)})
        time.sleep(random.uniform(0.012, 0.03))


def simulate_presence(driver, width=1280, height=600):
    '''
    a couple of seconds of human-looking activity: pause, mouse movements, a scroll down and
    back. DevTools input events are trusted events for the page (isTrusted is true). The page
    ends scrolled to the top, as before, for the screenshot.
    '''
    try:
        time.sleep(random.uniform(0.6, 1.1))
        position = (random.uniform(0.3, 0.7) * width, random.uniform(0.2, 0.5) * height)
        _move(driver, (width / 2, height - 20), position, random.randint(12, 20))
        for _ in range(2):
            target = (random.uniform(0.15, 0.85) * width, random.uniform(0.15, 0.8) * height)
            _move(driver, position, target, random.randint(10, 18))
            position = target
            time.sleep(random.uniform(0.15, 0.4))
        for delta in (random.randint(240, 420), None):
            amount = delta if delta is not None else -9999
            driver.execute_cdp_cmd('Input.dispatchMouseEvent', {
                'type': 'mouseWheel', 'x': position[0], 'y': position[1], 'deltaX': 0, 'deltaY': amount})
            time.sleep(random.uniform(0.35, 0.6))
        driver.execute_script('window.scrollTo(0, 0);')
    except Exception as error:
        print('[SandBox] presence simulation skipped: {}'.format(error), flush=True)
