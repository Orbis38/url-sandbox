'''
    __G__ = "(G)bd249ce4"
    box -> run
'''

from sys import argv
from binascii import unhexlify
from json import loads as jloads
from tinydb import TinyDB
from qbsandbox import chrome_driver
from qbsniffer import QSniffer
from socket import gethostbyname
import os
import pwd
from os import path, makedirs
from urllib.parse import quote

SANDBOX_USER = 'sandbox'


def drop_privileges(task_dir, analyzer_path):
    '''
    everything after the (optional) root packet sniffer runs as an unprivileged user:
    Chromium, which renders hostile pages with --no-sandbox, Xvfb, x11vnc, ffmpeg. Only the
    task folder and the analyzer database are handed over; the sniffer keeps its own file.
    '''
    if os.geteuid() != 0:
        return
    try:
        account = pwd.getpwnam(SANDBOX_USER)
    except KeyError:
        print("[SandBox] Warning: no unprivileged user in this image, staying root", flush=True)
        return
    for target in (task_dir, analyzer_path):
        os.chown(target, account.pw_uid, account.pw_gid)
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    os.environ.update(HOME=account.pw_dir, USER=SANDBOX_USER, LOGNAME=SANDBOX_USER)
    print("[SandBox] Running as unprivileged user '{}'".format(SANDBOX_USER), flush=True)


def tor_endpoints(task, proxy_host="proxy"):
    '''
    SOCKS endpoints of the Tor gateway. The gateway isolates streams per client address
    (IsolateClientAddr, Tor's default) and, for Requests, per SOCKS credentials
    (IsolateSOCKSAuth): each analysis gets circuits of its own without touching Tor's
    ControlPort, which is no longer reachable from sandboxes.
    '''
    try:
        proxy_ip = gethostbyname(proxy_host)
    except Exception:
        proxy_ip = proxy_host
    return (f'socks5://{proxy_ip}:9050',
            f'socks5h://{quote(task, safe="")}:x@{proxy_ip}:9050')


if len(argv) == 2:
    print("[SandBox] Parsing arguments")
    parsed = jloads(unhexlify(argv[1]).decode())
    task_dir = path.join(parsed['locations']['box_output'], parsed['task'])
    makedirs(task_dir, exist_ok=True)
    analyzer_path = path.join(task_dir, parsed['task'] + parsed['locations']['analyzer_logs'])
    analyzer_logs = TinyDB(analyzer_path)

    if parsed.get('use_proxy'):
        print("[SandBox] Using Tor proxy gateway")
        parsed['proxy'], parsed['requests_proxy'] = tor_endpoints(parsed['task'])
    else:
        print("[SandBox] Direct internet connection (no proxy)")
        parsed['proxy'] = ''
        parsed['requests_proxy'] = ''

    if parsed['sniffer_on']:
        print("[SandBox] Running Sniffer")
        sniffer_logs = TinyDB(path.join(task_dir, parsed['task'] + parsed['locations']['sniffer_logs']))
        x = QSniffer(parsed, '', 'eth0', sniffer_logs)
        x.run_sniffer(process=True)
    drop_privileges(task_dir, analyzer_path)
    print("[SandBox] Testing with chrome webdriver")
    chrome_driver(parsed, analyzer_logs)
    print("[SandBox] Stopping Sniffer")
    if parsed['sniffer_on']:
        x.kill_sniffer(process=True)
    print("[SandBox] Done!!")
