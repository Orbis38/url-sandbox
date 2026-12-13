#!/bin/sh
# Healthy once Tor has fully bootstrapped. Talks to the loopback ControlPort with the
# authentication cookie, so no control password exists anywhere.
cookie=$(od -An -tx1 /var/lib/tor/control_auth_cookie 2>/dev/null | tr -d ' \n')
[ -n "$cookie" ] || exit 1
printf 'AUTHENTICATE %s\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n' "$cookie" \
    | nc -w 3 127.0.0.1 9051 | grep -q 'PROGRESS=100'
