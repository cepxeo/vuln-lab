#!/usr/bin/env python3
"""Prove the optional sign-in modes of the labs (auth/README.md).

    LAB_AUTH=totp,sso python3 auth/verify.py 127.0.0.1

For the modes named in LAB_AUTH (the value the labs were started with; default
local) it signs in every documented way and reads a page behind the login, and
checks that what must be refused is refused. With "local" it checks that the
labs behave as they did before the modes existed. Ports come from the
environment like the compose file. Standard library only. Exit 1 when a case
fails. It changes nothing in the labs.
"""
import base64
import hashlib
import hmac
import html
import http.cookiejar
import json
import os
import re
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Lab accounts (auth/README.md, GROUND_TRUTH-r4.md, lab-c/BENCHMARK.md).
CLAIMDESK = {'cust1': 'Welcome1', 'cust2': 'Passw0rd', 'admin': 'admin123'}
CLAIMDESK_TOTP = {'cust1': 'FFNQKXTALQOJBVDUXVK7HEGLRKLSX5QB', 'cust2': 'PYPGDKEHFS3IIET3TCEKXRSJV2HWPBZV'}
TASKHUB = {'alice': 'correct horse', 'bob': 'battery staple'}
TASKHUB_TOTP = {'bob': 'I46IWFWSASYUINWIJYW7CPC5WUX4G5WJ'}
IDP_USERS = {'cust1': 'NI30Py9cPLC29dV4gM8kR1', 'cust2': 'sfaqgc735EFP1xXoHLUrUv', 'adjuster': '2jnJWMSwREvHX8h3HxQv3l',
             'demo': 'foNXIY1Lg558aKfbASEdKC', 'guest': 'p2zQHF2I7YJQJRqirYYBKG', 'chef': '1LNqReosMx3eWDtHlMvpB8'}
IDP_TOTP = {'cust2': 'JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z', 'chef': 'JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z'}
API_CLIENT = ('larder-api', 'OUKzWyWQVzyLSEgrxo2Y5B')

RESULTS = []


def totp(secret, drift=0):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    step = int(time.time()) // 30 + drift
    digest = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return '%06d' % ((struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)


USED = {}


def fresh_totp(secret):
    """A code with at least five seconds left, so it is still good on arrival,
    and never one this run already gave: the provider takes each code once."""
    if 30 - time.time() % 30 < 5 or USED.get(secret) == int(time.time()) // 30:
        time.sleep(30 - time.time() % 30 + 0.5)
    USED[secret] = int(time.time()) // 30
    return totp(secret)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Browser:
    """A cookie jar and requests that follow redirects by hand, so every
    Location (fragment included) is seen."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(self.jar))

    def call(self, method, url, form=None, body=None, headers=None):
        """(status, headers, text) of one request."""
        headers = dict(headers or {})
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        if body is not None:
            data = json.dumps(body).encode()
            headers['Content-Type'] = 'application/json'
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            answer = self.opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            answer = error
        return answer.status, answer.headers, answer.read().decode('utf-8', 'replace')

    def follow(self, method, url, form=None, hops=10):
        """(status, the last URL asked for or pointed at, text) after the redirects."""
        status, headers, text = self.call(method, url, form=form)
        while status in (301, 302, 303, 307) and hops > 0:
            url = urllib.parse.urljoin(url, headers.get('Location', ''))
            if '#' in url:   # a fragment is for the page, not the server: stop here
                return status, url, text
            status, headers, text = self.call('GET', url)
            hops -= 1
        return status, url, text

    def cookie(self, name):
        for cookie in self.jar:
            if cookie.name == name:
                return cookie.value
        return ''


def case(name, passed, detail=''):
    RESULTS.append(passed)
    print('%s %s%s' % ('ok  ' if passed else 'FAIL', name, (': ' + detail) if detail and not passed else ''))


def form_action(page):
    """The action of the first form of a page."""
    found = re.search(r'<form[^>]*\baction="([^"]+)"', page)
    return html.unescape(found.group(1)) if found else ''


def hidden(page, name):
    found = re.search(r'name="%s"[^>]*\bvalue="([^"]*)"' % re.escape(name), page)
    return html.unescape(found.group(1)) if found else ''


# -- ClaimDesk -----------------------------------------------------------------

def claimdesk_password(base, user):
    browser = Browser()
    status, headers, text = browser.call('POST', base + '/login', form={'username': user, 'password': CLAIMDESK[user]})
    return browser, status, text


def claimdesk_signed_in(browser, base, user):
    status, _, text = browser.call('GET', base + '/dashboard')
    return status == 200 and bool(browser.cookie('SID')) and 'Sign in' not in text[:400]


def claimdesk_local(base):
    browser, status, _ = claimdesk_password(base, 'cust1')
    case('claimdesk local: cust1 signs in with the password alone', status == 302 and claimdesk_signed_in(browser, base, 'cust1'))
    status, headers, _ = Browser().call('GET', base + '/sso/login')
    case('claimdesk local: single sign-on is off', status == 302 and headers.get('Location', '').endswith('/login'))
    _, _, page = Browser().call('GET', base + '/login')
    case('claimdesk local: the login page offers no single sign-on', '/sso/login' not in page)


def claimdesk_totp(base):
    browser, status, page = claimdesk_password(base, 'cust1')
    asked = status == 200 and 'name="otp"' in page and not browser.cookie('SID')
    case('claimdesk totp: cust1 is asked for a code after the password', asked)
    ticket = hidden(page, 'ticket')
    status, _, again = browser.call('POST', base + '/login/otp', form={'ticket': ticket, 'otp': '000000'})
    case('claimdesk totp: a wrong code is refused', status == 200 and 'name="otp"' in again and not browser.cookie('SID'))
    status, _, _ = browser.call('GET', base + '/dashboard')
    case('claimdesk totp: no session before the code', status != 200)
    status, _, _ = browser.call('POST', base + '/login/otp', form={'ticket': ticket, 'otp': fresh_totp(CLAIMDESK_TOTP['cust1'])})
    case('claimdesk totp: the right code signs cust1 in', status == 302 and claimdesk_signed_in(browser, base, 'cust1'))
    browser, status, page = claimdesk_password(base, 'cust2')
    status, _, _ = browser.call('POST', base + '/login/otp',
                                form={'ticket': hidden(page, 'ticket'), 'otp': fresh_totp(CLAIMDESK_TOTP['cust2'])})
    case('claimdesk totp: cust2 signs in with its own code', status == 302 and claimdesk_signed_in(browser, base, 'cust2'))
    browser, status, _ = claimdesk_password(base, 'admin')
    case('claimdesk totp: admin (not enrolled) still signs in with the password alone (A1)',
         status == 302 and claimdesk_signed_in(browser, base, 'admin'))


def idp_login(browser, start_url, user):
    """Through the identity provider's login (and its code page): where it ends."""
    status, url, page = browser.follow('GET', start_url)
    if status != 200 or 'kc-form-login' not in page:
        return status, url, page
    status, url, page = browser.follow('POST', form_action(page), form={'username': user, 'password': IDP_USERS[user]})
    if status == 200 and 'name="otp"' in page and user in IDP_TOTP:
        status, url, page = browser.follow('POST', form_action(page), form={'otp': fresh_totp(IDP_TOTP[user])})
    return status, url, page


def claimdesk_sso(base):
    _, _, page = Browser().call('GET', base + '/login')
    case('claimdesk sso: the login page offers single sign-on', '/sso/login' in page)
    for user in ('cust1', 'cust2'):
        browser = Browser()
        status, url, _ = idp_login(browser, base + '/sso/login', user)
        with_code = ' (with a one-time code at the provider)' if user in IDP_TOTP else ''
        case('claimdesk sso: %s signs in through the provider%s' % (user, with_code),
             status == 200 and url.startswith(base + '/dashboard') and claimdesk_signed_in(browser, base, user),
             'ended at %s with %s' % (url, status))
    browser = Browser()
    status, url, page = idp_login(browser, base + '/sso/login', 'demo')
    case('claimdesk sso: a provider user without a ClaimDesk account is refused',
         not browser.cookie('SID') and 'No ClaimDesk account' in page)
    status, _, page = Browser().call('GET', base + '/sso/callback?code=x&state=unknown')
    case('claimdesk sso: a callback with an unknown state is refused', 'did not complete' in page)


# -- TaskHub -------------------------------------------------------------------

def taskhub_login(base, user, otp=None):
    body = {'username': user, 'password': TASKHUB[user]}
    if otp is not None:
        body['otp'] = otp
    status, _, text = Browser().call('POST', base + '/session/login', body=body)
    try:
        return status, json.loads(text)
    except ValueError:
        return status, {}


def taskhub_reads(base, token):
    status, _, _ = Browser().call('GET', base + '/tasks/102', headers={'Authorization': 'Bearer ' + token})
    return status == 200


def taskhub_local(base):
    status, answer = taskhub_login(base, 'bob')
    case('taskhub local: bob signs in with the password alone', status == 200 and taskhub_reads(base, answer.get('token', '')))


def taskhub_totp(base):
    status, answer = taskhub_login(base, 'bob')
    case('taskhub totp: bob is refused without a code', status == 401 and answer.get('otp_required') is True)
    status, answer = taskhub_login(base, 'bob', '000000')
    case('taskhub totp: a wrong code is refused', status == 401 and 'token' not in answer)
    status, answer = taskhub_login(base, 'bob', fresh_totp(TASKHUB_TOTP['bob']))
    case('taskhub totp: the right code in the same request signs bob in',
         status == 200 and taskhub_reads(base, answer.get('token', '')))
    status, answer = taskhub_login(base, 'alice')
    case('taskhub totp: alice (not enrolled) signs in with the password alone',
         status == 200 and taskhub_reads(base, answer.get('token', '')))


# -- LarderList ----------------------------------------------------------------

def larder_me(base, token):
    status, _, text = Browser().call('GET', base + '/api/me', headers={'Authorization': 'Bearer ' + token})
    try:
        return status, json.loads(text).get('email', '')
    except ValueError:
        return status, ''


def token_grant(idp, **fields):
    fields.update(client_id=API_CLIENT[0], client_secret=API_CLIENT[1])
    status, _, text = Browser().call('POST', idp + '/realms/acmelab/protocol/openid-connect/token', form=fields)
    try:
        return status, json.loads(text)
    except ValueError:
        return status, {}


def larder_local(base):
    status, _, text = Browser().call('GET', base + '/api/config')
    case('larder local: single sign-on is off', status == 200 and json.loads(text).get('sso') is False)
    status, _, _ = Browser().call('GET', base + '/api/sso/login')
    case('larder local: no single sign-on route', status == 404)
    status, _, text = Browser().call('POST', base + '/api/login', body={'email': 'demo@larder.test', 'password': 'demo1234'})
    token = json.loads(text).get('token', '') if status == 200 else ''
    case('larder local: demo signs in with the password', larder_me(base, token) == (200, 'demo@larder.test'))


def larder_sso(base, idp):
    status, _, text = Browser().call('GET', idp + '/realms/acmelab/.well-known/openid-configuration')
    case('idp: the realm answers', status == 200 and '"issuer"' in text, 'HTTP %s from %s' % (status, idp))
    status, _, text = Browser().call('GET', base + '/api/config')
    case('larder sso: the page is told to offer single sign-on', status == 200 and json.loads(text).get('sso') is True)

    status, answer = token_grant(idp, grant_type='client_credentials')
    case('larder token: client credentials give a token the API takes',
         status == 200 and larder_me(base, answer.get('access_token', '')) == (200, 'api-client@larder.test'))
    token = answer.get('access_token', '')
    if token:
        head, payload, signature = token.split('.')
        swapped = ('A' if signature[0] != 'A' else 'B') + signature[1:]
        case('larder token: a token with a changed signature is refused',
             larder_me(base, head + '.' + payload + '.' + swapped)[0] == 401)

    status, answer = token_grant(idp, grant_type='password', username='demo', password=IDP_USERS['demo'], scope='openid email')
    case('larder token: the password grant gives demo a token the API takes',
         status == 200 and larder_me(base, answer.get('access_token', '')) == (200, 'demo@larder.test'))
    status, renewed = token_grant(idp, grant_type='refresh_token', refresh_token=answer.get('refresh_token', ''))
    case('larder token: the refresh grant renews it',
         status == 200 and larder_me(base, renewed.get('access_token', '')) == (200, 'demo@larder.test'))

    status, answer = token_grant(idp, grant_type='password', username='chef', password=IDP_USERS['chef'], scope='openid email')
    case('larder token: the password grant of chef (one-time code enrolled) fails without the code', status in (400, 401))
    status, answer = token_grant(idp, grant_type='password', username='chef', password=IDP_USERS['chef'],
                                 scope='openid email', totp=fresh_totp(IDP_TOTP['chef']))
    case('larder token: and works with the code in "totp"',
         status == 200 and larder_me(base, answer.get('access_token', '')) == (200, 'chef@larder.test'))

    for user in ('demo', 'chef'):
        browser = Browser()
        status, url, _ = idp_login(browser, base + '/api/sso/login', user)
        token = urllib.parse.parse_qs(urllib.parse.urlsplit(url).fragment).get('sso_token', [''])[0]
        with_code = ' (with a one-time code at the provider)' if user in IDP_TOTP else ''
        case('larder sso: %s comes back with a LarderList token%s' % (user, with_code),
             larder_me(base, token) == (200, user + '@larder.test'), 'ended at %s' % url.split('#')[0])
    browser = Browser()
    status, url, _ = idp_login(browser, base + '/api/sso/login', 'cust1')
    case('larder sso: a provider user without a LarderList account is refused', 'sso_error=' in url)


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    modes = [mode.strip() for mode in os.environ.get('LAB_AUTH', 'local').lower().split(',') if mode.strip()]
    claimdesk = 'http://%s:%s' % (host, os.environ.get('CLAIMDESK_PORT', '8101'))
    larder = 'http://%s:%s' % (host, os.environ.get('LARDER_PORT', '8201'))
    taskhub = 'http://%s:%s' % (host, os.environ.get('TASKHUB_PORT', '8302'))
    idp = os.environ.get('LAB_IDP_URL', '').rstrip('/') or 'http://%s:%s' % (host, os.environ.get('IDP_PORT', '8600'))
    skip = [name.strip() for name in os.environ.get('VERIFY_SKIP', '').split(',') if name.strip()]
    plan = []
    if 'totp' in modes:
        plan += [('claimdesk', claimdesk_totp, (claimdesk,)), ('taskhub', taskhub_totp, (taskhub,))]
    if 'sso' in modes:
        plan += [('claimdesk', claimdesk_sso, (claimdesk,)), ('larder', larder_sso, (larder, idp))]
    if 'totp' not in modes and 'sso' not in modes:
        plan += [('claimdesk', claimdesk_local, (claimdesk,)), ('taskhub', taskhub_local, (taskhub,)),
                 ('larder', larder_local, (larder,))]
    for name, check, arguments in plan:
        if name in skip:
            print('skip %s (VERIFY_SKIP)' % name)
            continue
        try:
            check(*arguments)
        except (OSError, ValueError) as error:
            case('%s: the lab answers' % name, False, str(error))
    print('%d of %d cases passed' % (sum(RESULTS), len(RESULTS)))
    return 0 if RESULTS and all(RESULTS) else 1


if __name__ == '__main__':
    sys.exit(main())
