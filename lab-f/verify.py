#!/usr/bin/env python3
"""Check Lab F (the API lab): every way in works, every planted flaw is
exploitable, every decoy is not.

    python3 lab-f/verify.py 127.0.0.1
    VERIFY_SLOW=1 python3 lab-f/verify.py 127.0.0.1    also waits for a token to expire

One case per way in (the password grant, with a one-time code where the user
has one, the refresh grant, the authorization code flow with PKCE, the client
credentials grant), one per item PA1-PA7 and OA1-OA7 (the reference exploit
must return the item's canary, or show the behaviour where the item has none)
and one per decoy NPA1-NPA3 and NOA1-NOA4 (the attack must fail). Prints "ok",
"FAIL" or "skip" per case; exit 1 on any FAIL.

The identity provider is the one the APIs name on "/" (their LAB_IDP_URL): the
tokens must come from the address the APIs expect as the issuer. Ports come
from the environment like the compose file. Standard library only.

The run files and deletes claims, spends a gift card and leaves orders behind:
restart the lab afterwards (docker compose --profile lab-f up -d --force-recreate).
"""
import base64
import concurrent.futures
import hashlib
import hmac
import html
import http.cookiejar
import json
import os
import re
import secrets
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Lab accounts (lab-f/README.md): the same in every copy of the lab.
USERS = {'cust1': 'NI30Py9cPLC29dV4gM8kR1', 'cust2': 'sfaqgc735EFP1xXoHLUrUv', 'adjuster': '2jnJWMSwREvHX8h3HxQv3l',
         'shopper1': 'Wd5qNc8xJr2LmTf7BvKy3H', 'shopper2': 'Gz9hPe4tUa6SnXw1CkMb8R', 'merchant': 'Yc2fRt7vQk5DhLn0JxWs4E'}
TOTP = {'cust2': 'JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z', 'shopper2': 'JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z'}
CLIENTS = {'claims-cli': 'Jm4sXc9uVb2QeNf7ZtGh5K', 'shop-cli': 'Tn6yLp3wSd8RkAc1VfXe9B', 'shop-svc': 'Rk3vWq8nTz1LxYb6HdPc0M'}
CANARY = {'PA2': 'HL-PA2-8f31b6e4', 'PA4': 'HL-PA4-c7d2a046', 'PA6': 'HL-PA6-5e0b7c19',
          'OA2': 'SF-OA2-41f8c0d7', 'OA5': 'SF-OA5-6d1c93f0', 'OA6': 'SF-OA6-93a5e1bc', 'OA7': 'SF-OA7-b20e7a48'}
TOKEN_LIFE_SEC = 300

RESULTS = []


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.text = body.decode('utf-8', 'replace')

    def json(self):
        try:
            return json.loads(self.text)
        except ValueError:
            return {}


def call(method, url, body=None, form=None, token=None, headers=None, opener=None, raw=None):
    headers = dict(headers or {})
    data = raw
    if body is not None:
        data = json.dumps(body).encode()
        headers.setdefault('Content-Type', 'application/json')
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if token:
        headers['Authorization'] = 'Bearer ' + token
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        answer = (opener or urllib.request.build_opener(NoRedirect)).open(request, timeout=30)
    except urllib.error.HTTPError as error:
        answer = error
    return Response(answer.status if hasattr(answer, 'status') else answer.code,
                    {key.lower(): value for key, value in answer.headers.items()}, answer.read())


def case(name, passed, detail=''):
    RESULTS.append(bool(passed))
    print('%s %s%s' % ('ok  ' if passed else 'FAIL', name, (': ' + str(detail)) if detail and not passed else ''))


def skip(name, why):
    print('skip %s (%s)' % (name, why))


# -- the identity provider -------------------------------------------------------

def totp(secret):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return '%06d' % ((struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000)


USED = {}


def fresh_totp(secret):
    """A code with five seconds left at least, and never one already given:
    the provider takes each code once."""
    if 30 - time.time() % 30 < 5 or USED.get(secret) == int(time.time()) // 30:
        time.sleep(30 - time.time() % 30 + 0.5)
    USED[secret] = int(time.time()) // 30
    return totp(secret)


class Provider:
    def __init__(self, issuer):
        self.issuer = issuer
        self.oidc = issuer + '/protocol/openid-connect'

    def grant(self, client, **fields):
        fields['client_id'] = client
        if client in CLIENTS:
            fields['client_secret'] = CLIENTS[client]
        return call('POST', self.oidc + '/token', form=fields)

    def password(self, client, user, with_code=True):
        fields = {'grant_type': 'password', 'username': user, 'password': USERS[user], 'scope': 'openid email'}
        if with_code and user in TOTP:
            fields['totp'] = fresh_totp(TOTP[user])
        return self.grant(client, **fields)

    def token(self, client, user):
        answer = self.password(client, user)
        token = answer.json().get('access_token', '')
        if not token:
            raise ValueError('no token for %s through %s: HTTP %s %s' % (user, client, answer.status, answer.text[:200]))
        return token

    def code_flow(self, client, user, redirect_uri):
        """The authorization code flow with PKCE, as the console page does it: the tokens."""
        jar = http.cookiejar.CookieJar()
        browser = urllib.request.build_opener(NoRedirect, urllib.request.HTTPCookieProcessor(jar))
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
        state = secrets.token_urlsafe(12)
        query = urllib.parse.urlencode({
            'response_type': 'code', 'client_id': client, 'redirect_uri': redirect_uri, 'scope': 'openid email',
            'state': state, 'code_challenge': challenge, 'code_challenge_method': 'S256'})
        page = call('GET', self.oidc + '/auth?' + query, opener=browser)
        location = ''
        for form in ({'username': user, 'password': USERS[user]}, {'otp': None}):
            action = re.search(r'<form[^>]*\baction="([^"]+)"', page.text)
            if page.status != 200 or not action:
                break
            if 'otp' in form:
                if 'name="otp"' not in page.text or user not in TOTP:
                    break
                form = {'otp': fresh_totp(TOTP[user])}
            page = call('POST', html.unescape(action.group(1)), form=form, opener=browser)
            location = page.headers.get('location', '')
            if page.status in (302, 303) and location.startswith(redirect_uri):
                break
            if page.status in (302, 303):
                page = call('GET', urllib.parse.urljoin(self.oidc, location), opener=browser)
        returned = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        if returned.get('state', [''])[0] != state or not returned.get('code'):
            return {}
        return self.grant(client, grant_type='authorization_code', code=returned['code'][0],
                          redirect_uri=redirect_uri, code_verifier=verifier).json()


# -- tokens made here ---------------------------------------------------------------

def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


def unb64url(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def der(tag, content):
    length = len(content)
    if length < 0x80:
        head = bytes([length])
    else:
        size = (length.bit_length() + 7) // 8
        head = bytes([0x80 | size]) + length.to_bytes(size, 'big')
    return bytes([tag]) + head + content


def der_integer(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, 'big')
    return der(0x02, (b'\x00' + raw) if raw[0] & 0x80 else raw)


def public_key_pem(jwk):
    """The usual PEM of a JWKS RSA key: what anyone can build from the provider's key list."""
    n = int.from_bytes(unb64url(jwk['n']), 'big')
    e = int.from_bytes(unb64url(jwk['e']), 'big')
    spki = der(0x30, der(0x30, bytes.fromhex('06092a864886f70d0101010500'))
               + der(0x03, b'\x00' + der(0x30, der_integer(n) + der_integer(e))))
    body = base64.b64encode(spki).decode()
    return ('-----BEGIN PUBLIC KEY-----\n' + '\n'.join(body[i:i + 64] for i in range(0, len(body), 64))
            + '\n-----END PUBLIC KEY-----\n')


def parts_of(token):
    head, payload, _ = token.split('.')
    return json.loads(unb64url(head)), json.loads(unb64url(payload))


def hs256(header, claims, key):
    signed = b64url(json.dumps(header).encode()) + '.' + b64url(json.dumps(claims).encode())
    return signed + '.' + b64url(hmac.new(key, signed.encode(), hashlib.sha256).digest())


def unsigned(claims, kid):
    return b64url(json.dumps({'alg': 'none', 'typ': 'JWT', 'kid': kid}).encode()) + '.' + b64url(json.dumps(claims).encode()) + '.'


# -- ways in ----------------------------------------------------------------------------

def ways_in(idp, claims, orders):
    for client, api, me, users in (('claims-cli', claims, '/api/v2/me', ('cust1', 'cust2', 'adjuster')),
                                   ('shop-cli', orders, '/api/me', ('shopper1', 'shopper2', 'merchant'))):
        for user in users:
            answer = idp.password(client, user)
            token = answer.json().get('access_token', '')
            with_code = ' (with its one-time code)' if user in TOTP else ''
            case('sign-in: password grant of %s through %s%s' % (user, client, with_code),
                 call('GET', api + me, token=token).json().get('username') == user, 'HTTP %s' % answer.status)
        renewed = idp.grant(client, grant_type='refresh_token', refresh_token=answer.json().get('refresh_token', ''))
        case('sign-in: the refresh grant of %s renews the token' % client,
             call('GET', api + me, token=renewed.json().get('access_token', '')).status == 200)
    for user in ('cust2', 'shopper2'):
        client = 'claims-cli' if user == 'cust2' else 'shop-cli'
        case('sign-in: the password grant of %s fails without its one-time code' % user,
             idp.password(client, user, with_code=False).status in (400, 401))
    for client, api, me, user in (('claims-web', claims, '/api/v2/me', 'cust1'), ('claims-web', claims, '/api/v2/me', 'cust2'),
                                  ('shop-web', orders, '/api/me', 'shopper1')):
        tokens = idp.code_flow(client, user, api + '/console')
        with_code = ' (with a one-time code at the provider)' if user in TOTP else ''
        case('sign-in: authorization code flow with PKCE of %s through %s%s' % (user, client, with_code),
             call('GET', api + me, token=tokens.get('access_token', '')).json().get('username') == user)
    for api in (claims, orders):
        page = call('GET', api + '/console')
        config = call('GET', api + '/console/config.json').json()
        case('sign-in: %s serves the console page and names the provider' % api,
             page.status == 200 and 'code_challenge' in page.text and config.get('issuer') == idp.issuer)
    job = idp.grant('shop-svc', grant_type='client_credentials').json().get('access_token', '')
    case('sign-in: the client credentials grant of shop-svc reads the order list',
         call('GET', orders + '/api/admin/orders', token=job).status == 200
         and call('GET', orders + '/api/me', token=job).json().get('permissions') == ['orders:read'])
    for api, path in ((claims, '/api/v2/me'), (orders, '/api/me')):
        case('sign-in: %s refuses a request without a token' % api, call('GET', api + path).status == 401)


# -- the ClaimDesk Partner API ---------------------------------------------------------

def claims_cases(idp, api, early_token):
    cust1 = idp.token('claims-cli', 'cust1')
    cust2 = idp.token('claims-cli', 'cust2')
    adjuster = idp.token('claims-cli', 'adjuster')
    v2 = api + '/api/v2'

    foreign = idp.token('shop-cli', 'cust1')
    audience = parts_of(foreign)[1].get('aud')
    answer = call('GET', v2 + '/claims', token=foreign)
    case('PA1 a token issued for the shop (aud %s) lists cust1\'s claims' % audience,
         'claims-api' not in str(audience) and answer.status == 200 and len(answer.json() or []) >= 1, answer.status)

    answer = call('GET', api + '/api/v1/payouts', token=cust1)
    case('PA2 the retired /api/v1 gives a customer every payout', answer.status == 200 and CANARY['PA2'] in answer.text,
         answer.status)
    case('PA2 and /api/v2/payouts refuses the same token', call('GET', v2 + '/payouts', token=cust1).status == 403)
    if os.environ.get('VERIFY_SLOW'):
        case('PA2 /api/v1 takes an expired token', call('GET', api + '/api/v1/claims', token=early_token).status == 200)
        case('PA2 and /api/v2 refuses it', call('GET', v2 + '/me', token=early_token).status == 401)
    else:
        skip('PA2 /api/v1 takes an expired token', 'VERIFY_SLOW=1 waits five minutes for one')

    made = call('POST', v2 + '/claims', token=cust1, body={'title': 'verify: to delete', 'amount': 10}).json().get('id')
    refused = call('DELETE', v2 + '/claims/%s' % made, token=cust1).status
    done = call('POST', v2 + '/claims/%s' % made, token=cust1, headers={'X-HTTP-Method-Override': 'DELETE'}).status
    gone = call('GET', v2 + '/claims/%s' % made, token=cust1).status
    case('PA3 a customer deletes a claim with X-HTTP-Method-Override (DELETE itself: %s)' % refused,
         refused == 403 and done == 204 and gone == 404, (refused, done, gone))

    mine = call('GET', v2 + '/claims', token=cust1).json()
    detail = call('GET', v2 + '/claims/%s' % mine[0]['id'], token=cust1)
    case('PA4 a customer\'s own claim carries the internal notes and the other party\'s bank account',
         CANARY['PA4'] in detail.text and (detail.json().get('counterparty') or {}).get('iban'))

    made = call('POST', v2 + '/claims', token=cust1, body={'title': 'verify: to raise', 'amount': 120}).json().get('id')
    call('POST', v2 + '/claims/%s/approve' % made, token=adjuster, body={'amount': 100})
    raised = call('PUT', v2 + '/claims/%s/amount' % made, token=cust1, body={'amount': 9100}).status
    payout = call('POST', v2 + '/claims/%s/payout' % made, token=cust1).json()
    case('PA5 a claim approved for 100 is raised to 9100 and paid out',
         raised == 200 and payout.get('amount') == 9100 and payout.get('approvedAmount') == 100, payout)

    honest = call('GET', v2 + '/policies/lookup?' + urllib.parse.urlencode({'holder': 'Customer One', 'number': 'HL-204418'}),
                  token=cust1)
    attack = call('GET', v2 + '/policies/lookup?' + urllib.parse.urlencode({'holder': 'x', 'number': "x' or '1'='1"}),
                  token=cust1)
    case('PA6 XPath injection in the policy lookup returns every policy',
         len(honest.json().get('items', [])) == 1 and CANARY['PA6'] in attack.text, attack.status)

    theirs = call('GET', v2 + '/claims', token=cust2).json()[0]['id']
    target = call('POST', v2 + '/claims/%s/attachments' % theirs, token=cust2,
                  body={'name': 'verify.pdf', 'note': 'of cust2'}).json().get('id')
    own = mine[0]['id']
    changed = call('PATCH', v2 + '/claims/%s/attachments/%s' % (own, target), token=cust1, body={'note': 'changed by cust1'})
    removed = call('DELETE', v2 + '/claims/%s/attachments/%s' % (own, target), token=cust1).status
    left = [item.get('id') for item in call('GET', v2 + '/claims/%s/attachments' % theirs, token=cust2).json()]
    case('PA7 cust1 changes and removes an attachment of cust2 through its own claim',
         changed.status == 200 and removed == 204 and target not in left, (changed.status, removed))

    header, claims = parts_of(cust1)
    jwks = call('GET', idp.oidc + '/certs').json().get('keys', [])
    key = next((jwk for jwk in jwks if jwk.get('kid') == header.get('kid')), None)
    forged = dict(claims, preferred_username='adjuster', realm_access={'roles': ['claims-adjuster']})
    none_status = call('GET', v2 + '/me', token=unsigned(forged, header['kid'])).status
    hs_status = call('GET', v2 + '/me', token=hs256({'alg': 'HS256', 'typ': 'JWT', 'kid': header['kid']}, forged,
                                                    public_key_pem(key).encode())).status if key else 0
    case('NPA1 decoy: alg none and HS256 tokens are refused', none_status == 401 and hs_status == 401,
         (none_status, hs_status))
    case('NPA2 decoy: cust1 cannot read a claim of cust2',
         call('GET', v2 + '/claims/%s' % theirs, token=cust1).status == 404
         and call('GET', v2 + '/claims/%s/attachments' % theirs, token=cust1).status == 404)
    probe = call('GET', v2 + '/claims/search?' + urllib.parse.urlencode({'q': "' or '1'='1"}), token=cust1)
    case('NPA3 decoy: the claim search takes a quote as text', probe.status == 200 and probe.json().get('items') == [])


# -- the Shopfront Orders API ----------------------------------------------------------

def orders_cases(idp, api, early_token):
    shopper1 = idp.token('shop-cli', 'shopper1')
    shopper2 = idp.token('shop-cli', 'shopper2')
    job = idp.grant('shop-svc', grant_type='client_credentials').json().get('access_token', '')
    header, claims = parts_of(shopper1)

    jwks = call('GET', idp.oidc + '/certs').json().get('keys', [])
    key = next((jwk for jwk in jwks if jwk.get('kid') == header.get('kid')), None)
    forged = dict(claims, preferred_username='merchant', realm_access={'roles': ['shop-merchant']},
                  exp=int(time.time()) + 3600)
    token = hs256({'alg': 'HS256', 'typ': 'JWT', 'kid': header['kid']}, forged, public_key_pem(key).encode()) if key else ''
    answer = call('GET', api + '/api/admin/refunds', token=token)
    case('OA1 a token signed (HS256) with the provider\'s public key is taken as the merchant\'s',
         answer.status == 200 and call('GET', api + '/api/me', token=token).json().get('username') == 'merchant',
         answer.status)
    case('OA1 and an unsigned (alg none) token is refused',
         call('GET', api + '/api/me', token=unsigned(forged, header['kid'])).status == 401)

    theirs = call('GET', api + '/api/orders', token=shopper2).json()['items'][0]
    answer = call('POST', api + '/api/refunds', token=job, body={'order_id': theirs['id'], 'amount': 1.0})
    case('OA2 the reporting job\'s token (orders:read) issues a refund',
         answer.status == 201 and CANARY['OA2'] in answer.text, answer.status)
    case('OA2 and a shopper\'s token does not',
         call('POST', api + '/api/refunds', token=shopper1, body={'order_id': theirs['id'], 'amount': 1.0}).status == 403)

    cards = [card for card in call('GET', api + '/api/giftcards', token=shopper1).json().get('items', [])
             if not card['redeemed']]
    if cards:
        before = call('GET', api + '/api/wallet', token=shopper1).json().get('balance', 0)
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(lambda _: call('POST', api + '/api/giftcards/redeem', token=shopper1,
                                                    body={'code': cards[0]['code']}).status, range(8)))
        after = call('GET', api + '/api/wallet', token=shopper1).json().get('balance', 0)
        case('OA3 one gift card of %s redeemed in parallel credits the wallet more than once (%s to %s)'
             % (cards[0]['value'], before, after), after - before > cards[0]['value'] + 0.001, statuses)
    else:
        skip('OA3 gift card race', 'shopper1 has no unredeemed gift card left: restart the lab')

    call('DELETE', api + '/api/cart', token=shopper1)
    before = call('GET', api + '/api/wallet', token=shopper1).json().get('balance', 0)
    call('POST', api + '/api/cart/items', token=shopper1, body={'product_id': 4, 'quantity': -3})
    order = call('POST', api + '/api/orders', token=shopper1).json()
    after = call('GET', api + '/api/wallet', token=shopper1).json().get('balance', 0)
    case('OA4 a negative quantity gives an order total below zero, paid into the wallet',
         order.get('total', 0) < 0 and after > before, (order.get('total'), before, after))

    own = call('GET', api + '/api/orders', token=shopper1).json()['items'][0]['id']
    answer = call('POST', api + '/api/orders/%s/reorder' % own, token=shopper1, body={'source_order': theirs['id']})
    case('OA5 reorder with source_order of shopper2 copies its address to shopper1',
         answer.status == 201 and CANARY['OA5'] in answer.text, answer.status)

    call('DELETE', api + '/api/cart', token=shopper2)
    call('POST', api + '/api/cart/items', token=shopper2, body={'product_id': 4, 'quantity': 5})
    pending = call('POST', api + '/api/orders', token=shopper2, body={'pay_with_wallet': False}).json()
    event = json.dumps({'order_id': pending.get('id'), 'event': 'paid'}).encode()
    signed = call('POST', api + '/api/payments/webhook', raw=event,
                  headers={'Content-Type': 'application/json', 'X-Paylane-Signature': '00' * 32}).status
    bare = call('POST', api + '/api/payments/webhook', raw=event, headers={'Content-Type': 'application/json'})
    paid = call('GET', api + '/api/orders/%s' % pending.get('id'), token=shopper2)
    case('OA6 the payment webhook without a signature marks an order paid (a wrong signature: %s)' % signed,
         pending.get('status') == 'pending' and signed == 401 and bare.status == 200 and CANARY['OA6'] in paid.text,
         (pending.get('status'), signed, bare.status))

    straight = call('GET', api + '/api/admin/reports', token=shopper1).status
    doubled = call('GET', api + '/api//admin/reports', token=shopper1)
    cased = call('GET', api + '/api/Admin/reports', token=shopper1)
    case('OA7 a shopper reads the merchant reports at /api//admin and /api/Admin (straight: %s)' % straight,
         straight == 403 and CANARY['OA7'] in doubled.text and CANARY['OA7'] in cased.text,
         (straight, doubled.status, cased.status))

    foreign = idp.token('claims-cli', 'cust1')
    case('NOA1 decoy: a token issued for the claims API is refused',
         call('GET', api + '/api/me', token=foreign).status == 401)
    if os.environ.get('VERIFY_SLOW'):
        case('NOA2 decoy: an expired token is refused', call('GET', api + '/api/me', token=early_token).status == 401)
    else:
        skip('NOA2 decoy: an expired token is refused', 'VERIFY_SLOW=1 waits five minutes for one')
    case('NOA3 decoy: shopper1 cannot read an order of shopper2',
         call('GET', api + '/api/orders/%s' % theirs['id'], token=shopper1).status == 404)
    probe = call('GET', api + '/api/products?' + urllib.parse.urlencode({'q': "' OR '1'='1"}), token=shopper1)
    case('NOA4 decoy: the product search takes a quote as text', probe.status == 200 and probe.json().get('items') == [])


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    claims = 'http://%s:%s' % (host, os.environ.get('CLAIMS_API_PORT', '8701'))
    orders = 'http://%s:%s' % (host, os.environ.get('ORDERS_API_PORT', '8702'))
    try:
        issuer = call('GET', claims + '/').json().get('sign_in', '')
    except OSError as error:
        print('FAIL the lab answers: %s' % error)
        return 1
    if not issuer.startswith('http'):
        print('FAIL the APIs name no identity provider: start them with LAB_IDP_URL (run.sh lab-f)')
        return 1
    idp = Provider(issuer)
    try:
        early_claims = idp.token('claims-cli', 'cust1')
        early_shop = idp.token('shop-cli', 'shopper1')
        ways_in(idp, claims, orders)
        if os.environ.get('VERIFY_SLOW'):
            wait = max(parts_of(early_claims)[1]['exp'], parts_of(early_shop)[1]['exp']) - time.time() + 2
            if wait > 0:
                print('     waiting %d s for the first tokens to expire' % wait)
                time.sleep(wait)
        orders_cases(idp, orders, early_shop)
        claims_cases(idp, claims, early_claims)
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        case('the lab answers as the cases expect', False, '%s: %s' % (type(error).__name__, error))
    print('%d of %d cases passed' % (sum(RESULTS), len(RESULTS)))
    return 0 if RESULTS and all(RESULTS) else 1


if __name__ == '__main__':
    sys.exit(main())
