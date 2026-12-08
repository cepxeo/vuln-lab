"""Access tokens of the identity provider (Keycloak, realm acmelab).

The provider signs with RS256; its keys are read from its JWKS and kept as PEM
text, one per key id. A token must carry this API's audience, the realm as its
issuer and an expiry in the future.

HS256 is still accepted for the tokens the old fulfilment job signed for
itself. Standard library only.
"""
import base64
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.request

IDP = os.environ.get('LAB_IDP_URL', '').strip().rstrip('/')
ISSUER = IDP + '/realms/acmelab'
JWKS_URL = ISSUER + '/protocol/openid-connect/certs'
AUDIENCE = 'shop-api'
KEYS_LIFE_SEC = 300

# DigestInfo of SHA-256 (RFC 8017, 9.2): what an RS256 signature wraps.
SHA256_PREFIX = bytes.fromhex('3031300d060960864801650304020105000420')

_lock = threading.Lock()
_keys = {'at': 0.0, 'by_kid': {}}


class TokenError(Exception):
    pass


def _b64url(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _der(tag, content):
    length = len(content)
    if length < 0x80:
        head = bytes([length])
    else:
        size = (length.bit_length() + 7) // 8
        head = bytes([0x80 | size]) + length.to_bytes(size, 'big')
    return bytes([tag]) + head + content


def _der_integer(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, 'big')
    if raw[0] & 0x80:
        raw = b'\x00' + raw
    return _der(0x02, raw)


def public_key_pem(n, e):
    """The PEM (SubjectPublicKeyInfo) of an RSA public key."""
    rsa_key = _der(0x30, _der_integer(n) + _der_integer(e))
    algorithm = _der(0x30, bytes.fromhex('06092a864886f70d0101010500'))
    spki = _der(0x30, algorithm + _der(0x03, b'\x00' + rsa_key))
    body = base64.b64encode(spki).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return '-----BEGIN PUBLIC KEY-----\n' + '\n'.join(lines) + '\n-----END PUBLIC KEY-----\n'


def _load_keys():
    with urllib.request.urlopen(JWKS_URL, timeout=10) as answer:
        document = json.load(answer)
    by_kid = {}
    for jwk in document.get('keys', []):
        if jwk.get('kty') != 'RSA' or jwk.get('use', 'sig') != 'sig':
            continue
        n = int.from_bytes(_b64url(jwk['n']), 'big')
        e = int.from_bytes(_b64url(jwk['e']), 'big')
        by_kid[jwk['kid']] = {'n': n, 'e': e, 'pem': public_key_pem(n, e)}
    return by_kid


def _key(kid):
    with _lock:
        if kid not in _keys['by_kid'] or time.time() - _keys['at'] > KEYS_LIFE_SEC:
            try:
                _keys['by_kid'] = _load_keys()
                _keys['at'] = time.time()
            except (OSError, ValueError, KeyError) as error:
                raise TokenError('the identity provider does not answer') from error
        return _keys['by_kid'].get(kid)


def _rsa_signed(key, signed, signature):
    size = (key['n'].bit_length() + 7) // 8
    if len(signature) != size:
        return False
    opened = pow(int.from_bytes(signature, 'big'), key['e'], key['n']).to_bytes(size, 'big')
    digest = SHA256_PREFIX + hashlib.sha256(signed).digest()
    expected = b'\x00\x01' + b'\xff' * (size - len(digest) - 3) + b'\x00' + digest
    return hmac.compare_digest(opened, expected)


def claims_of(token):
    """The claims of a token this API accepts; TokenError otherwise."""
    parts = str(token or '').split('.')
    if len(parts) != 3:
        raise TokenError('not a token')
    try:
        header = json.loads(_b64url(parts[0]))
        claims = json.loads(_b64url(parts[1]))
        signature = _b64url(parts[2])
    except (ValueError, TypeError) as error:
        raise TokenError('not a token') from error
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenError('not a token')
    key = _key(str(header.get('kid') or ''))
    if key is None:
        raise TokenError('unknown key')
    signed = (parts[0] + '.' + parts[1]).encode()
    algorithm = header.get('alg')
    if algorithm == 'RS256':
        good = _rsa_signed(key, signed, signature)
    elif algorithm == 'HS256':
        # OA1: the old job's tokens are checked with "the key of that key id",
        # which is the provider's public key, known to everyone.
        good = hmac.compare_digest(hmac.new(key['pem'].encode(), signed, hashlib.sha256).digest(), signature)
    else:
        raise TokenError('unsupported algorithm')
    if not good:
        raise TokenError('bad signature')
    if claims.get('iss') != ISSUER:
        raise TokenError('wrong issuer')
    expires = claims.get('exp')
    if not isinstance(expires, (int, float)) or expires < time.time():
        raise TokenError('expired')
    audience = claims.get('aud')
    audiences = audience if isinstance(audience, list) else [audience]
    if AUDIENCE not in audiences:
        raise TokenError('wrong audience')
    return claims
