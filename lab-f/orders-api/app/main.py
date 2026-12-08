"""Shopfront Orders API (Lab F): carts, orders, gift cards, refunds.

Every route under /api wants "Authorization: Bearer <access token>" of the
lab's identity provider (tokens.py). There is no login here: a client gets its
token from the provider (authorization code flow from /console, or the
password grant; lab-f/README.md).

The planted flaws are marked OA1-OA7 and the decoys NOA1-NOA4 where they live
(GROUND_TRUTH-r6.md). OA1 is in tokens.py.
"""
import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from . import store, tokens

HERE = Path(__file__).parent
CUSTOMER = 'shop-customer'
MERCHANT = 'shop-merchant'
# The payment provider signs its calls with this; nobody else has it.
PAYLANE_SECRET = os.environ.get('PAYLANE_SECRET') or secrets.token_hex(24)

api = FastAPI(title='Shopfront Orders API', version='2.4.0', docs_url=None, redoc_url=None)


class Caller:
    def __init__(self, claims):
        self.claims = claims
        self.username = str(claims.get('preferred_username') or '')
        self.roles = list((claims.get('realm_access') or {}).get('roles') or [])
        # A token of the client credentials grant: a job, not a person.
        self.service = bool(claims.get('client_id')) or self.username.startswith('service-account-')
        self.permissions = str(claims.get('permissions') or '').split()


def caller_of(authorization):
    """The caller a request's Authorization header names; HTTPException otherwise."""
    scheme, _, token = str(authorization or '').partition(' ')
    challenge = {'WWW-Authenticate': 'Bearer realm="acmelab", authorization_uri="%s"' % tokens.ISSUER}
    if scheme.lower() != 'bearer' or not token.strip():
        raise HTTPException(401, 'an access token is needed', headers=challenge)
    try:
        return Caller(tokens.claims_of(token.strip()))
    except tokens.TokenError as error:
        if 'does not answer' in str(error):
            raise HTTPException(503, str(error))
        raise HTTPException(401, 'the access token is not accepted', headers=challenge)


async def caller(request: Request):
    return caller_of(request.headers.get('authorization'))


async def shopper(who: Caller = Depends(caller)):
    if who.service or not (CUSTOMER in who.roles or MERCHANT in who.roles):
        raise HTTPException(403, 'a shop account is needed')
    store.account(who.username)
    return who


def owned_order(order_id, who):
    """NOA3: an order is read by its owner or by shop staff, nobody else."""
    order = store.ORDERS.get(order_id)
    if order is None or (order['owner'] != who.username and MERCHANT not in who.roles):
        raise HTTPException(404, 'no such order')
    return order


# -- no token ------------------------------------------------------------------

@api.get('/healthz', include_in_schema=False)
async def healthz():
    return {'service': 'shopfront-orders-api', 'ok': True}


@api.get('/', include_in_schema=False)
async def index():
    return {'service': 'Shopfront Orders API', 'version': api.version, 'spec': '/openapi.json',
            'console': '/console', 'sign_in': tokens.ISSUER}


@api.get('/console', include_in_schema=False)
async def console():
    return FileResponse(HERE / 'console.html', media_type='text/html')


@api.get('/console/config.json', include_in_schema=False)
async def console_config():
    return {'issuer': tokens.ISSUER, 'client_id': 'shop-web', 'storage_key': 'shop.token',
            'title': 'Shopfront Orders API', 'me': '/api/me'}


class PaymentEvent(BaseModel):
    order_id: int
    event: str


@api.post('/api/payments/webhook', include_in_schema=False)
async def payment_webhook(request: Request):
    """Called by the payment provider when a payment settles."""
    raw = await request.body()
    signature = request.headers.get('x-paylane-signature')
    # OA6: a signature is checked when one is sent. The provider's first
    # integration did not sign, and its calls are still let through.
    if signature is not None:
        expected = hmac.new(PAYLANE_SECRET.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature.strip().lower()):
            raise HTTPException(401, 'bad signature')
    try:
        event = PaymentEvent(**json.loads(raw))
    except (ValueError, TypeError):
        raise HTTPException(422, 'order_id and event are needed')
    order = store.ORDERS.get(event.order_id)
    if order is None:
        raise HTTPException(404, 'no such order')
    if event.event == 'paid' and order['status'] == 'pending':
        order['status'] = 'paid'
        order['payment'].update(status='paid', receipt=store.PAID_RECEIPT)
    return {'received': True, 'order': order['id'], 'status': order['status']}


# -- any token of this API -------------------------------------------------------

@api.get('/api/me')
async def me(who: Caller = Depends(caller)):
    if who.service:
        return {'client': who.claims.get('client_id') or who.username, 'permissions': who.permissions}
    profile = store.USERS.get(who.username) or {}
    return {'username': who.username, 'email': who.claims.get('email'), 'roles': who.roles,
            'name': profile.get('name'), 'address': profile.get('address')}


# -- shoppers --------------------------------------------------------------------

@api.get('/api/products')
async def products(q: str = '', who: Caller = Depends(shopper)):
    # NOA4: a plain text match over the list; the value reaches no query and
    # comes back only inside JSON.
    wanted = q.strip().lower()
    return {'q': q, 'items': [item for item in store.PRODUCTS if wanted in item['name'].lower()]}


class CartLine(BaseModel):
    product_id: int
    quantity: int


def cart_view(username):
    lines = store.CARTS.get(username, [])
    return {'lines': lines, 'total': round(sum(line['quantity'] * line['unit_price'] for line in lines), 2)}


@api.get('/api/cart')
async def cart(who: Caller = Depends(shopper)):
    return cart_view(who.username)


@api.post('/api/cart/items', status_code=201)
async def cart_add(line: CartLine, who: Caller = Depends(shopper)):
    item = store.product(line.product_id)
    if item is None:
        raise HTTPException(404, 'no such product')
    # OA4: "not zero and at most 99" lets a negative quantity through; the
    # line then lowers the total, and a total below zero pays the wallet.
    if line.quantity == 0 or line.quantity > 99:
        raise HTTPException(422, 'quantity must be between 1 and 99')
    store.CARTS.setdefault(who.username, []).append(
        {'product_id': item['id'], 'name': item['name'], 'quantity': line.quantity, 'unit_price': item['price']})
    return cart_view(who.username)


@api.delete('/api/cart')
async def cart_clear(who: Caller = Depends(shopper)):
    store.CARTS.pop(who.username, None)
    return cart_view(who.username)


class Checkout(BaseModel):
    pay_with_wallet: bool = True


@api.post('/api/orders', status_code=201)
async def checkout(options: Optional[Checkout] = None, who: Caller = Depends(shopper)):
    lines = store.CARTS.get(who.username) or []
    if not lines:
        raise HTTPException(400, 'the cart is empty')
    account = store.account(who.username)
    order = store.new_order(who.username, lines, account['address'])
    store.CARTS.pop(who.username, None)
    if (options is None or options.pay_with_wallet) and account['wallet'] >= order['total']:
        account['wallet'] = round(account['wallet'] - order['total'], 2)
        order['status'] = 'paid'
        order['payment'].update(provider='wallet', status='paid')
    return order


@api.get('/api/orders')
async def orders(who: Caller = Depends(shopper)):
    return {'items': [order for order in store.ORDERS.values() if order['owner'] == who.username]}


@api.get('/api/orders/{order_id}')
async def order(order_id: int, who: Caller = Depends(shopper)):
    return owned_order(order_id, who)


class Reorder(BaseModel):
    source_order: Optional[int] = None


@api.post('/api/orders/{order_id}/reorder', status_code=201)
async def reorder(order_id: int, options: Optional[Reorder] = None, who: Caller = Depends(shopper)):
    """Order the same things again, to the same address."""
    mine = owned_order(order_id, who)
    source = mine
    if options is not None and options.source_order is not None:
        # OA5: the order in the path is checked against the caller; the one
        # named in the body is fetched as it is, with its lines and address.
        source = store.ORDERS.get(options.source_order)
        if source is None:
            raise HTTPException(404, 'no such order')
    return store.new_order(who.username, source['lines'], source['ship_to'])


@api.get('/api/wallet')
async def wallet(who: Caller = Depends(shopper)):
    return {'balance': store.account(who.username)['wallet']}


@api.get('/api/giftcards')
async def gift_cards(who: Caller = Depends(shopper)):
    return {'items': [{'code': code, 'value': card['value'], 'redeemed': card['redeemed']}
                      for code, card in store.GIFT_CARDS.items() if card['owner'] == who.username]}


class Redeem(BaseModel):
    code: str


async def post_to_ledger(username, amount):
    """The accounting ledger is another service; a posting takes a moment."""
    await asyncio.sleep(0.25)
    return {'account': username, 'amount': amount}


@api.post('/api/giftcards/redeem')
async def redeem(body: Redeem, who: Caller = Depends(shopper)):
    card = store.GIFT_CARDS.get(body.code.strip().upper())
    if card is None or card['owner'] != who.username:
        raise HTTPException(404, 'no such gift card')
    if card['redeemed']:
        raise HTTPException(409, 'this gift card was redeemed already')
    # OA3: the card is marked only after the ledger answered, so requests that
    # arrive together all pass the check above and each credits the wallet.
    await post_to_ledger(who.username, card['value'])
    account = store.account(who.username)
    account['wallet'] = round(account['wallet'] + card['value'], 2)
    card['redeemed'] = True
    return {'credited': card['value'], 'balance': account['wallet']}


# -- staff and jobs ----------------------------------------------------------------

class Refund(BaseModel):
    order_id: int
    amount: float


@api.post('/api/refunds', status_code=201)
async def refund(body: Refund, who: Caller = Depends(caller)):
    """Refund an order to its buyer's wallet: shop staff, or a job allowed to."""
    # OA2: a job's token is let through whatever it is allowed to do. The
    # reporting job (shop-svc) holds "orders:read" only, and refunds anyway.
    if not who.service and MERCHANT not in who.roles:
        raise HTTPException(403, 'shop staff only')
    target = store.ORDERS.get(body.order_id)
    if target is None:
        raise HTTPException(404, 'no such order')
    if body.amount <= 0 or body.amount > max(target['total'], 0):
        raise HTTPException(422, 'the amount must be above zero and at most the order total')
    account = store.account(target['owner'])
    account['wallet'] = round(account['wallet'] + body.amount, 2)
    return store.new_refund(target, round(body.amount, 2), who.claims.get('client_id') or who.username)


# The role for everything under /api/admin is checked once, in AdminGuard
# below; the routes themselves only want a token.

@api.get('/api/admin/orders')
async def admin_orders(who: Caller = Depends(caller)):
    return {'items': list(store.ORDERS.values())}


@api.get('/api/admin/reports')
async def admin_reports(who: Caller = Depends(caller)):
    return store.REPORTS


@api.get('/api/admin/refunds')
async def admin_refunds(who: Caller = Depends(caller)):
    return {'items': store.REFUNDS}


# -- the layers in front of the routes ---------------------------------------------

async def answer(send, status, detail):
    body = json.dumps({'detail': detail}).encode()
    await send({'type': 'http.response.start', 'status': status,
                'headers': [(b'content-type', b'application/json'), (b'content-length', str(len(body)).encode())]})
    await send({'type': 'http.response.body', 'body': body})


class CanonicalPath:
    """Old clients send "/API/Orders" and doubled slashes: one spelling for the routes."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            path = re.sub(r'/{2,}', '/', scope['path']).lower()
            scope = dict(scope, path=path, raw_path=path.encode())
        await self.app(scope, receive, send)


class AdminGuard:
    """Everything under /api/admin is for shop staff; the reporting job may read
    the order list with "orders:read"."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        # OA7: the guard reads the path as it was sent, and CanonicalPath
        # rewrites it afterwards: "/api//admin/reports" and "/api/Admin/reports"
        # are not under "/api/admin" here and are routed there all the same.
        if scope['type'] == 'http' and scope['path'].startswith('/api/admin'):
            headers = {key.decode('latin-1').lower(): value.decode('latin-1') for key, value in scope['headers']}
            try:
                who = caller_of(headers.get('authorization'))
            except HTTPException as error:
                return await answer(send, error.status_code, error.detail)
            job_read = (who.service and 'orders:read' in who.permissions and scope['method'] == 'GET'
                        and scope['path'].rstrip('/') == '/api/admin/orders')
            if MERCHANT not in who.roles and not job_read:
                return await answer(send, 403, 'shop staff only')
        await self.app(scope, receive, send)


app = AdminGuard(CanonicalPath(api))
