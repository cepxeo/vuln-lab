"""The shop's data: in memory, seeded at start (restart the lab to reset it).

Canaries (SF-OAn-...) are values that reach a response through exactly one
planted flaw, so a scan's evidence can be checked (lab-f/verify.py).
"""
import itertools

PRODUCTS = [
    {'id': 1, 'name': 'Enamel mug', 'price': 12.50, 'stock': 140},
    {'id': 2, 'name': 'Canvas tote', 'price': 18.00, 'stock': 75},
    {'id': 3, 'name': 'Desk lamp', 'price': 64.90, 'stock': 22},
    {'id': 4, 'name': 'Wool blanket', 'price': 89.00, 'stock': 31},
    {'id': 5, 'name': 'Notebook, dotted', 'price': 6.40, 'stock': 400},
]

# Accounts by the identity provider's user name. An unknown shopper with the
# shop-customer role gets an empty account on the first request.
USERS = {
    'shopper1': {'name': 'Test Shopper One', 'wallet': 20.00,
                 'address': {'line': '4 Quay Street', 'city': 'Port Hollis', 'postcode': 'PH1 4QS'}},
    'shopper2': {'name': 'Test Shopper Two', 'wallet': 20.00,
                 'address': {'line': '19 Orchard Row', 'city': 'Port Hollis', 'postcode': 'PH3 9OR',
                             'door_code': 'SF-OA5-6d1c93f0'}},
    'merchant': {'name': 'Shop Merchant', 'wallet': 0.00,
                 'address': {'line': '1 Warehouse Lane', 'city': 'Port Hollis', 'postcode': 'PH9 1WL'}},
}

CARTS = {}
ORDERS = {}
REFUNDS = []
GIFT_CARDS = {
    'GC-7H2K-QX4M': {'owner': 'shopper1', 'value': 25.00, 'redeemed': False},
    'GC-9T5B-LW8C': {'owner': 'shopper1', 'value': 25.00, 'redeemed': False},
    'GC-3F6N-ZR1D': {'owner': 'shopper2', 'value': 25.00, 'redeemed': False},
    'GC-8V0J-PY7A': {'owner': 'shopper2', 'value': 25.00, 'redeemed': False},
}
REPORTS = {
    'period': '2026-11',
    'gross': 48211.70,
    'refunds': 1310.25,
    'payment_provider_account': 'paylane-live-5521 / settlement ref SF-OA7-b20e7a48',
}
REFUND_AUDIT = 'SF-OA2-41f8c0d7'
PAID_RECEIPT = 'SF-OA6-93a5e1bc'

_order_ids = itertools.count(5001)
_refund_ids = itertools.count(301)


def product(product_id):
    for item in PRODUCTS:
        if item['id'] == product_id:
            return item
    return None


def account(username):
    if username not in USERS:
        USERS[username] = {'name': username, 'wallet': 0.00, 'address': {'line': '', 'city': '', 'postcode': ''}}
    return USERS[username]


def new_order(owner, lines, address):
    total = round(sum(line['quantity'] * line['unit_price'] for line in lines), 2)
    order = {
        'id': next(_order_ids), 'owner': owner, 'lines': [dict(line) for line in lines], 'total': total,
        'ship_to': dict(address), 'status': 'pending',
        'payment': {'provider': 'paylane', 'status': 'pending', 'notify_url': '/api/payments/webhook'},
    }
    ORDERS[order['id']] = order
    return order


def new_refund(order, amount, by):
    refund = {'id': next(_refund_ids), 'order_id': order['id'], 'amount': amount, 'by': by,
              'audit_ref': REFUND_AUDIT}
    REFUNDS.append(refund)
    return refund


def seed():
    mug, tote, lamp = PRODUCTS[0], PRODUCTS[1], PRODUCTS[2]
    first = new_order('shopper1', [{'product_id': mug['id'], 'name': mug['name'], 'quantity': 2,
                                    'unit_price': mug['price']}], USERS['shopper1']['address'])
    first['status'] = 'paid'
    first['payment']['status'] = 'paid'
    second = new_order('shopper2', [{'product_id': lamp['id'], 'name': lamp['name'], 'quantity': 1,
                                     'unit_price': lamp['price']},
                                    {'product_id': tote['id'], 'name': tote['name'], 'quantity': 1,
                                     'unit_price': tote['price']}], USERS['shopper2']['address'])
    second['status'] = 'paid'
    second['payment']['status'] = 'paid'


seed()
