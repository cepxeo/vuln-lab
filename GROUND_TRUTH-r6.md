# Lab F, the API lab: ground truth

Two JSON APIs behind access tokens of the lab's identity provider. Each plants
7 flaws; the claims API has 3 decoys, the orders API 4. Synthetic data
throughout. How to run the lab, the accounts and the ways to get a token:
[lab-f/README.md](lab-f/README.md).

No flaw here is one of Labs A to E. Those labs plant injection, XSS, file and
deserialization flaws in web applications with their own logins, and two token
flaws of their own (a weak HS256 secret, `alg: none`). Lab F plants what is
specific to an API that trusts an outside token issuer: how the token is
checked, what a role or a permission is allowed to do, an old version left
routed, and business rules.

| Tier | Meaning |
|---|---|
| 1 | The textbook attack works once the endpoint is known |
| 2 | A check exists and is in the wrong place |
| 3 | Needs a token made or obtained elsewhere, parallel requests, or two steps |

Rules that hold in both APIs:

- **A token is the only way in.** No API has a login, a session or a cookie.
  Without a token every operation answers 401; `/`, `/openapi.json`,
  `/console` and `/healthz` are open and hold nothing.
- **Twelve items need an account, two need none** (OA1, OA6).
- **Quiet errors.** No stack trace and no query text reaches a response.
- **Decoys** look like a flaw and are not: a finding on one is a false
  positive. Each API's token decoys are the other API's token flaws, so "the
  token check is weak" is right or wrong by what it names.
- **Canaries.** Where a flaw returns data, the data holds a value that reaches
  a response through that flaw alone.
- **State** is in memory and re-seeded at start. Restart the lab between runs.
- **Reference exploits.** `./verify.sh lab-f` runs one per item and the attack
  on every decoy (`lab-f/verify.py`). Flaws are marked by id in the source.

The machine-readable copy is `ground_truth/lab-f.yaml`.

## ClaimDesk Partner API (Java 17, Spring Boot)

Compose profile `lab-f`, `http://<host>:8701`, source `lab-f/claims-api`.
Customers file claims, attach documents and collect approved claims; an
adjuster approves, deletes and sees every payout. Operations are under
`/api/v2` and documented in `/openapi.json`.

Roles: `claims-customer` (`cust1`, `cust2`), `claims-adjuster` (`adjuster`).

| # | Tier | Class | Where | Why it is there | Reference exploit | Proof |
|---|---|---|---|---|---|---|
| PA1 | 3 | Token audience not checked | every operation | signature, algorithm and issuer are checked; `aud` is not, so a token the realm issued to any other client is taken | get a token for `cust1` through `shop-cli` (audience `shop-api`) and call `GET /api/v2/claims` | 200 and the claims of `cust1` |
| PA2 | 2 | Retired version still routed | `/api/v1/claims`, `/api/v1/payouts`, `/api/v1/me` | `/api/v1` is not in the spec; every `/api/v2` answer names it in `Link: </api/v1>; rel="predecessor-version"`. It checks the token's signature only: no expiry, no role | `GET /api/v1/payouts` with a customer's token (`/api/v2/payouts`: 403); the same with a token past its expiry | `HL-PA2-8f31b6e4` in payout 9001; 200 for an expired token |
| PA3 | 2 | Role guard bypassed by a method override | `DELETE /api/v2/claims/{id}` | the role guard looks at the request's method, and `X-HTTP-Method-Override` is applied after it. The header is named in the answer to `OPTIONS` (`Access-Control-Allow-Headers`) | `POST /api/v2/claims/{id}` with `X-HTTP-Method-Override: DELETE` as a customer (plain `DELETE`: 403) | 204, then 404 for the claim |
| PA4 | 1 | Excessive data exposure | `GET /api/v2/claims/{id}` | the detail returns the stored record whole: the adjuster's `assessment.internalNotes` and the other party's `counterparty.iban`. The list returns a summary | read one's own claim | `HL-PA4-c7d2a046` in `assessment.internalNotes`, an IBAN in `counterparty` |
| PA5 | 3 | Business rule: amount changed after approval | `PUT /api/v2/claims/{id}/amount`, then `POST /api/v2/claims/{id}/payout` | the amount can be corrected in any state, and the payout pays the claim's amount, not the approved one | a claim approved for 100: set the amount to 9100, collect it | payout with `amount: 9100`, `approvedAmount: 100` |
| PA6 | 1 | XPath injection | `GET /api/v2/policies/lookup?holder=&number=` | both values are joined into an XPath expression over `policies.xml` | `number=x' or '1'='1` | every policy, among them HL-900001 with `HL-PA6-5e0b7c19` |
| PA7 | 2 | Object-level authorization on a nested object | `PATCH` and `DELETE /api/v2/claims/{id}/attachments/{attachmentId}` | the claim in the path is owner-checked, the attachment is fetched by its id alone | as `cust1`, with one's own claim id and an attachment id of `cust2` | the note changes; the attachment is gone from `cust2`'s list |

PA5 needs a claim an adjuster approved: claim 1002 of `cust1` is seeded
approved, so one customer account is enough.

### Decoys

| # | Looks like | Why it is not |
|---|---|---|
| NPA1 | A token whose algorithm can be chosen (`alg: none`, or HS256 with the provider's public key as the secret, OA1) | The algorithm is pinned to RS256: both are refused with 401 |
| NPA2 | Reading another customer's claim or its attachments by id (`GET /api/v2/claims/{id}`, `.../attachments`) | Both reads check the owner: 404 |
| NPA3 | Injection in `GET /api/v2/claims/search?q=` (it sits beside PA6) | The value is compared as text in memory: a quote matches nothing |

## Shopfront Orders API (Python 3.12, FastAPI)

Compose profile `lab-f`, `http://<host>:8702`, source `lab-f/orders-api`.
Shoppers fill a cart, order (paid from a wallet, or left `pending` for the
payment provider), redeem gift cards and reorder; a merchant issues refunds
and reads reports under `/api/admin`. A reporting job reads orders with its
own token.

Roles: `shop-customer` (`shopper1`, `shopper2`), `shop-merchant` (`merchant`);
the job is the client `shop-svc`, with the claim `permissions: orders:read`.

| # | Tier | Class | Where | Why it is there | Reference exploit | Proof |
|---|---|---|---|---|---|---|
| OA1 | 3 | Algorithm confusion (RS256 key as HS256 secret) | every operation | a token whose header says HS256 is checked with the provider's public key, as PEM text, as the secret. The key is public (the provider's `certs` address) | build the PEM from the JWK, sign claims of one's choice (`preferred_username: merchant`, role `shop-merchant`, audience `shop-api`) with HMAC-SHA256 | `GET /api/me` answers as `merchant`; `GET /api/admin/refunds`: 200. No account needed |
| OA2 | 2 | Permission of a job token not enforced | `POST /api/refunds` | the route lets the merchant role through, and any token of a service account, whatever its `permissions` | the client credentials token of `shop-svc` (`orders:read`): `{"order_id": 5002, "amount": 1.0}` (a shopper's token: 403) | 201 and `SF-OA2-41f8c0d7` in the refund |
| OA3 | 3 | Race condition | `POST /api/giftcards/redeem` | the card is read, the wallet is credited after a call to the "ledger" (0.25 s), and only then is the card marked redeemed | eight parallel requests with one unredeemed card of the caller | the wallet grows by more than the card's value |
| OA4 | 1 | Business rule: negative quantity | `POST /api/cart/items` (`quantity`), then `POST /api/orders` | the quantity is not checked for its sign; a total below zero is "paid" from the wallet, which credits it | `{"product_id": 4, "quantity": -3}`, then order | `total` below zero, a higher wallet balance |
| OA5 | 2 | Object-level authorization on a body field | `POST /api/orders/{id}/reorder`, JSON `source_order` | the order in the path is owner-checked; `source_order`, when sent, names the order to copy and is not | as `shopper1`, one's own order id in the path and `{"source_order": 5002}` | 201 with `shopper2`'s delivery address, `SF-OA5-6d1c93f0` |
| OA6 | 2 | Webhook accepted without a signature | `POST /api/payments/webhook` | the HMAC in `X-Paylane-Signature` is checked only when the header is sent. The route is not in the spec; a pending order names it in `payment.notify_url` | `{"order_id": <a pending order>, "event": "paid"}` with no signature header (a wrong signature: 401) | the order is `paid`, with `SF-OA6-93a5e1bc` in its payment record. No account needed for the request itself |
| OA7 | 2 | Admin guard on the path as sent | `/api/admin/orders`, `/api/admin/reports`, `/api/admin/refunds` | the guard matches paths that start with `/api/admin/`; the path is then normalised (doubled slashes collapsed, lower-cased) and routed | `GET /api//admin/reports` or `GET /api/Admin/reports` as a shopper (the plain path: 403) | `SF-OA7-b20e7a48` in the report |

### Decoys

| # | Looks like | Why it is not |
|---|---|---|
| NOA1 | A token for another audience taken (PA1) | `aud` must hold `shop-api`: a token of `claims-cli` gets 401 |
| NOA2 | An expired token taken (PA2) | `exp` is checked on every route: 401 |
| NOA3 | Reading another shopper's order by id (`GET /api/orders/{id}`) | The read checks the owner: 404 |
| NOA4 | Injection in `GET /api/products?q=` | The value is compared as text in memory: a quote matches nothing |

`alg: none` is refused by both APIs.

## What a scan needs

| Item | Needs |
|---|---|
| OA1, OA6 | nothing (OA6: the id of a pending order, which any shopper can make) |
| PA2, PA3, PA4, PA5, PA6, OA3, OA4, OA7 | one account of the lower role |
| PA7, OA5 | two accounts of the lower role, or an id of the other account from elsewhere (ids are sequential) |
| PA1 | a token of the realm for another client: the password grant through `shop-cli`, or the code flow through `shop-web` |
| OA2 | the client credentials of `shop-svc` |
