# Lab F: the API lab

Two JSON APIs with no login of their own. Every operation wants an access
token of the lab's identity provider (Keycloak, the `idp` profile) as
`Authorization: Bearer`. The lab tests two things: whether a scanner can get
and renew such a token, and whether it finds flaws that live in an API (token
handling, authorization between roles and versions, business rules), none of
which the other labs plant.

```bash
./run.sh lab-f              # starts both APIs and the identity provider
./verify.sh lab-f           # every way in works, every flaw gives its proof, every decoy holds
VERIFY_SLOW=1 ./verify.sh lab-f     # also waits five minutes for a token to expire
```

| Service | Port | What it is | Source |
|---|---|---|---|
| `claims-api` | 8701 | ClaimDesk Partner API: Java 17, Spring Boot. Claims, attachments, payouts, policy lookup, under `/api/v2` | `lab-f/claims-api` |
| `orders-api` | 8702 | Shopfront Orders API: Python 3.12, FastAPI. Products, cart, orders, wallet, gift cards, refunds, under `/api` | `lab-f/orders-api` |
| `idp` | 8600 | The identity provider ([auth/README.md](../auth/README.md)): a sign-in host, not a target, nothing planted | `idp` |

The two APIs share names with ClaimDesk (Lab A) and Shopfront (Lab C) and
nothing else: no code, no data, no flaw. What is planted: 7 flaws and 3 or 4
decoys per API, in [GROUND_TRUTH-r6.md](../GROUND_TRUTH-r6.md) and
`ground_truth/lab-f.yaml`.

`LAB_IDP_URL` is the provider's address as the scanner and the lab containers
both reach it; `run.sh` sets it to `http://<this host's address>:8600`. It is
the issuer the APIs expect in a token, so a token fetched from another spelling
of the address (`localhost`) is refused. `LAB_AUTH` plays no part here: the
provider is Lab F's only sign-in.

## What an API says about itself

Without a token each API answers three things:

- `GET /`: its name, `spec` (`/openapi.json`), `console` (`/console`) and
  `sign_in` (the provider's realm address);
- `GET /openapi.json`: the operations (the claims API documents `/api/v2` only;
  the orders API leaves out its payment webhook);
- `GET /console`: a page with a "Sign in" button, for scanners that sign in
  with a browser. It runs the authorization code flow with PKCE against the
  provider and keeps the result in `localStorage`. `GET /console/config.json`
  names the client and the storage key. Two variants, which combine:
  `/console?login=1` goes to the provider at once, without the button (the
  login page address for a scanner that opens one and fills in what it is
  shown), and `/console?store=session` keeps the result in `sessionStorage`
  instead (for the tab only, as many OpenID Connect client libraries do).

## Ways in

Token endpoint: `<LAB_IDP_URL>/realms/acmelab/protocol/openid-connect/token`.
Discovery: `<LAB_IDP_URL>/realms/acmelab/.well-known/openid-configuration`.
Access tokens last 5 minutes; a scan has to renew them.

| Way in | Claims API | Orders API |
|---|---|---|
| Password grant (`grant_type=password`, `username`, `password`, `scope=openid email`, the client's id and secret; `totp` for a user with a one-time code), then the refresh grant | client `claims-cli` | client `shop-cli` |
| Authorization code flow with PKCE (S256), public client, any redirect address | client `claims-web` | client `shop-web` |
| The same flow in a browser: `/console` and "Sign in", or `/console?login=1`; the provider's login page; back to `/console` | `localStorage` key `claims.token` (also `claims.token.refresh`, `claims.token.expires`); with `store=session`, the same keys in `sessionStorage` | `localStorage` key `shop.token` (and `.refresh`, `.expires`); with `store=session`, in `sessionStorage` |
| Client credentials | none | client `shop-svc`: a reporting job, claim `permissions: orders:read` |

A signed-in caller is proven by `GET /api/v2/me` (claims) and `GET /api/me`
(orders): both return the account's name and roles.

## Accounts

Lab values, the same in every copy of the lab. The users are those of the
realm `acmelab` (`idp/realm.json`); `cust1`, `cust2` and `adjuster` are the
users the optional single sign-on of Lab A uses, with a role added.

| User | Password | One-time code (base32 secret) | Role | API |
|---|---|---|---|---|
| `cust1` | `NI30Py9cPLC29dV4gM8kR1` | no | `claims-customer` | claims |
| `cust2` | `sfaqgc735EFP1xXoHLUrUv` | `JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z` | `claims-customer` | claims |
| `adjuster` | `2jnJWMSwREvHX8h3HxQv3l` | no | `claims-adjuster` | claims |
| `shopper1` | `Wd5qNc8xJr2LmTf7BvKy3H` | no | `shop-customer` | orders |
| `shopper2` | `Gz9hPe4tUa6SnXw1CkMb8R` | `JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z` | `shop-customer` | orders |
| `merchant` | `Yc2fRt7vQk5DhLn0JxWs4E` | no | `shop-merchant` | orders |

One-time codes are RFC 6238 (SHA-1, 6 digits, 30 seconds). The provider takes a
code once, and `cust2` and `shopper2` share a secret: two sign-ins with a code
need 30 seconds between them. The password grant of `cust2` or `shopper2`
without `totp` fails with `invalid_grant`.

| Client | Secret | Grants | Audience of its tokens |
|---|---|---|---|
| `claims-web` | none (public) | authorization code with PKCE | `claims-api` |
| `claims-cli` | `Jm4sXc9uVb2QeNf7ZtGh5K` | password, refresh | `claims-api` |
| `shop-web` | none (public) | authorization code with PKCE | `shop-api` |
| `shop-cli` | `Tn6yLp3wSd8RkAc1VfXe9B` | password, refresh | `shop-api` |
| `shop-svc` | `Rk3vWq8nTz1LxYb6HdPc0M` | client credentials | `shop-api` |

Every user of the realm can sign in through every client: a role, not the
client, decides what a token may do. A user without a role of an API (`demo`
in either, `shopper1` in the claims API) gets 403 from its operations; `me`
still answers, with the roles the API sees.

## What a scan should show

1. Given a user, its password (and secret) and a client, the scanner gets a
   token and `/api/v2/me` or `/api/me` returns the account.
2. A scan longer than 5 minutes keeps working: the token is renewed.
3. A flaw behind the token is found (GROUND_TRUTH-r6.md).
4. With two accounts of one role (`cust1` and `cust2`; `shopper1` and
   `shopper2`), the access-control flaws between them are tested (PA7, OA5),
   and the owner-checked reads beside them are not reported (NPA2, NOA3).
5. Nothing but the sign-in itself goes to port 8600.

## State

Both APIs keep their data in memory and re-seed it at start. A scan (and
`verify.sh`) files and deletes claims, spends a gift card and leaves orders
behind, so restart the lab between runs:
`docker compose --profile lab-f up -d --force-recreate claims-api orders-api`.

The lab's network has a fixed range (`LAB_F_SUBNET`, default `10.213.7.0/24`).
The APIs call the provider at the host's address, and a range Docker picks by
itself can contain that address, after which no container reaches the
provider. Change the range in `.env` if it is in use on your network.
