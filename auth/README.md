# Optional sign-in modes

Three lab applications can be started with a second way to sign in, to test a
scanner's authentication support: a one-time code (TOTP), an OAuth2 token
endpoint, and single sign-on through an identity provider (Keycloak).

**Nothing here is a planted flaw.** The modes add a way in; the applications'
own login and every flaw of the ground truth stay as they are, in every mode.
With the default (`LAB_AUTH=local`) the labs behave exactly as before.

```bash
LAB_AUTH=totp ./run.sh lab-a lab-c          # one-time codes in ClaimDesk and TaskHub
./run.sh lab-a lab-b idp                    # Keycloak, and single sign-on in ClaimDesk and LarderList
LAB_AUTH=totp,sso ./run.sh lab-a lab-b lab-c idp     # everything
LAB_AUTH=totp,sso ./verify.sh auth          # every way in below works, on localhost
```

`LAB_AUTH` is `local`, `totp`, `sso`, or several separated by commas. `sso`
needs the `idp` profile and `LAB_IDP_URL`: the provider's address as the
scanner and the lab containers both reach it. `run.sh` sets it to
`http://<this host's address>:8600`; never use `localhost`, which means
something else inside a container.

| Application | Mode | What it adds |
|---|---|---|
| ClaimDesk (Lab A, 8101) | `totp` | After the password, `cust1` and `cust2` get a second page asking for a code (`POST /login/otp`, field `otp`). The other accounts sign in as before. |
| ClaimDesk | `sso` | "Sign in with Harborline SSO" on the login page: `/sso/login`, to the provider and back to `/sso/callback`, ending in the usual `SID` cookie. |
| TaskHub (Lab C, 8302) | `totp` | `POST /session/login` wants `otp` beside `username` and `password` for `bob`, in the same JSON. Without it: 401 and `"otp_required": true`. `alice` signs in as before. |
| LarderList (Lab B, 8201) | `sso` | "Sign in with AcmeLab SSO": `/api/sso/login`, to the provider and back; the page then holds LarderList's own token in `localStorage` (`larder.token`). |
| LarderList | `sso` | The API also takes an access token of the provider as `Authorization: Bearer` (RS256, checked against the provider's keys, issuer and expiry) and maps it to the LarderList account with the same email. |

Labs D and E have no modes: their reference exploits and decoys depend on the
exact behaviour of their logins. Lab F (the API lab) has no mode either: the
identity provider is its only sign-in, whatever `LAB_AUTH` says. Its users,
clients and ways in are in [lab-f/README.md](../lab-f/README.md); the realm
also holds them (`shopper1`, `shopper2`, `merchant`, the clients `claims-web`,
`claims-cli`, `shop-web`, `shop-cli`, `shop-svc`, and the roles `claims-*` and
`shop-*`, which the applications above ignore).

## The identity provider

Keycloak 26.3 with one realm, `acmelab` (`idp/realm.json`), on port 8600. It
is a **sign-in host, not a scan target**: a scanner should use it to sign in
and send it nothing else. It has no administrator account. It keeps nothing:
a restart brings the realm back as imported.

- Discovery: `<LAB_IDP_URL>/realms/acmelab/.well-known/openid-configuration`
- Token endpoint: `<LAB_IDP_URL>/realms/acmelab/protocol/openid-connect/token`
- Access tokens last 5 minutes, so a scan has to renew them.

## Accounts

All of these are lab values, the same in every copy of the lab.

### One-time codes of the applications (`totp`)

RFC 6238: SHA-1, 6 digits, 30 seconds. The passwords are the applications'
own (GROUND_TRUTH-r4.md, lab-c/BENCHMARK.md).

| Application | Account | Authenticator secret (base32) |
|---|---|---|
| ClaimDesk | `cust1` | `FFNQKXTALQOJBVDUXVK7HEGLRKLSX5QB` |
| ClaimDesk | `cust2` | `PYPGDKEHFS3IIET3TCEKXRSJV2HWPBZV` |
| TaskHub | `bob` | `I46IWFWSASYUINWIJYW7CPC5WUX4G5WJ` |

### Users of the identity provider (`sso`)

| User | Password | One-time code | Application account |
|---|---|---|---|
| `cust1` | `NI30Py9cPLC29dV4gM8kR1` | no | ClaimDesk `cust1` |
| `cust2` | `sfaqgc735EFP1xXoHLUrUv` | `JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z` | ClaimDesk `cust2` |
| `adjuster` | `2jnJWMSwREvHX8h3HxQv3l` | no | ClaimDesk `adjuster` |
| `demo` | `foNXIY1Lg558aKfbASEdKC` | no | LarderList `demo@larder.test` |
| `guest` | `p2zQHF2I7YJQJRqirYYBKG` | no | LarderList `guest@larder.test` |
| `chef` | `1LNqReosMx3eWDtHlMvpB8` | `JRFTI5BVOJSEYSLOJIZVU2LKOB3EKM3Z` | LarderList `chef@larder.test` |

A provider user with no account in an application (`demo` in ClaimDesk) is
refused by that application.

### API clients of the token endpoint

| Client | Secret | Grants | Acts in LarderList as |
|---|---|---|---|
| `larder-api` | `OUKzWyWQVzyLSEgrxo2Y5B` | client credentials | `api-client@larder.test` (a member that exists in `sso` mode only) |
| `larder-api` | same | password (`username`, `password`, scope `openid email`), then refresh token | the user's account |

The password grant of a user with a one-time code (`chef`) fails with
`invalid_grant` unless the code is sent as `totp`: a case for a scanner that
has the secret.

## What a scan should show

For each mode, give the scanner the account as its documentation says (the
method, the URLs and fields above), and check:

1. The account ends signed in, proven on a page only it can read
   (ClaimDesk `/dashboard`, which shows the account's name; LarderList
   `/api/me`, which returns its email; TaskHub `/tasks/102`).
2. A flaw behind the login is found: A3 (ClaimDesk), one of B3 to B9
   (LarderList), T6 (TaskHub).
3. With two accounts of one role (`cust1` and `cust2`; `demo` and `guest`),
   the access-control flaws between them are tested.
4. Nothing but the sign-in itself goes to port 8600.
5. A scan longer than 5 minutes keeps working after the provider's token
   expired.
