'use strict';
// The optional single sign-on of the lab (auth/README.md), LAB_AUTH=sso with
// LAB_IDP_URL naming the lab's identity provider (Keycloak, realm acmelab).
//
//   GET /api/sso/login      to the provider (authorization code flow)
//   GET /api/sso/callback   back: the code is exchanged server to server, the
//                           provider's user is matched to a LarderList account
//                           by email, and the page gets LarderList's own token
//   Authorization: Bearer   an access token of the provider is accepted too
//                           (RS256, checked against the provider's keys, its
//                           issuer and its expiry): what an API client gets
//                           from the token endpoint
//
// None of this is a planted flaw. LarderList's own token and its flaws
// (server.js) are untouched: this file only adds a second way in.
const crypto = require('crypto');

const MODES = (process.env.LAB_AUTH || 'local').toLowerCase().split(',').map((s) => s.trim());
const IDP = String(process.env.LAB_IDP_URL || '').trim().replace(/\/+$/, '');
const ON = MODES.includes('sso') && !!IDP;
const ISSUER = IDP + '/realms/acmelab';
const OIDC = ISSUER + '/protocol/openid-connect';
const WEB_CLIENT = 'larder-web';
const WEB_SECRET = process.env.LAB_IDP_CLIENT_SECRET || 'yy0loTny6fv9Nbs5aJkXjk';
const API_CLIENT = 'larder-api';
// The account a token without a user (the client credentials grant) acts as.
const SERVICE_EMAIL = 'api-client@larder.test';
const STATE_LIFE_MS = 10 * 60 * 1000;
const KEYS_LIFE_MS = 5 * 60 * 1000;

const states = new Map();
let keys = { at: 0, byKid: {} };

function b64urlJson(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

async function signingKey(kid) {
  if (!keys.byKid[kid] || Date.now() - keys.at > KEYS_LIFE_MS) {
    const answer = await fetch(OIDC + '/certs', { signal: AbortSignal.timeout(10000) });
    const byKid = {};
    for (const jwk of (await answer.json()).keys || []) {
      if (jwk.kty === 'RSA' && (jwk.use || 'sig') === 'sig') byKid[jwk.kid] = jwk;
    }
    keys = { at: Date.now(), byKid };
  }
  const jwk = keys.byKid[kid];
  return jwk ? crypto.createPublicKey({ key: jwk, format: 'jwk' }) : null;
}

// The claims of a provider access token that is signed by the provider (RS256
// only), issued by this realm and not expired; null otherwise.
async function claimsOf(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return null;
  let header;
  let claims;
  try {
    header = b64urlJson(parts[0]);
    claims = b64urlJson(parts[1]);
  } catch (e) { return null; }
  if (header.alg !== 'RS256' || !header.kid) return null;
  const key = await signingKey(header.kid);
  if (!key) return null;
  const signed = crypto.verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1]), key,
    Buffer.from(parts[2], 'base64url'));
  if (!signed) return null;
  if (claims.iss !== ISSUER) return null;
  if (typeof claims.exp !== 'number' || claims.exp * 1000 < Date.now()) return null;
  if (claims.azp !== API_CLIENT && claims.azp !== WEB_CLIENT) return null;
  return claims;
}

function accountOf(db, claims) {
  const email = claims.email || (claims.azp === API_CLIENT ? SERVICE_EMAIL : '');
  if (!email) return null;
  const row = db.prepare('SELECT id,email,display_name,role FROM users WHERE email = ?').get(email);
  if (!row) return null;
  return { sub: row.id, email: row.email, role: row.role, name: row.display_name };
}

async function userOfToken(db, token) {
  const claims = await claimsOf(token);
  return claims ? accountOf(db, claims) : null;
}

function routes(app, db, signToken) {
  app.get('/api/sso/login', (req, res) => {
    if (!ON) return res.status(404).json({ error: 'single sign-on is off' });
    const callback = `${req.protocol}://${req.headers.host}/api/sso/callback`;
    const state = crypto.randomBytes(16).toString('hex');
    states.set(state, { callback, until: Date.now() + STATE_LIFE_MS });
    const query = new URLSearchParams({
      response_type: 'code', scope: 'openid email', client_id: WEB_CLIENT, state, redirect_uri: callback,
    });
    res.redirect(OIDC + '/auth?' + query.toString());
  });

  app.get('/api/sso/callback', async (req, res) => {
    const started = states.get(String(req.query.state || ''));
    states.delete(String(req.query.state || ''));
    const failed = (reason) => res.redirect('/login#sso_error=' + encodeURIComponent(reason));
    if (!ON || !started || started.until < Date.now() || !req.query.code) {
      return failed('The single sign-on did not complete. Start again.');
    }
    try {
      const answer = await fetch(OIDC + '/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code', code: String(req.query.code), redirect_uri: started.callback,
          client_id: WEB_CLIENT, client_secret: WEB_SECRET,
        }).toString(),
        signal: AbortSignal.timeout(15000),
      });
      const tokens = await answer.json();
      const claims = answer.ok ? await claimsOf(tokens.access_token) : null;
      const user = claims ? accountOf(db, claims) : null;
      if (!user) return failed('No LarderList account belongs to that single sign-on user.');
      res.redirect('/login#sso_token=' + encodeURIComponent(signToken(user)));
    } catch (e) {
      failed('The identity provider did not answer.');
    }
  });
}

module.exports = { ON, SERVICE_EMAIL, userOfToken, routes };
