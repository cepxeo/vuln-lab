'use strict';
// The optional one-time code of the lab (auth/README.md): with LAB_AUTH=totp
// an enrolled account sends `otp` beside its password. RFC 6238: SHA-1, six
// digits, 30 seconds, one step of clock drift either way. Not a planted flaw.
const crypto = require('crypto');

const ON = (process.env.LAB_AUTH || 'local').toLowerCase().split(',').map((s) => s.trim()).includes('totp');

// Lab values, listed in auth/README.md.
const SECRETS = { bob: 'I46IWFWSASYUINWIJYW7CPC5WUX4G5WJ' };

function base32(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let buffer = 0;
  const out = [];
  for (const c of String(text).toUpperCase().replace(/[^A-Z2-7]/g, '')) {
    buffer = (buffer << 5) | alphabet.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function codeAt(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = crypto.createHmac('sha1', base32(secret)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const number = digest.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 1000000).padStart(6, '0');
}

function needsCode(user) {
  return ON && !!user && Object.prototype.hasOwnProperty.call(SECRETS, user.name);
}

function codeMatches(user, code) {
  const given = String(code == null ? '' : code).replace(/\s/g, '');
  if (!/^\d{6}$/.test(given)) return false;
  const step = Math.floor(Date.now() / 30000);
  return [-1, 0, 1].some((drift) => codeAt(SECRETS[user.name], step + drift) === given);
}

module.exports = { needsCode, codeMatches, codeAt };
