'use strict';
const express = require('express');
const { issue } = require('../lib/auth');
const store = require('../lib/storage');
const totp = require('../lib/totp');

const router = express.Router();

router.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = store.findUser(username);
  if (!store.checkPassword(user, password)) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  // LAB_AUTH=totp (lib/totp.js): an enrolled account sends its code as `otp`.
  if (totp.needsCode(user)) {
    const { otp } = req.body || {};
    if (otp === undefined || otp === '') {
      return res.status(401).json({ error: 'one-time code required', otp_required: true });
    }
    if (!totp.codeMatches(user, otp)) {
      return res.status(401).json({ error: 'invalid one-time code', otp_required: true });
    }
  }
  const token = issue(user);
  res.cookie('session', token, { httpOnly: true });
  res.json({ token, role: user.role });
});

module.exports = router;
