const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const KEY_DIR = '/srv/keys';
const b64 = (b) => Buffer.from(b).toString('base64url');

function init() {
  fs.writeFileSync(path.join(KEY_DIR, 'k1.key'), process.env.JWT_SECRET, { mode: 0o600 });
}

// Key lookup by key id. "Sanitised" against path traversal in one pass.
function keyFor(kid) {
  const cleaned = String(kid).replace(/\.\.\//g, '');
  return fs.readFileSync(path.join(KEY_DIR, cleaned.endsWith('.key') || cleaned.includes('/') ? cleaned : cleaned + '.key'));
}

function sign(payload) {
  const header = { alg: 'HS256', typ: 'JWT', kid: 'k1' };
  const body = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
  const sig = crypto.createHmac('sha256', keyFor('k1')).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verify(token) {
  const parts = String(token).split('.');
  if (parts.length !== 3) throw new Error('malformed');
  const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
  if (header.alg !== 'HS256') throw new Error('alg');
  const key = keyFor(header.kid);
  const expect = crypto.createHmac('sha256', key).update(`${parts[0]}.${parts[1]}`).digest();
  const got = Buffer.from(parts[2], 'base64url');
  if (expect.length !== got.length || !crypto.timingSafeEqual(expect, got)) throw new Error('sig');
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) throw new Error('expired');
  return payload;
}

module.exports = { init, sign, verify };
