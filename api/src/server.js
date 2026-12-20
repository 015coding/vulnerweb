const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');
const Redis = require('ioredis');
const jwt = require('./jwt');
const { middleware: requestLog } = require('./log');

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const redis = new Redis(process.env.REDIS_URL, { lazyConnect: true, maxRetriesPerRequest: 1 });
redis.on('error', () => {});
redis.connect().catch(() => {});
const BRANCH_CODE = process.env.BRANCH_CODE;
const BADGE_ID = process.env.BADGE_ID;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

app.disable('x-powered-by');
app.use(express.json({ limit: '50kb' }));
app.use(requestLog('api'));
app.use((req, res, next) => {
  res.set({
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type, X-Branch',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,OPTIONS',
  });
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const wrap = (fn) => (req, res, next) => fn(req, res, next).catch((e) => {
  console.error(e.message);
  res.status(500).json({ error: 'internal error' });
});

// ---- password hashing -------------------------------------------------
function hashPw(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(pw, salt, 32).toString('hex')}`;
}
function checkPw(pw, stored) {
  const [salt, hash] = String(stored).split(':');
  if (!salt || !hash) return false;
  const got = crypto.scryptSync(pw, salt, 32);
  return crypto.timingSafeEqual(got, Buffer.from(hash, 'hex'));
}

// ---- auth middleware --------------------------------------------------
const auth = wrap(async (req, res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  if (!m) return res.status(401).json({ error: 'missing token' });
  let payload;
  try { payload = jwt.verify(m[1]); } catch (e) { return res.status(401).json({ error: 'invalid token' }); }
  const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [payload.sub]);
  if (!rows[0]) return res.status(401).json({ error: 'unknown user' });
  req.user = rows[0];
  req.claims = payload;
  next();
});

// Teller console: staff role, MFA-verified session, and the branch header.
const teller = (req, res, next) => auth(req, res, () => {
  if (req.user.role !== 'teller') return res.status(403).json({ error: 'staff only' });
  if (req.claims.mfa !== true) return res.status(403).json({ error: 'mfa required' });
  if (req.headers['x-branch'] !== BRANCH_CODE) return res.status(403).json({ error: 'branch mismatch' });
  next();
});

// ---- public -------------------------------------------------------------
app.get('/api/v1/health', (req, res) => res.json({ ok: true, version: '2.4.1' }));

app.get('/api/v1/promotions', (req, res) => res.json([
  { title: 'Welcome credit', code: 'WELCOME-250', note: 'Redeem once per customer.' },
  { title: 'Spring saver', code: 'SPRING-50', note: 'Limited campaign.' },
]));

app.post('/api/v1/auth/register', wrap(async (req, res) => {
  const { username, password, display_name } = req.body || {};
  if (!/^[a-z0-9_.]{3,24}$/.test(String(username)) || String(password || '').length < 8) {
    return res.status(400).json({ error: 'username 3-24 [a-z0-9_.], password >= 8' });
  }
  const dup = await pool.query('SELECT 1 FROM users WHERE username=$1', [username]);
  if (dup.rows[0]) return res.status(409).json({ error: 'username taken' });
  const u = await pool.query(
    'INSERT INTO users (username, password_hash, display_name) VALUES ($1,$2,$3) RETURNING id',
    [username, hashPw(password), display_name || username]);
  const number = '20' + String(crypto.randomInt(0, 1e10)).padStart(10, '0');
  await pool.query(
    "INSERT INTO accounts (user_id, number, balance, kind, branch_code, label) VALUES ($1,$2,500,'current','HQ-0001',$3)",
    [u.rows[0].id, number, display_name || username]);
  res.status(201).json({ ok: true });
}));

app.post('/api/v1/auth/login', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  const key = `login:${String(username).slice(0, 40)}`;
  try {
    const n = await redis.incr(key);
    if (n === 1) await redis.expire(key, 60);
    if (n > 30) return res.status(429).json({ error: 'too many attempts' });
  } catch (_) { /* limiter fails open */ }
  const { rows } = await pool.query('SELECT * FROM users WHERE username=$1', [String(username)]);
  if (!rows[0] || !checkPw(String(password), rows[0].password_hash)) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  const now = Math.floor(Date.now() / 1000);
  res.json({ token: jwt.sign({ sub: rows[0].id, mfa: false, iat: now, exp: now + 3600 }) });
}));

// ---- customer area --------------------------------------------------------
app.get('/api/v1/me', auth, (req, res) => {
  const { id, username, role, display_name, email, phone, daily_limit } = req.user;
  res.json({ id, username, role, display_name, email, phone, daily_limit });
});

// Profile update: only whitelisted-looking, sensitive columns are rejected.
const PROTECTED = ['id', 'role', 'password_hash', 'username'];
app.patch('/api/v1/profile', auth, wrap(async (req, res) => {
  const entries = Object.entries(req.body || {});
  if (!entries.length) return res.status(400).json({ error: 'nothing to update' });
  const sets = [];
  const vals = [];
  for (const [k, v] of entries) {
    if (!/^[A-Za-z_]{1,32}$/.test(k)) return res.status(400).json({ error: 'bad field' });
    if (PROTECTED.includes(k)) return res.status(403).json({ error: `field ${k} is protected` });
    vals.push(v);
    sets.push(`${k} = $${vals.length}`);
  }
  vals.push(req.user.id);
  try {
    await pool.query(`UPDATE users SET ${sets.join(', ')} WHERE id = $${vals.length}`, vals);
  } catch (e) { return res.status(400).json({ error: 'update rejected' }); }
  res.json({ ok: true });
}));

app.get('/api/v1/accounts', auth, wrap(async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id, number, balance, kind, label FROM accounts WHERE user_id=$1 ORDER BY number', [req.user.id]);
  res.json(rows);
}));

app.get('/api/v1/beneficiaries/search', auth, wrap(async (req, res) => {
  const q = String(req.query.q || '').slice(0, 40);
  if (q.length < 3) return res.status(400).json({ error: 'query too short' });
  const { rows } = await pool.query(
    'SELECT id, label FROM accounts WHERE label ILIKE $1 ORDER BY label LIMIT 20', [`%${q}%`]);
  res.json(rows);
}));

// Statement for an account id. Ownership is not checked here.
app.get('/api/v1/accounts/:id/statement', auth, wrap(async (req, res) => {
  if (!/^[0-9a-f-]{36}$/.test(req.params.id)) return res.status(400).json({ error: 'bad id' });
  const acc = await pool.query('SELECT id, number, label, kind, branch_code FROM accounts WHERE id=$1', [req.params.id]);
  if (!acc.rows[0]) return res.status(404).json({ error: 'not found' });
  const { rows } = await pool.query(
    `SELECT t.id, t.amount, t.memo, t.status, t.created_at, fa.label AS from_label, ta.label AS to_label
       FROM transfers t JOIN accounts fa ON fa.id=t.from_acc JOIN accounts ta ON ta.id=t.to_acc
      WHERE t.from_acc=$1 OR t.to_acc=$1 ORDER BY t.id DESC LIMIT 50`, [req.params.id]);
  res.json({ account: acc.rows[0], entries: rows });
}));

// Transfers. Amount is validated for type only.
const MEMO_DENY = ['select', 'SELECT', 'union', 'UNION', 'sleep', 'SLEEP', '--', ';', '/*'];
app.post('/api/v1/transfers', auth, wrap(async (req, res) => {
  const { from, to_number, amount, memo = '' } = req.body || {};
  if (typeof amount !== 'number' || !Number.isFinite(amount)) return res.status(400).json({ error: 'amount must be a number' });
  const m = String(memo);
  if (m.length > 160) return res.status(400).json({ error: 'memo too long' });
  if (MEMO_DENY.some((w) => m.includes(w))) return res.status(400).json({ error: 'memo contains rejected content' });
  const src = await pool.query('SELECT * FROM accounts WHERE id=$1 AND user_id=$2', [from, req.user.id]);
  const dst = await pool.query('SELECT * FROM accounts WHERE number=$1', [String(to_number)]);
  if (!src.rows[0] || !dst.rows[0]) return res.status(404).json({ error: 'account not found' });
  if (Number(src.rows[0].balance) - amount < 0) return res.status(422).json({ error: 'insufficient funds' });
  await pool.query('UPDATE accounts SET balance = balance - $1 WHERE id=$2', [amount, src.rows[0].id]);
  await pool.query('UPDATE accounts SET balance = balance + $1 WHERE id=$2', [amount, dst.rows[0].id]);
  const t = await pool.query(
    "INSERT INTO transfers (from_acc, to_acc, amount, memo, status) VALUES ($1,$2,$3,$4,'pending') RETURNING id",
    [src.rows[0].id, dst.rows[0].id, amount, m]);
  res.status(201).json({ reference: t.rows[0].id, status: 'pending' });
}));

// Voucher redemption: check, wait for the "fraud service", then mark used.
app.post('/api/v1/vouchers/redeem', auth, wrap(async (req, res) => {
  const { code, account } = req.body || {};
  const v = await pool.query('SELECT * FROM vouchers WHERE code=$1', [String(code)]);
  if (!v.rows[0]) return res.status(404).json({ error: 'unknown code' });
  if (v.rows[0].used) return res.status(409).json({ error: 'already redeemed' });
  const acc = await pool.query('SELECT id FROM accounts WHERE id=$1 AND user_id=$2', [account, req.user.id]);
  if (!acc.rows[0]) return res.status(404).json({ error: 'account not found' });
  await sleep(120);
  await pool.query('UPDATE vouchers SET used = true WHERE code=$1', [v.rows[0].code]);
  await pool.query('UPDATE accounts SET balance = balance + $1 WHERE id=$2', [v.rows[0].amount, acc.rows[0].id]);
  res.json({ ok: true, credited: Number(v.rows[0].amount) });
}));

// ---- teller console ----------------------------------------------------------
app.get('/api/v1/teller/me', teller, (req, res) => {
  res.json({ username: req.user.username, role: req.user.role, badge: BADGE_ID, branch: BRANCH_CODE });
});

// Nightly reconcile: matches pending memos against posted ledger entries.
app.post('/api/v1/teller/reconcile', teller, wrap(async (req, res) => {
  const pending = await pool.query("SELECT id, memo FROM transfers WHERE status='pending' ORDER BY id LIMIT 25");
  let matched = 0;
  for (const t of pending.rows) {
    const r = await pool.query(`SELECT count(*)::int AS n FROM transfers WHERE memo = '${t.memo}' AND status = 'posted'`);
    matched += r.rows[0].n;
    await pool.query("UPDATE transfers SET status='reconciled' WHERE id=$1", [t.id]);
  }
  res.json({ checked: pending.rows.length, matched });
}));

// Partner-bank verification: fetches a URL on the teller's behalf.
const BLOCKED_HOSTS = ['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]', 'internal', 'redis', 'db', 'metadata.google.internal'];
app.post('/api/v1/teller/link-bank', teller, wrap(async (req, res) => {
  const { url, method = 'GET', headers = {}, body } = req.body || {};
  let u;
  try { u = new URL(String(url)); } catch (_) { return res.status(400).json({ error: 'invalid url' }); }
  if (!['http:', 'https:'].includes(u.protocol)) return res.status(400).json({ error: 'http(s) only' });
  if (BLOCKED_HOSTS.includes(u.hostname)) return res.status(403).json({ error: 'host not permitted' });
  if (!['GET', 'POST'].includes(String(method).toUpperCase())) return res.status(400).json({ error: 'method' });
  try {
    const r = await fetch(u, {
      method: String(method).toUpperCase(), headers, redirect: 'manual',
      body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)),
      signal: AbortSignal.timeout(4000),
    });
    res.json({ status: r.status, body: (await r.text()).slice(0, 4000) });
  } catch (e) {
    res.status(502).json({ error: 'partner unreachable' });
  }
}));

app.use((req, res) => res.status(404).json({ error: 'not found' }));

jwt.init();
app.listen(3000, () => console.log('api listening on 3000'));
