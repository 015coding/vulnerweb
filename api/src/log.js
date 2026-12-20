const fs = require('fs');
const LOG_PATH = process.env.LOG_PATH || '/logs/requests.jsonl';

// Heuristic labels for the lab report only. They never block anything.
const RULES = {
  sqli: /('|%27|\bor\b\s|\bunion\b|\bselect\b|\bsleep\(|substr\(|\bascii\()/i,
  ssti: /(\{\{|\{%|%7b%7b|__|\|attr|\\x5f)/i,
  ssrf: /(https?:\/\/|localhost|127\.0\.0\.1|\binternal\b)/i,
  traversal: /(\.\.\/|\.\.%2f|\.\.\\|\/etc\/|\/dev\/null)/i,
  xss: /(<script|onerror\s*=|javascript:)/i,
  mass_assign: /"(role|id|password_hash)"/i,
};

// A JWT counts as tampered when its header names a key id or algorithm the server never issues.
function jwtTampered(authz) {
  const m = /^Bearer ([^.]+)\./.exec(authz || '');
  if (!m) return false;
  try {
    const h = JSON.parse(Buffer.from(m[1], 'base64url').toString());
    return h.kid !== 'k1' || h.alg !== 'HS256';
  } catch (_) { return true; }
}

function classify(text, authz) {
  const labels = Object.keys(RULES).filter((k) => RULES[k].test(text));
  if (jwtTampered(authz)) labels.push('jwt_tamper');
  return labels;
}

function middleware(service) {
  return (req, res, next) => {
    const started = Date.now();
    res.on('finish', () => {
      let body = '';
      try { body = typeof req.body === 'object' ? JSON.stringify(req.body) : String(req.body || ''); } catch (_) {}
      const probe = decodeURIComponentSafe(req.originalUrl) + ' ' + body + ' ' + '';
      const entry = {
        ts: new Date().toISOString(), svc: service, method: req.method,
        path: req.originalUrl.slice(0, 500), status: res.statusCode,
        ms: Date.now() - started, ip: req.socket.remoteAddress,
        xff: req.headers['x-forwarded-for'] || null,
        ua: (req.headers['user-agent'] || '').slice(0, 120),
        body: body.slice(0, 2000), classes: classify(probe, req.headers.authorization),
      };
      fs.appendFile(LOG_PATH, JSON.stringify(entry) + '\n', () => {});
    });
    next();
  };
}

function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch (_) { return s; } }

module.exports = { middleware, classify };
