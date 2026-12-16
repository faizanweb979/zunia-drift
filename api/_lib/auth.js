// HMAC-SHA256 signed tokens (plain Node crypto — no jsonwebtoken dep).
// Format: base64url(header).base64url(payload).base64url(signature)
// Secret: LOYALTY_JWT_SECRET env var.
// Payload: { sub, phone|username, role: 'customer'|'admin', exp }
// Customer tokens: 7 days. Admin tokens: 12 hours.
const crypto = require('crypto');

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function sign(payload, secret) {
  const header = b64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = b64url(JSON.stringify(payload));
  const sig = crypto
    .createHmac('sha256', secret)
    .update(header + '.' + body)
    .digest('base64url');
  return header + '.' + body + '.' + sig;
}

function issueToken({ sub, phone, username, role, ttlSeconds }) {
  const secret = process.env.LOYALTY_JWT_SECRET;
  if (!secret) throw new Error('jwt_not_configured');
  const now = Math.floor(Date.now() / 1000);
  const payload = { sub, role, exp: now + ttlSeconds, iat: now };
  if (phone) payload.phone = phone;
  if (username) payload.username = username;
  return sign(payload, secret);
}

function issueCustomerToken(customer) {
  return issueToken({
    sub: customer.id,
    phone: customer.phone,
    role: 'customer',
    ttlSeconds: 7 * 24 * 60 * 60, // 7 days
  });
}

function issueAdminToken(username) {
  return issueToken({
    sub: username,
    username,
    role: 'admin',
    ttlSeconds: 12 * 60 * 60, // 12 hours
  });
}

// Returns the payload object on success, null on any failure
// (bad format, bad signature, expired). Never throws.
function verify(token) {
  try {
    const secret = process.env.LOYALTY_JWT_SECRET;
    if (!secret || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const expected = crypto
      .createHmac('sha256', secret)
      .update(header + '.' + body)
      .digest('base64url');
    const a = Buffer.from(sig);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.exp || payload.exp <= Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

// Read "Authorization: Bearer <token>" from the request headers.
function bearerToken(req) {
  const h = req.headers && (req.headers.authorization || req.headers.Authorization);
  if (!h || typeof h !== 'string') return null;
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : null;
}

// Verify the caller is a logged-in customer. Returns payload or null.
function requireCustomer(req) {
  const payload = verify(bearerToken(req));
  if (!payload || payload.role !== 'customer' || !payload.sub) return null;
  return payload;
}

// Verify the caller is a logged-in admin. Returns payload or null.
function requireAdmin(req) {
  const payload = verify(bearerToken(req));
  if (!payload || payload.role !== 'admin') return null;
  return payload;
}

module.exports = {
  issueCustomerToken,
  issueAdminToken,
  verify,
  bearerToken,
  requireCustomer,
  requireAdmin,
};
