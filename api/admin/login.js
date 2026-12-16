// POST /api/admin/login  { username, password }
// Checks the credentials against the ADMIN_USERNAME + ADMIN_PASSWORD_HASH
// env vars (bcrypt compare) — NOT the admin_users table. Returns a 12-hour
// admin token, or "invalid_credentials". Never reveals which field was wrong.
const bcrypt = require('bcryptjs');
const { issueAdminToken } = require('../_lib/auth');
const { readJson, requireMethod, fail, ok, safe } = require('../_lib/http');

// Best-effort brute-force guard (D10): 5 failed logins for one username
// within 15 minutes -> 5-minute cooldown (429 too_many_attempts). Successful
// login clears the record. In-memory only: on serverless each warm instance
// keeps its own counters and a cold start resets them, so this slows guessing
// rather than guaranteeing a lockout. It does NOT change the login contract:
// POST {username,password} -> token, or 401 invalid_credentials (429 only
// while cooling down after repeated failures).
const MAX_FAILED = 5;
const FAIL_WINDOW_MS = 15 * 60 * 1000;
const COOLDOWN_MS = 5 * 60 * 1000;
const failedLogins = new Map(); // username -> { count, firstAt, blockedUntil }
function loginBlocked(username) {
  const rec = failedLogins.get(username);
  if (!rec) return false;
  const now = Date.now();
  if (rec.blockedUntil) {
    if (now < rec.blockedUntil) return true;
    failedLogins.delete(username); // cooldown over — start fresh
    return false;
  }
  if (now - rec.firstAt > FAIL_WINDOW_MS) failedLogins.delete(username);
  return false;
}
function recordFailedLogin(username) {
  const now = Date.now();
  let rec = failedLogins.get(username);
  if (!rec || now - rec.firstAt > FAIL_WINDOW_MS) {
    rec = { count: 0, firstAt: now, blockedUntil: 0 };
  }
  rec.count += 1;
  if (rec.count >= MAX_FAILED) rec.blockedUntil = now + COOLDOWN_MS;
  failedLogins.set(username, rec);
}

module.exports = safe(async (req, res) => {
  if (!requireMethod(req, res, 'POST')) return;
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';

  if (username && loginBlocked(username)) {
    return fail(res, 429, 'too_many_attempts',
      'Too many failed login attempts. Try again in a few minutes.');
  }

  const envUser = process.env.ADMIN_USERNAME;
  const envHash = process.env.ADMIN_PASSWORD_HASH;
  if (!envUser || !envHash) {
    return fail(res, 500, 'server_error', 'Admin login is not configured.');
  }

  // Compare against the env hash even when the username is wrong, so timing
  // does not reveal which field failed.
  let passwordOk = false;
  try {
    passwordOk = await bcrypt.compare(password, envHash);
  } catch (_) {
    passwordOk = false;
  }
  if (username !== envUser || !passwordOk) {
    if (username) recordFailedLogin(username);
    return fail(res, 401, 'invalid_credentials', 'Wrong admin ID or password.');
  }
  if (username) failedLogins.delete(username);

  let token;
  try {
    token = issueAdminToken(envUser);
  } catch (_) {
    return fail(res, 500, 'server_error', 'Login service is not configured.');
  }

  return ok(res, { token, username: envUser });
});
