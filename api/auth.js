// POST /api/auth?step=request-code  { phone }
// POST /api/auth?step=verify-code  { phone, code }
// ONE Serverless Function (Vercel Hobby plan allows max 12 functions per
// deployment; the loyalty API is consolidated to 5 files). The two handlers
// are identical to the former api/auth/request-code.js and
// api/auth/verify-code.js — only the entry point changed (dispatch on ?step).
const { supabase } = require('./_lib/supabase');
const { normalizePhone, generateOtp, hashOtp, sendOtp } = require('./_lib/otp');
const { issueCustomerToken } = require('./_lib/auth');
const { readJson, requireMethod, fail, ok, safe } = require('./_lib/http');

// --- request-code: sends a 6-digit OTP on WhatsApp. Rate limit: max 1 code
// per 60s and max 3 per hour per phone. Code stored only as
// HMAC-SHA256(code, OTP_SECRET), 10-minute expiry, max 5 verify attempts.
// If WhatsApp env vars are unset -> { ok:false, error:"otp_not_configured" }.
// NEVER returns or logs a real code.
async function requestCode(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const phone = normalizePhone(body.phone);
  if (!phone) {
    return fail(res, 400, 'invalid_phone',
      'Enter a valid Pakistani mobile number (03XXXXXXXXX).');
  }

  const db = supabase();

  // Rate limit: 1 code per 60s, max 3 per hour, per phone.
  const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const { data: recent, error: recentErr } = await db
    .from('otps')
    .select('created_at')
    .eq('phone', phone)
    .gte('created_at', oneHourAgo)
    .order('created_at', { ascending: false });
  if (recentErr) return fail(res, 500, 'server_error', 'Could not check rate limit.');
  if (recent && recent.length > 0) {
    const last = new Date(recent[0].created_at).getTime();
    if (Date.now() - last < 60 * 1000) {
      return fail(res, 429, 'rate_limited',
        'Please wait a minute before requesting another code.');
    }
  }
  if (recent && recent.length >= 3) {
    return fail(res, 429, 'rate_limited',
      'Too many codes requested. Please try again in an hour.');
  }

  // OTP delivery needs the WhatsApp Cloud API credentials. If they are not
  // set yet, fail cleanly — never invent or return a code.
  if (!process.env.WHATSAPP_TOKEN || !process.env.WHATSAPP_PHONE_NUMBER_ID) {
    return fail(res, 503, 'otp_not_configured',
      'Login by SMS/WhatsApp code is not set up yet. Please try again later.');
  }

  let code;
  try {
    code = generateOtp();
  } catch (_) {
    return fail(res, 500, 'server_error', 'Could not generate a code.');
  }

  let codeHash;
  try {
    codeHash = hashOtp(code);
  } catch (_) {
    return fail(res, 500, 'server_error', 'OTP secret is not configured.');
  }

  // Send first, then store the hash — if the send fails, nothing is stored.
  try {
    await sendOtp(phone, code);
  } catch (err) {
    if (err && err.code === 'otp_not_configured') {
      return fail(res, 503, 'otp_not_configured',
        'Login by SMS/WhatsApp code is not set up yet. Please try again later.');
    }
    return fail(res, 502, 'otp_send_failed',
      'Could not send the code. Please try again.');
  }

  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const { error: insErr } = await db.from('otps').insert({
    phone,
    code_hash: codeHash,
    expires_at: expiresAt,
    attempts: 0,
  });
  if (insErr) return fail(res, 500, 'server_error', 'Could not save the code.');

  return ok(res, { sent: true, expires_in_seconds: 600 });
}

// --- verify-code: on success creates the customer row on first login (phone
// unique), links any PLACED orders carrying that phone to the customer, and
// returns a 7-day customer token plus the customer record.
// Code check: HMAC-SHA256(code, OTP_SECRET), 10-minute expiry, max 5 attempts.
async function verifyCode(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const phone = normalizePhone(body.phone);
  const code = typeof body.code === 'string' ? body.code.trim() : '';
  if (!phone) {
    return fail(res, 400, 'invalid_phone',
      'Enter a valid Pakistani mobile number (03XXXXXXXXX).');
  }
  if (!/^\d{6}$/.test(code)) {
    return fail(res, 400, 'invalid_code', 'Enter the 6-digit code.');
  }

  const db = supabase();

  // Latest unexpired OTP for this phone.
  const { data: otps, error: otpErr } = await db
    .from('otps')
    .select('id, code_hash, expires_at, attempts')
    .eq('phone', phone)
    .gt('expires_at', new Date().toISOString())
    .order('created_at', { ascending: false })
    .limit(1);
  if (otpErr) return fail(res, 500, 'server_error', 'Could not verify the code.');
  if (!otps || otps.length === 0) {
    return fail(res, 400, 'invalid_code',
      'This code is expired or was never sent. Request a new one.');
  }
  const otp = otps[0];
  if (otp.attempts >= 5) {
    return fail(res, 429, 'too_many_attempts',
      'Too many wrong tries. Request a new code.');
  }

  let codeHash;
  try {
    codeHash = hashOtp(code);
  } catch (_) {
    return fail(res, 500, 'server_error', 'OTP secret is not configured.');
  }

  // Constant-time compare of the hashes.
  const crypto = require('crypto');
  const a = Buffer.from(codeHash);
  const b = Buffer.from(otp.code_hash);
  const match = a.length === b.length && crypto.timingSafeEqual(a, b);

  if (!match) {
    await db.from('otps').update({ attempts: otp.attempts + 1 }).eq('id', otp.id);
    return fail(res, 400, 'invalid_code', 'Wrong code. Please try again.');
  }

  // Code is correct: consume it so it cannot be reused.
  await db.from('otps').delete().eq('id', otp.id);

  // Find or create the customer (one account per phone).
  let { data: customer, error: custErr } = await db
    .from('customers')
    .select('id, phone, name, points_balance, created_at')
    .eq('phone', phone)
    .maybeSingle();
  if (custErr) return fail(res, 500, 'server_error', 'Could not load your account.');

  if (!customer) {
    const { data: created, error: createErr } = await db
      .from('customers')
      .insert({ phone })
      .select('id, phone, name, points_balance, created_at')
      .single();
    if (createErr) return fail(res, 500, 'server_error', 'Could not create your account.');
    customer = created;
  }

  // Link any PLACED orders that carry this phone to the customer.
  await db
    .from('orders')
    .update({ customer_id: customer.id })
    .eq('phone', phone)
    .is('customer_id', null);

  let token;
  try {
    token = issueCustomerToken(customer);
  } catch (_) {
    return fail(res, 500, 'server_error', 'Login service is not configured.');
  }

  return ok(res, {
    token,
    customer: {
      id: customer.id,
      phone: customer.phone,
      name: customer.name,
      points_balance: customer.points_balance,
    },
  });
}

module.exports = safe(async (req, res) => {
  const step = req.query && req.query.step;
  if (step === 'request-code') return requestCode(req, res);
  if (step === 'verify-code') return verifyCode(req, res);
  return fail(res, 400, 'invalid_step', 'step must be request-code or verify-code.');
});
