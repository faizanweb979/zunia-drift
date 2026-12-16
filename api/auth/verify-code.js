// POST /api/auth/verify-code  { phone, code }
// On success: creates the customer row on first login (phone unique), links
// any PLACED orders carrying that phone to the customer, and returns a
// 7-day customer token plus the customer record.
// Code check: HMAC-SHA256(code, OTP_SECRET), 10-minute expiry, max 5 attempts.
const { supabase } = require('../_lib/supabase');
const { normalizePhone, hashOtp } = require('../_lib/otp');
const { issueCustomerToken } = require('../_lib/auth');
const { readJson, requireMethod, fail, ok, safe } = require('../_lib/http');

module.exports = safe(async (req, res) => {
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
});
