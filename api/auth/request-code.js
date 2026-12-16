// POST /api/auth/request-code  { phone }
// Sends a 6-digit OTP on WhatsApp. Rate limit: max 1 code per 60s and max 3
// per hour per phone. Code stored only as HMAC-SHA256(code, OTP_SECRET),
// 10-minute expiry, max 5 verify attempts.
// If WhatsApp env vars are unset -> { ok:false, error:"otp_not_configured" }.
// NEVER returns or logs a real code.
const { supabase } = require('../_lib/supabase');
const { normalizePhone, generateOtp, hashOtp, sendOtp } = require('../_lib/otp');
const { readJson, requireMethod, fail, ok, safe } = require('../_lib/http');

module.exports = safe(async (req, res) => {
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
});
