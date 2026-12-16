// POST /api/auth?step=login       { phone, pin }       -> 7-day customer token
// POST /api/auth?step=change-pin  { old_pin, new_pin } -> customer Bearer token
// ONE Serverless Function (Vercel Hobby plan allows max 12 functions per
// deployment; the loyalty API is consolidated to 5 files).
//
// PIN LOGIN (16 Dec 2026) — replaces the WhatsApp OTP login, which was
// removed because Meta charges ~$0.015 per authentication message and needs
// a payment method, so it can never be free. Customers log in with their
// phone number + a 4-digit PIN. PINs are set ONLY by the admin (never
// self-set on first login — that would let anyone claim any phone number),
// stored only as a bcrypt hash (cost 10) in customers.pin_hash, and shared
// with the customer on the existing WhatsApp order chat.
//
// Lockout: 5 failed PIN attempts -> account locked 15 minutes
// (customers.failed_login_attempts, locked_until). Attempts reset to 0 on a
// successful login. Wrong-PIN responses never reveal whether the phone
// exists or whether a PIN is set — EXCEPT the "no PIN set" case, which tells
// the customer to ask Faizan/Zain on WhatsApp for their PIN (that guidance
// is the intended UX, not a leak).
//
// On successful login, PLACED orders carrying that phone are linked to the
// customer (same behaviour the old verify-code step had). Response shape is
// unchanged: { token, customer: { id, phone, name, points_balance } }.
const { supabase } = require('./_lib/supabase');
const { normalizePhone } = require('./_lib/otp');
const { isValidPin, hashPin, verifyPin } = require('./_lib/pin');
const { issueCustomerToken, requireCustomer } = require('./_lib/auth');
const { readJson, requireMethod, fail, ok, safe } = require('./_lib/http');

const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

const PIN_NOT_SET_MSG =
  'No PIN is set for this number yet. Please ask Faizan or Zain on WhatsApp for your PIN.';
const WRONG_PIN_MSG = 'Wrong phone number or PIN. Please try again.';

// --- login: phone + 4-digit PIN -> 7-day customer token ---
async function login(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const phone = normalizePhone(body.phone);
  const pin = typeof body.pin === 'string' ? body.pin.trim() : '';
  if (!phone) {
    return fail(res, 400, 'invalid_phone',
      'Enter a valid Pakistani mobile number (03XXXXXXXXX).');
  }
  if (!isValidPin(pin)) {
    return fail(res, 400, 'invalid_pin', 'Enter your 4-digit PIN.');
  }

  const db = supabase();
  const { data: customer, error: custErr } = await db
    .from('customers')
    .select('id, phone, name, points_balance, pin_hash, failed_login_attempts, locked_until')
    .eq('phone', phone)
    .maybeSingle();
  if (custErr) return fail(res, 500, 'server_error', 'Could not load your account.');

  // Unknown phone: same generic answer as a wrong PIN (never reveal whether
  // the phone exists). No row to lock, so nothing else to do.
  if (!customer) return fail(res, 400, 'invalid_pin', WRONG_PIN_MSG);

  // Locked? (locked_until in the future) — 429 with the wait in minutes.
  if (customer.locked_until) {
    const lockedMs = new Date(customer.locked_until).getTime() - Date.now();
    if (lockedMs > 0) {
      const mins = Math.max(1, Math.ceil(lockedMs / 60000));
      return fail(res, 429, 'account_locked',
        'Too many wrong PINs. Your account is locked — please try again in ' +
          mins + ' minute' + (mins === 1 ? '' : 's') + '.');
    }
  }

  // No PIN set yet: the admin sets it at delivery time. Point the customer
  // at the WhatsApp order chat — this is the intended guidance, not a leak.
  if (!customer.pin_hash) {
    return fail(res, 400, 'pin_not_set', PIN_NOT_SET_MSG);
  }

  const pinOk = await verifyPin(pin, customer.pin_hash);
  if (!pinOk) {
    // Count the failure; on the 5th, lock the account for 15 minutes.
    const attempts = (customer.failed_login_attempts || 0) + 1;
    const patch = { failed_login_attempts: attempts };
    if (attempts >= MAX_FAILED_ATTEMPTS) {
      patch.locked_until = new Date(Date.now() + LOCK_MINUTES * 60 * 1000).toISOString();
    }
    await db.from('customers').update(patch).eq('id', customer.id);
    if (attempts >= MAX_FAILED_ATTEMPTS) {
      return fail(res, 429, 'account_locked',
        'Too many wrong PINs. Your account is locked for ' + LOCK_MINUTES +
          ' minutes — please try again later.');
    }
    return fail(res, 400, 'invalid_pin', WRONG_PIN_MSG);
  }

  // PIN is correct: clear the failure counter and any lock.
  if (customer.failed_login_attempts || customer.locked_until) {
    await db
      .from('customers')
      .update({ failed_login_attempts: 0, locked_until: null })
      .eq('id', customer.id);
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

// --- change-pin: logged-in customer changes their own PIN ---
// { old_pin, new_pin } + valid customer Bearer token. Current PIN required.
async function changePin(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireCustomer(req);
  if (!auth) {
    return fail(res, 401, 'unauthorized', 'Please log in to change your PIN.');
  }
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const oldPin = typeof body.old_pin === 'string' ? body.old_pin.trim() : '';
  const newPin = typeof body.new_pin === 'string' ? body.new_pin.trim() : '';
  if (!isValidPin(oldPin)) {
    return fail(res, 400, 'invalid_pin', 'Enter your current 4-digit PIN.');
  }
  if (!isValidPin(newPin)) {
    return fail(res, 400, 'invalid_pin', 'Your new PIN must be exactly 4 digits.');
  }
  if (oldPin === newPin) {
    return fail(res, 400, 'invalid_pin', 'Your new PIN must be different from the old one.');
  }

  const db = supabase();
  const { data: customer, error: custErr } = await db
    .from('customers')
    .select('id, pin_hash')
    .eq('id', auth.sub)
    .maybeSingle();
  if (custErr) return fail(res, 500, 'server_error', 'Could not load your account.');
  if (!customer) return fail(res, 401, 'unauthorized', 'Account not found. Please log in again.');
  if (!customer.pin_hash) {
    return fail(res, 400, 'pin_not_set', PIN_NOT_SET_MSG);
  }

  const oldOk = await verifyPin(oldPin, customer.pin_hash);
  if (!oldOk) {
    return fail(res, 400, 'invalid_pin', 'Your current PIN is wrong. Please try again.');
  }

  const newHash = await hashPin(newPin);
  const { error: updErr } = await db
    .from('customers')
    .update({ pin_hash: newHash, failed_login_attempts: 0, locked_until: null })
    .eq('id', customer.id);
  if (updErr) return fail(res, 500, 'server_error', 'Could not change your PIN.');

  return ok(res, { changed: true });
}

module.exports = safe(async (req, res) => {
  const step = req.query && req.query.step;
  if (step === 'login') return login(req, res);
  if (step === 'change-pin') return changePin(req, res);
  return fail(res, 400, 'invalid_step', 'step must be login or change-pin.');
});
