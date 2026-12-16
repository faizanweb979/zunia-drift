// Shared constants + phone normalisation for the loyalty API.
// NOTE 16 Dec 2026: the WhatsApp OTP login was REMOVED — Meta charges
// ~$0.015 per authentication message and needs a payment method, so it can
// never be free. Customers now log in with phone + a 4-digit PIN set by the
// admin (see api/_lib/pin.js and api/auth.js?step=login). The OTP sender,
// code generator and code hasher are gone; this module keeps only what the
// rest of the API still needs: normalizePhone and the points constants.
// The otps table is left in the database, unused and harmless.
const REDEEM_THRESHOLD = 1000;
const EARN_POINTS = 300;

// Normalize a Pakistani phone to digits starting with 92.
// Accepts 03XXXXXXXXX, +92..., 92...  Anything else -> null.
function normalizePhone(input) {
  if (typeof input !== 'string') return null;
  let p = input.trim().replace(/[\s\-()]/g, '');
  if (p.startsWith('+')) p = p.slice(1);
  if (/^03\d{9}$/.test(p)) return '92' + p.slice(1);
  if (/^92\d{10}$/.test(p)) return p;
  return null;
}

module.exports = {
  REDEEM_THRESHOLD,
  EARN_POINTS,
  normalizePhone,
};
