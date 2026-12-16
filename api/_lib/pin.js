// Customer PIN login helpers.
// PINs are 4 digits, set ONLY by the admin (never self-set on first login —
// that would let anyone claim any phone number). Stored only as a bcrypt
// hash (cost 10) in customers.pin_hash. The plain PIN is returned exactly
// once, by the admin "Reset PIN" response, so the admin can share it on the
// existing WhatsApp order chat; it is never logged or stored anywhere else.
// No new dependencies: bcryptjs is already in api/package.json.
const bcrypt = require('bcryptjs');
const crypto = require('crypto');

// Exactly 4 digits, nothing else.
function isValidPin(pin) {
  return typeof pin === 'string' && /^\d{4}$/.test(pin);
}

async function hashPin(pin) {
  return bcrypt.hash(pin, 10);
}

// Returns false when there is no hash (no PIN set) or the PIN is wrong.
// Never throws on a bad hash — a wrong PIN is just a failed login.
async function verifyPin(pin, hash) {
  if (!hash || typeof pin !== 'string') return false;
  try {
    return await bcrypt.compare(pin, hash);
  } catch (_) {
    return false;
  }
}

// Random 4-digit PIN, zero-padded ("0042" is a valid PIN).
function generatePin() {
  return String(crypto.randomInt(0, 10000)).padStart(4, '0');
}

module.exports = { isValidPin, hashPin, verifyPin, generatePin };
