// WhatsApp Cloud API OTP sender.
// Driven ONLY by env vars WHATSAPP_TOKEN + WHATSAPP_PHONE_NUMBER_ID.
// If those are unset, sendOtp throws an error with code 'otp_not_configured'
// — the API returns a clean error and NO fake code is ever generated or sent.
// OTP codes are 6 digits, generated with crypto.randomInt. The code itself is
// never stored; only its HMAC-SHA256(code, OTP_SECRET) is stored in the DB.
const crypto = require('crypto');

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

function generateOtp() {
  return String(crypto.randomInt(100000, 1000000)); // 6 digits, never 0-prefixed
}

function hashOtp(code) {
  const secret = process.env.OTP_SECRET;
  if (!secret) throw new Error('otp_secret_not_configured');
  return crypto.createHmac('sha256', secret).update(String(code)).digest('hex');
}

// Send the code via WhatsApp Cloud API (template message).
// Requires WHATSAPP_TOKEN and WHATSAPP_PHONE_NUMBER_ID env vars.
// Throws { code: 'otp_not_configured' } when they are unset.
async function sendOtp(phone, code) {
  const token = process.env.WHATSAPP_TOKEN;
  const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  if (!token || !phoneNumberId) {
    const err = new Error('WhatsApp OTP is not configured');
    err.code = 'otp_not_configured';
    throw err;
  }
  // Node 18+ has a global fetch; Vercel runtimes are Node 18+.
  const res = await fetch(
    `https://graph.facebook.com/v21.0/${phoneNumberId}/messages`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        messaging_product: 'whatsapp',
        to: phone,
        type: 'template',
        template: {
          name: 'zunia_otp',
          language: { code: 'en_US' },
          components: [
            {
              type: 'body',
              parameters: [{ type: 'text', text: code }],
            },
          ],
        },
      }),
    }
  );
  if (!res.ok) {
    const err = new Error('WhatsApp send failed: ' + res.status);
    err.code = 'otp_send_failed';
    throw err;
  }
}

module.exports = {
  REDEEM_THRESHOLD,
  EARN_POINTS,
  normalizePhone,
  generateOtp,
  hashOtp,
  sendOtp,
};
