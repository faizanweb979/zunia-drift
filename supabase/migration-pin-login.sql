-- ZUNIA Loyalty — PIN login migration (16 Dec 2026)
-- Replaces the WhatsApp OTP login (abandoned: Meta charges ~$0.015 per
-- authentication message and needs a payment method, so it can never be
-- free). Customers now log in with phone number + a 4-digit PIN that only
-- the admin sets/resets (bcrypt hash, cost 10). No OTP, no SMS, no external
-- service — 100% free forever.
--
-- Idempotent: safe to run more than once (IF NOT EXISTS guards).
-- Run in the Supabase SQL Editor, or with psql against the project DB.
-- The otps table is left in place, unused and harmless.

alter table public.customers
  add column if not exists pin_hash text;

alter table public.customers
  add column if not exists failed_login_attempts int not null default 0;

alter table public.customers
  add column if not exists locked_until timestamptz;

-- Lockout: 5 failed PIN attempts -> locked 15 minutes (enforced by api/auth.js).
-- PINs are bcrypt hashes; the plain PIN is never stored. The admin "Reset PIN"
-- response returns the new random 4-digit PIN once so it can be shared on the
-- existing WhatsApp order chat — it is never logged or stored anywhere else.
