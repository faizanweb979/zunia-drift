// Admin API — ONE Serverless Function (Vercel Hobby plan allows max 12
// functions per deployment; the loyalty API is consolidated to 5 files).
// All 12 admin actions are merged here; dispatch on ?route. Logic is
// identical to the former api/admin/*.js files — only the entry points
// changed (old URLs: /api/admin/login, /api/admin/orders,
// /api/admin/orders/:id/deliver, /api/admin/orders/:id/cancel,
// /api/admin/claims, /api/admin/claims/:id/approve,
// /api/admin/claims/:id/reject, /api/admin/ledger, /api/admin/adjust,
// /api/admin/customers).
// New URLs:
//   POST /api/admin?route=login
//   GET  /api/admin?route=orders[&status=...]
//   POST /api/admin?route=order-deliver&id=...
//   POST /api/admin?route=order-cancel&id=...
//   GET  /api/admin?route=claims
//   POST /api/admin?route=claim-approve&id=...
//   POST /api/admin?route=claim-reject&id=...
//   GET  /api/admin?route=ledger[&limit=...]
//   POST /api/admin?route=adjust
//   GET  /api/admin?route=customers
//   POST /api/admin?route=pin-set    { customer_id | phone, pin }
//   POST /api/admin?route=pin-reset  { customer_id | phone } -> returns the new PIN once
const bcrypt = require('bcryptjs');
const { supabase } = require('./_lib/supabase');
const { requireAdmin, issueAdminToken } = require('./_lib/auth');
const { normalizePhone } = require('./_lib/otp');
const { isValidPin, hashPin, generatePin } = require('./_lib/pin');
const { readJson, requireMethod, fail, ok, safe } = require('./_lib/http');

const BAG_CODES = [
  'ZUNIA-01', 'ZUNIA-02', 'ZUNIA-03', 'ZUNIA-04', 'ZUNIA-05', 'ZUNIA-06',
  'ZUNIA-07', 'ZUNIA-08', 'ZUNIA-09', 'ZUNIA-10', 'ZUNIA-11',
];

// --- login rate-limit state (module-level, as before) ---
// Best-effort brute-force guard: 5 failed logins for one username within
// 15 minutes -> 5-minute cooldown (429 too_many_attempts). Successful login
// clears the record. In-memory only: on serverless each warm instance keeps
// its own counters and a cold start resets them, so this slows guessing
// rather than guaranteeing a lockout.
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

// --- POST /api/admin?route=login  { username, password } ---
// Checks the credentials against the ADMIN_USERNAME + ADMIN_PASSWORD_HASH
// env vars (bcrypt compare) — NOT the admin_users table. Returns a 12-hour
// admin token, or "invalid_credentials". Never reveals which field was wrong.
async function adminLogin(req, res) {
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
}

// --- GET /api/admin?route=orders  (admin Bearer, ?status=PLACED|DELIVERED_PAID|CANCELLED) ---
// Orders newest first, with customer phone/name. Admin token re-checked
// server-side on every call.
async function listOrders(req, res) {
  if (!requireMethod(req, res, 'GET')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const status = typeof req.query.status === 'string' ? req.query.status : null;
  const allowed = ['PLACED', 'DELIVERED_PAID', 'CANCELLED'];
  if (status && !allowed.includes(status)) {
    return fail(res, 400, 'invalid_status', 'status must be PLACED, DELIVERED_PAID or CANCELLED.');
  }

  const db = supabase();
  let q = db
    .from('orders')
    .select('id, order_number, bag_code, bag_name, customer_name, phone, city, address, status, points_awarded, points_awarded_at, created_at')
    .order('created_at', { ascending: false })
    .limit(500);
  if (status) q = q.eq('status', status);

  const { data, error } = await q;
  if (error) return fail(res, 500, 'server_error', 'Could not load orders.');
  return ok(res, { orders: data || [] });
}

// --- POST /api/admin?route=order-deliver&id=...  (admin Bearer) ---
// Marks the order delivered + paid and credits +300 points via the atomic
// credit_points RPC (idempotent — a second call does not credit again).
async function deliverOrder(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const id = req.query && req.query.id;
  if (!id || typeof id !== 'string') {
    return fail(res, 400, 'missing_field', 'Order id is required.');
  }

  const db = supabase();
  const { data, error } = await db.rpc('credit_points', { p_order_id: id });
  if (error) {
    const msg = error.message || '';
    if (msg.includes('order_not_found')) return fail(res, 404, 'order_not_found', 'Order not found.');
    if (msg.includes('order_cancelled')) return fail(res, 400, 'order_cancelled', 'This order was cancelled.');
    if (msg.includes('order_has_no_customer')) {
      return fail(res, 400, 'order_has_no_customer',
        'This order is not linked to a customer account yet.');
    }
    return fail(res, 500, 'server_error', 'Could not mark the order delivered.');
  }

  const { data: order } = await db
    .from('orders')
    .select('id, order_number, bag_code, bag_name, customer_name, phone, status, points_awarded, points_awarded_at, created_at')
    .eq('id', id)
    .maybeSingle();

  return ok(res, {
    order: order || null,
    points_credited: !!(data && data.points_credited),
    balance: data ? data.balance : null,
  });
}

// --- POST /api/admin?route=order-cancel&id=...  (admin Bearer) ---
// Cancels a PLACED order. A DELIVERED_PAID order is refused with
// "already_delivered" (points already credited must be reversed with an
// ADJUST entry instead, so the ledger keeps the full history).
async function cancelOrder(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const id = req.query && req.query.id;
  if (!id || typeof id !== 'string') {
    return fail(res, 400, 'missing_field', 'Order id is required.');
  }

  const db = supabase();
  const { data: order, error: fetchErr } = await db
    .from('orders')
    .select('id, order_number, status')
    .eq('id', id)
    .maybeSingle();
  if (fetchErr) return fail(res, 500, 'server_error', 'Could not load the order.');
  if (!order) return fail(res, 404, 'order_not_found', 'Order not found.');
  if (order.status === 'DELIVERED_PAID') {
    return fail(res, 400, 'already_delivered',
      'This order is already delivered and its 300 points are credited. ' +
      'Use a points adjustment to reverse them instead.');
  }
  if (order.status === 'CANCELLED') {
    return ok(res, { order, already_cancelled: true });
  }

  const { data: updated, error } = await db
    .from('orders')
    .update({ status: 'CANCELLED' })
    .eq('id', id)
    .eq('status', 'PLACED')
    .select('id, order_number, bag_code, bag_name, customer_name, phone, status, created_at')
    .maybeSingle();
  if (error) return fail(res, 500, 'server_error', 'Could not cancel the order.');
  return ok(res, { order: updated || order });
}

// --- GET /api/admin?route=claims  (admin Bearer) ---
// Claims newest first, each with its customer (phone, name, points_balance).
async function listClaims(req, res) {
  if (!requireMethod(req, res, 'GET')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const db = supabase();
  const { data, error } = await db
    .from('rewards')
    .select('id, customer_id, points_cost, status, bag_code, bag_name, delivery_fee_pkr, delivery_paid, reject_reason, created_at, decided_at, decided_by, customers(id, phone, name, points_balance)')
    .order('created_at', { ascending: false })
    .limit(500);
  if (error) return fail(res, 500, 'server_error', 'Could not load claims.');

  const claims = (data || []).map((r) => ({
    id: r.id,
    customer_id: r.customer_id,
    points_cost: r.points_cost,
    status: r.status,
    bag_code: r.bag_code,
    bag_name: r.bag_name,
    delivery_fee_pkr: r.delivery_fee_pkr,
    delivery_paid: r.delivery_paid,
    reject_reason: r.reject_reason,
    created_at: r.created_at,
    decided_at: r.decided_at,
    decided_by: r.decided_by,
    customer: r.customers
      ? {
          id: r.customers.id,
          phone: r.customers.phone,
          name: r.customers.name,
          points_balance: r.customers.points_balance,
        }
      : null,
  }));
  return ok(res, { claims });
}

// --- POST /api/admin?route=claim-approve&id=...  (admin Bearer) ---
// { bag_code, bag_name?, delivery_fee_pkr }
// Validates bag_code is one of ZUNIA-01..11 and delivery_fee_pkr is a
// non-negative integer, then calls the atomic approve_reward RPC: it re-checks
// the balance >= 1000, deducts exactly 1,000 (REDEEM ledger row) and approves
// the reward with the chosen bag + fee. Insufficient balance -> "insufficient_points".
async function approveClaim(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const id = req.query && req.query.id;
  if (!id || typeof id !== 'string') {
    return fail(res, 400, 'missing_field', 'Claim id is required.');
  }
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const bagCode = typeof body.bag_code === 'string' ? body.bag_code.trim().toUpperCase() : '';
  if (!BAG_CODES.includes(bagCode)) {
    return fail(res, 400, 'invalid_bag_code', 'bag_code must be one of ZUNIA-01..11.');
  }
  const fee = body.delivery_fee_pkr;
  if (typeof fee !== 'number' || !Number.isInteger(fee) || fee < 0) {
    return fail(res, 400, 'invalid_delivery_fee',
      'delivery_fee_pkr must be a non-negative integer (Rs).');
  }
  const bagName = typeof body.bag_name === 'string' && body.bag_name.trim()
    ? body.bag_name.trim()
    : bagCode;

  const db = supabase();
  const { data, error } = await db.rpc('approve_reward', {
    p_reward_id: id,
    p_bag_code: bagCode,
    p_bag_name: bagName,
    p_delivery_fee: fee,
  });
  if (error) {
    const msg = error.message || '';
    if (msg.includes('insufficient_points')) {
      return fail(res, 400, 'insufficient_points',
        'This customer no longer has 1,000 points. The claim cannot be approved.');
    }
    if (msg.includes('reward_not_pending')) {
      return fail(res, 400, 'reward_not_pending', 'This claim is no longer pending.');
    }
    if (msg.includes('reward_not_found')) {
      return fail(res, 404, 'reward_not_found', 'Claim not found.');
    }
    return fail(res, 500, 'server_error', 'Could not approve the claim.');
  }

  // Record who approved it (decided_by is set by the RPC's decided_at only;
  // the admin username is stored here).
  await db.from('rewards').update({ decided_by: auth.username || auth.sub }).eq('id', id);

  const { data: reward } = await db
    .from('rewards')
    .select('id, customer_id, points_cost, status, bag_code, bag_name, delivery_fee_pkr, created_at, decided_at, decided_by')
    .eq('id', id)
    .maybeSingle();

  return ok(res, { reward: reward || null, balance: data ? data.balance : null });
}

// --- POST /api/admin?route=claim-reject&id=...  (admin Bearer) ---
// { reason } — sets the claim REJECTED. No points move.
async function rejectClaim(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const id = req.query && req.query.id;
  if (!id || typeof id !== 'string') {
    return fail(res, 400, 'missing_field', 'Claim id is required.');
  }
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');
  const reason = typeof body.reason === 'string' ? body.reason.trim() : '';
  if (!reason) return fail(res, 400, 'missing_field', 'A reason is required to reject a claim.');

  const db = supabase();
  const { data: reward, error: fetchErr } = await db
    .from('rewards')
    .select('id, status')
    .eq('id', id)
    .maybeSingle();
  if (fetchErr) return fail(res, 500, 'server_error', 'Could not load the claim.');
  if (!reward) return fail(res, 404, 'reward_not_found', 'Claim not found.');
  if (reward.status !== 'PENDING') {
    return fail(res, 400, 'reward_not_pending', 'This claim is no longer pending.');
  }

  const { data: updated, error } = await db
    .from('rewards')
    .update({
      status: 'REJECTED',
      reject_reason: reason,
      decided_at: new Date().toISOString(),
      decided_by: auth.username || auth.sub,
    })
    .eq('id', id)
    .eq('status', 'PENDING')
    .select('id, customer_id, points_cost, status, bag_code, bag_name, delivery_fee_pkr, reject_reason, created_at, decided_at, decided_by')
    .maybeSingle();
  if (error) return fail(res, 500, 'server_error', 'Could not reject the claim.');
  return ok(res, { reward: updated || reward });
}

// --- GET /api/admin?route=ledger  (admin Bearer, ?limit= default 100, max 500) ---
// Ledger entries newest first, each with the customer's phone.
async function listLedger(req, res) {
  if (!requireMethod(req, res, 'GET')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  let limit = parseInt(req.query && req.query.limit, 10);
  if (!Number.isFinite(limit) || limit <= 0) limit = 100;
  limit = Math.min(limit, 500);

  const db = supabase();
  const { data, error } = await db
    .from('points_ledger')
    .select('id, customer_id, order_id, reward_id, type, points, balance_after, note, created_at, customers(id, phone, name)')
    .order('created_at', { ascending: false })
    .limit(limit);
  if (error) return fail(res, 500, 'server_error', 'Could not load the ledger.');

  const entries = (data || []).map((e) => ({
    id: e.id,
    customer_id: e.customer_id,
    order_id: e.order_id,
    reward_id: e.reward_id,
    type: e.type,
    points: e.points,
    balance_after: e.balance_after,
    note: e.note,
    created_at: e.created_at,
    customer: e.customers
      ? { id: e.customers.id, phone: e.customers.phone, name: e.customers.name }
      : null,
  }));
  return ok(res, { ledger: entries });
}

// --- POST /api/admin?route=adjust  (admin Bearer) ---
// { customer_id, points, note }
// Manual points correction. points must be a non-zero integer, note is
// required. Runs through the atomic adjust_points RPC (balance update +
// ADJUST ledger insert in one transaction, like credit_points and
// approve_reward) — a correction is always visible in history, and the
// ledger is append-only. The new balance is never allowed to go below 0.
async function adjustPoints(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const customerId = typeof body.customer_id === 'string' ? body.customer_id.trim() : '';
  const points = body.points;
  const note = typeof body.note === 'string' ? body.note.trim() : '';
  if (!customerId) return fail(res, 400, 'missing_field', 'customer_id is required.');
  if (typeof points !== 'number' || !Number.isInteger(points) || points === 0) {
    return fail(res, 400, 'invalid_points', 'points must be a non-zero integer.');
  }
  if (!note) return fail(res, 400, 'missing_field', 'A note is required for every adjustment.');

  const db = supabase();

  // Read-only pre-checks (fast 404 / friendly below-zero message). The RPC
  // re-validates everything atomically, so a concurrent adjust cannot slip
  // past these — this read never decides the outcome on its own.
  const { data: customer, error: custErr } = await db
    .from('customers')
    .select('id, phone, points_balance')
    .eq('id', customerId)
    .maybeSingle();
  if (custErr) return fail(res, 500, 'server_error', 'Could not load the customer.');
  if (!customer) return fail(res, 404, 'customer_not_found', 'Customer not found.');

  const currentBalance = customer.points_balance || 0;
  if (currentBalance + points < 0) {
    return fail(res, 400, 'balance_below_zero',
      'This adjustment would take the balance below 0 (current: ' +
        currentBalance + ').');
  }

  const { data, error } = await db.rpc('adjust_points', {
    p_customer_id: customerId,
    p_points: points,
    p_note: note + ' (by admin ' + (auth.username || auth.sub) + ')',
  });
  if (error) {
    const msg = error.message || '';
    if (msg.includes('customer_not_found')) {
      return fail(res, 404, 'customer_not_found', 'Customer not found.');
    }
    if (msg.includes('balance_below_zero')) {
      return fail(res, 400, 'balance_below_zero',
        'This adjustment would take the balance below 0 (current: ' +
          currentBalance + ').');
    }
    if (msg.includes('invalid_points') || msg.includes('invalid_note')) {
      return fail(res, 400, 'invalid_points', 'points must be a non-zero integer with a note.');
    }
    return fail(res, 500, 'server_error', 'Could not record the adjustment.');
  }

  const { data: entry } = await db
    .from('points_ledger')
    .select('id, customer_id, type, points, balance_after, note, created_at')
    .eq('id', data.ledger_entry_id)
    .maybeSingle();

  return ok(res, {
    ledger_entry: entry || null,
    customer: { id: customer.id, phone: customer.phone, points_balance: data.balance },
  });
}

// --- GET /api/admin?route=customers  (admin Bearer) ---
// Customer list for the admin dashboard (used by the adjust form and the
// PIN panel). Only id, phone, name, points_balance, created_at and pin_set
// (whether a login PIN exists) — never the PIN hash, never a plain PIN.
// The hash itself is never fetched: the main query selects only the
// response columns, and a second id-only query filtered on
// pin_hash IS NOT NULL supplies the pin_set booleans.
async function listCustomers(req, res) {
  if (!requireMethod(req, res, 'GET')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const db = supabase();
  const { data, error } = await db
    .from('customers')
    .select('id, phone, name, points_balance, created_at')
    .order('created_at', { ascending: false })
    .limit(500);
  if (error) return fail(res, 500, 'server_error', 'Could not load customers.');
  const { data: withPin, error: pinError } = await db
    .from('customers')
    .select('id')
    .not('pin_hash', 'is', null);
  if (pinError) return fail(res, 500, 'server_error', 'Could not load customers.');
  const pinSetIds = new Set((withPin || []).map((r) => r.id));
  // Name fallback: rows created before names were stored (e.g. by PIN reset)
  // have name NULL — show the name from the customer's latest order instead.
  // Fail-open: if this read fails, names just stay as stored.
  const { data: orderNames } = await db
    .from('orders')
    .select('customer_id, customer_name, created_at')
    .not('customer_id', 'is', null)
    .not('customer_name', 'is', null)
    .order('created_at', { ascending: false })
    .limit(500);
  const latestNameById = new Map();
  (orderNames || []).forEach((o) => {
    if (!latestNameById.has(o.customer_id)) latestNameById.set(o.customer_id, o.customer_name);
  });
  const customers = (data || []).map((c) => ({
    id: c.id,
    phone: c.phone,
    name: c.name || latestNameById.get(c.id) || null,
    points_balance: c.points_balance,
    created_at: c.created_at,
    pin_set: pinSetIds.has(c.id),
  }));
  return ok(res, { customers });
}

// --- PIN helpers: find a customer by id or phone, creating the row by phone
// when it does not exist yet (an ordering customer always has a row — see
// api/orders.js — but a PIN can also be set ahead of the first order).
async function findOrCreateCustomerByPhone(db, phone) {
  const { data: existing } = await db
    .from('customers')
    .select('id, phone, name, points_balance, created_at')
    .eq('phone', phone)
    .maybeSingle();
  if (existing) return { customer: existing, created: false };
  const { data: created, error } = await db
    .from('customers')
    .insert({ phone })
    .select('id, phone, name, points_balance, created_at')
    .single();
  if (error) {
    // Race: another call created the row first — re-read it.
    if (error.code === '23505') {
      const { data: raced } = await db
        .from('customers')
        .select('id, phone, name, points_balance, created_at')
        .eq('phone', phone)
        .maybeSingle();
      if (raced) return { customer: raced, created: false };
    }
    return { error };
  }
  return { customer: created, created: true };
}

async function resolvePinCustomer(db, body) {
  const customerId = typeof body.customer_id === 'string' ? body.customer_id.trim() : '';
  const phone = normalizePhone(body.phone);
  if (customerId) {
    const { data, error } = await db
      .from('customers')
      .select('id, phone, name, points_balance, created_at')
      .eq('id', customerId)
      .maybeSingle();
    if (error) return { error };
    if (!data) return { notFound: true };
    return { customer: data };
  }
  if (!phone) return { badRequest: true };
  return findOrCreateCustomerByPhone(db, phone);
}

// --- POST /api/admin?route=pin-set  (admin Bearer) ---
// { customer_id OR phone, pin } — sets (or replaces) a customer's 4-digit
// login PIN. Stores only the bcrypt hash; also clears any lockout so a
// locked customer can log in with the new PIN right away. The PIN is never
// returned and never logged.
async function setPin(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');
  const pin = typeof body.pin === 'string' ? body.pin.trim() : '';
  if (!isValidPin(pin)) {
    return fail(res, 400, 'invalid_pin', 'PIN must be exactly 4 digits.');
  }

  const db = supabase();
  const resolved = await resolvePinCustomer(db, body);
  if (resolved.error) return fail(res, 500, 'server_error', 'Could not load the customer.');
  if (resolved.notFound) return fail(res, 404, 'customer_not_found', 'Customer not found.');
  if (resolved.badRequest) {
    return fail(res, 400, 'missing_field', 'customer_id or a valid phone is required.');
  }

  const pinHash = await hashPin(pin);
  const { error: updErr } = await db
    .from('customers')
    .update({ pin_hash: pinHash, failed_login_attempts: 0, locked_until: null })
    .eq('id', resolved.customer.id);
  if (updErr) return fail(res, 500, 'server_error', 'Could not set the PIN.');

  return ok(res, {
    customer: {
      id: resolved.customer.id,
      phone: resolved.customer.phone,
      name: resolved.customer.name,
      points_balance: resolved.customer.points_balance,
      pin_set: true,
    },
  });
}

// --- POST /api/admin?route=pin-reset  (admin Bearer) ---
// { customer_id OR phone } — generates a random 4-digit PIN, stores only
// its bcrypt hash, clears any lockout, and returns the plain PIN ONCE in
// the response so the admin can share it with the customer on the existing
// WhatsApp order chat. The plain PIN is never logged and never stored —
// after this response, the only copy is the one the admin just saw.
async function resetPin(req, res) {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const db = supabase();
  const resolved = await resolvePinCustomer(db, body);
  if (resolved.error) return fail(res, 500, 'server_error', 'Could not load the customer.');
  if (resolved.notFound) return fail(res, 404, 'customer_not_found', 'Customer not found.');
  if (resolved.badRequest) {
    return fail(res, 400, 'missing_field', 'customer_id or a valid phone is required.');
  }

  const pin = generatePin();
  const pinHash = await hashPin(pin);
  const { error: updErr } = await db
    .from('customers')
    .update({ pin_hash: pinHash, failed_login_attempts: 0, locked_until: null })
    .eq('id', resolved.customer.id);
  if (updErr) return fail(res, 500, 'server_error', 'Could not reset the PIN.');

  return ok(res, {
    pin,
    customer: {
      id: resolved.customer.id,
      phone: resolved.customer.phone,
      name: resolved.customer.name,
      points_balance: resolved.customer.points_balance,
      pin_set: true,
    },
  });
}

module.exports = safe(async (req, res) => {
  const route = req.query && req.query.route;
  switch (route) {
    case 'login': return adminLogin(req, res);
    case 'orders': return listOrders(req, res);
    case 'order-deliver': return deliverOrder(req, res);
    case 'order-cancel': return cancelOrder(req, res);
    case 'claims': return listClaims(req, res);
    case 'claim-approve': return approveClaim(req, res);
    case 'claim-reject': return rejectClaim(req, res);
    case 'ledger': return listLedger(req, res);
    case 'adjust': return adjustPoints(req, res);
    case 'customers': return listCustomers(req, res);
    case 'pin-set': return setPin(req, res);
    case 'pin-reset': return resetPin(req, res);
    default:
      return fail(res, 400, 'invalid_route',
        'route must be login, orders, order-deliver, order-cancel, claims, ' +
        'claim-approve, claim-reject, ledger, adjust, customers, pin-set or pin-reset.');
  }
});
