// POST /api/admin/adjust  (admin Bearer)
// { customer_id, points, note }
// Manual points correction. points must be a non-zero integer, note is
// required. Runs through the atomic adjust_points RPC (balance update +
// ADJUST ledger insert in one transaction, like credit_points and
// approve_reward) — a correction is always visible in history, and the
// ledger is append-only. The new balance is never allowed to go below 0.
const { supabase } = require('../_lib/supabase');
const { requireAdmin } = require('../_lib/auth');
const { readJson, requireMethod, fail, ok, safe } = require('../_lib/http');

module.exports = safe(async (req, res) => {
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
});
