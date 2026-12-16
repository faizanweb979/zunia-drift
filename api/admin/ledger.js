// GET /api/admin/ledger  (admin Bearer, ?limit= default 100, max 500)
// Ledger entries newest first, each with the customer's phone.
const { supabase } = require('../_lib/supabase');
const { requireAdmin } = require('../_lib/auth');
const { requireMethod, fail, ok, safe } = require('../_lib/http');

module.exports = safe(async (req, res) => {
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
});
