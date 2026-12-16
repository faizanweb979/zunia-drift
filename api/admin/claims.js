// GET /api/admin/claims  (admin Bearer)
// Claims newest first, each with its customer (phone, name, points_balance).
const { supabase } = require('../_lib/supabase');
const { requireAdmin } = require('../_lib/auth');
const { requireMethod, fail, ok, safe } = require('../_lib/http');

module.exports = safe(async (req, res) => {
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
});
