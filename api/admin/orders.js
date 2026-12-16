// GET /api/admin/orders  (admin Bearer, ?status=PLACED|DELIVERED_PAID|CANCELLED)
// Orders newest first, with customer phone/name. Admin token re-checked
// server-side on every call.
const { supabase } = require('../_lib/supabase');
const { requireAdmin } = require('../_lib/auth');
const { requireMethod, fail, ok, safe } = require('../_lib/http');

module.exports = safe(async (req, res) => {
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
});
