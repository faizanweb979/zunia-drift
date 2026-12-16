// POST /api/admin/orders/[id]/deliver  (admin Bearer)
// Marks the order delivered + paid and credits +300 points via the atomic
// credit_points RPC (idempotent — a second call does not credit again).
const { supabase } = require('../../../_lib/supabase');
const { requireAdmin } = require('../../../_lib/auth');
const { requireMethod, fail, ok, safe } = require('../../../_lib/http');

module.exports = safe(async (req, res) => {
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
});
