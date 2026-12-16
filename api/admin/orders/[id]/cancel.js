// POST /api/admin/orders/[id]/cancel  (admin Bearer)
// Cancels a PLACED order. A DELIVERED_PAID order is refused with
// "already_delivered" (points already credited must be reversed with an
// ADJUST entry instead, so the ledger keeps the full history).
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
});
