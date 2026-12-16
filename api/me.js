// GET /api/me  (customer Bearer token)
// Returns the logged-in customer's balance, points still needed for the next
// free bag, their orders and their rewards. Never returns another customer's data.
const { supabase } = require('./_lib/supabase');
const { requireCustomer } = require('./_lib/auth');
const { REDEEM_THRESHOLD } = require('./_lib/otp');
const { requireMethod, fail, ok, safe } = require('./_lib/http');

module.exports = safe(async (req, res) => {
  if (!requireMethod(req, res, 'GET')) return;
  const auth = requireCustomer(req);
  if (!auth) {
    return fail(res, 401, 'unauthorized', 'Please log in to view your loyalty account.');
  }

  const db = supabase();
  const { data: customer, error: custErr } = await db
    .from('customers')
    .select('id, phone, name, points_balance, created_at')
    .eq('id', auth.sub)
    .maybeSingle();
  if (custErr) return fail(res, 500, 'server_error', 'Could not load your account.');
  if (!customer) return fail(res, 401, 'unauthorized', 'Account not found. Please log in again.');

  const [ordersRes, rewardsRes] = await Promise.all([
    db.from('orders')
      .select('id, order_number, bag_code, bag_name, status, points_awarded, created_at')
      .eq('customer_id', customer.id)
      .order('created_at', { ascending: false }),
    db.from('rewards')
      .select('id, status, bag_code, bag_name, delivery_fee_pkr, created_at, decided_at, reject_reason')
      .eq('customer_id', customer.id)
      .order('created_at', { ascending: false }),
  ]);
  if (ordersRes.error || rewardsRes.error) {
    return fail(res, 500, 'server_error', 'Could not load your history.');
  }

  const balance = customer.points_balance || 0;
  return ok(res, {
    customer: {
      id: customer.id,
      phone: customer.phone,
      name: customer.name,
      points_balance: balance,
    },
    points_balance: balance,
    points_needed: Math.max(0, REDEEM_THRESHOLD - balance),
    orders: ordersRes.data || [],
    rewards: rewardsRes.data || [],
  });
});
