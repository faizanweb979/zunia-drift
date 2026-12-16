// POST /api/claims  (customer Bearer token)
// Creates a PENDING claim for a free bag — only if the customer's balance is
// >= 1,000 AND they have no PENDING claim already. Deducts NOTHING yet;
// the 1,000 points are deducted only when the admin approves (approve_reward
// re-checks the balance inside a transaction).
const { supabase } = require('./_lib/supabase');
const { requireCustomer } = require('./_lib/auth');
const { REDEEM_THRESHOLD } = require('./_lib/otp');
const { requireMethod, fail, ok, safe } = require('./_lib/http');

module.exports = safe(async (req, res) => {
  if (!requireMethod(req, res, 'POST')) return;
  const auth = requireCustomer(req);
  if (!auth) {
    return fail(res, 401, 'unauthorized', 'Please log in to claim a free bag.');
  }

  const db = supabase();
  const { data: customer, error: custErr } = await db
    .from('customers')
    .select('id, points_balance')
    .eq('id', auth.sub)
    .maybeSingle();
  if (custErr) return fail(res, 500, 'server_error', 'Could not load your account.');
  if (!customer) return fail(res, 401, 'unauthorized', 'Account not found. Please log in again.');

  // Never trust a balance sent by the client — read it from the server.
  if ((customer.points_balance || 0) < REDEEM_THRESHOLD) {
    return fail(res, 400, 'insufficient_points',
      'You need 1,000 points to claim a free bag. You have ' +
        (customer.points_balance || 0) + '.');
  }

  const { data: pending, error: pendErr } = await db
    .from('rewards')
    .select('id')
    .eq('customer_id', customer.id)
    .eq('status', 'PENDING')
    .limit(1);
  if (pendErr) return fail(res, 500, 'server_error', 'Could not check your claims.');
  if (pending && pending.length > 0) {
    return fail(res, 400, 'claim_pending',
      'You already have a free-bag claim waiting for approval.');
  }

  const { data: reward, error: insErr } = await db
    .from('rewards')
    .insert({ customer_id: customer.id, points_cost: REDEEM_THRESHOLD, status: 'PENDING' })
    .select('id, status, points_cost, created_at')
    .single();
  if (insErr) return fail(res, 500, 'server_error', 'Could not create your claim.');

  return ok(res, { reward });
});
