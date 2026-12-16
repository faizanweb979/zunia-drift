// POST /api/admin/claims/[id]/approve  (admin Bearer)
// { bag_code, bag_name?, delivery_fee_pkr }
// Validates bag_code is one of ZUNIA-01..11 and delivery_fee_pkr is a
// non-negative integer, then calls the atomic approve_reward RPC: it re-checks
// the balance >= 1000, deducts exactly 1,000 (REDEEM ledger row) and approves
// the reward with the chosen bag + fee. Insufficient balance -> "insufficient_points".
const { supabase } = require('../../../_lib/supabase');
const { requireAdmin } = require('../../../_lib/auth');
const { readJson, requireMethod, fail, ok, safe } = require('../../../_lib/http');

const BAG_CODES = [
  'ZUNIA-01', 'ZUNIA-02', 'ZUNIA-03', 'ZUNIA-04', 'ZUNIA-05', 'ZUNIA-06',
  'ZUNIA-07', 'ZUNIA-08', 'ZUNIA-09', 'ZUNIA-10', 'ZUNIA-11',
];

module.exports = safe(async (req, res) => {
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
});
