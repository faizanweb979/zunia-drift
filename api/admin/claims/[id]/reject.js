// POST /api/admin/claims/[id]/reject  (admin Bearer)
// { reason } — sets the claim REJECTED. No points move.
const { supabase } = require('../../../_lib/supabase');
const { requireAdmin } = require('../../../_lib/auth');
const { readJson, requireMethod, fail, ok, safe } = require('../../../_lib/http');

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
});
