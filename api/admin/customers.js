// GET /api/admin/customers  (admin Bearer)
// Customer list for the admin dashboard (used by the adjust form).
// Only id, phone, name, points_balance and created_at — no addresses.
const { supabase } = require('../_lib/supabase');
const { requireAdmin } = require('../_lib/auth');
const { requireMethod, fail, ok, safe } = require('../_lib/http');

module.exports = safe(async (req, res) => {
  if (!requireMethod(req, res, 'GET')) return;
  const auth = requireAdmin(req);
  if (!auth) return fail(res, 401, 'unauthorized', 'Admin login required.');

  const db = supabase();
  const { data, error } = await db
    .from('customers')
    .select('id, phone, name, points_balance, created_at')
    .order('created_at', { ascending: false })
    .limit(500);
  if (error) return fail(res, 500, 'server_error', 'Could not load customers.');
  return ok(res, { customers: data || [] });
});
