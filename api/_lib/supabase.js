// Shared Supabase client (service role — server-side only, bypasses RLS).
// Env: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY. Never expose the service key
// to the browser; the frontend talks to these API routes, never to Supabase.
const { createClient } = require('@supabase/supabase-js');

let client = null;

function supabase() {
  if (!client) {
    const url = process.env.SUPABASE_URL;
    const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
    if (!url || !key) {
      throw new Error('supabase_not_configured');
    }
    client = createClient(url, key, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
  }
  return client;
}

module.exports = { supabase };
