// POST /api/orders  (NO auth — called by the checkout, best-effort)
// ONE Serverless Function (was api/orders/record.js — merged 16 Dec 2026 so
// the deployment stays under Vercel's 12-function Hobby limit). Logic is
// identical; only the URL changed from /api/orders/record to /api/orders.
// One call per ORDER (not per bag line):
// { order_number, customer_name, phone, city, address,
//   lines: [{ bag_code, bag_name }, ...] }
// Stores one row per bag line, keyed UNIQUE(order_number, bag_code), so a
// multi-bag order keeps every bag. Idempotent per line: re-recording the
// same order returns the existing rows and never inserts duplicates.
// Backward compatible: a single-line payload
// { order_number, bag_code, bag_name, ... } is treated as a one-line order.
// An order number alone earns NO points — points are credited only when the
// admin marks the order delivered + paid.
// This handler must never throw an unhandled error to the checkout.
const { supabase } = require('./_lib/supabase');
const { normalizePhone } = require('./_lib/otp');
const { readJson, requireMethod, fail, ok, safe } = require('./_lib/http');

const BAG_CODES = [
  'ZUNIA-01', 'ZUNIA-02', 'ZUNIA-03', 'ZUNIA-04', 'ZUNIA-05', 'ZUNIA-06',
  'ZUNIA-07', 'ZUNIA-08', 'ZUNIA-09', 'ZUNIA-10', 'ZUNIA-11',
];

const ROW_FIELDS =
  'id, order_number, bag_code, bag_name, status, points_awarded, created_at';

module.exports = safe(async (req, res) => {
  if (!requireMethod(req, res, 'POST')) return;
  const body = await readJson(req);
  if (body === null) return fail(res, 400, 'invalid_json', 'Body must be JSON.');

  const orderNumber = typeof body.order_number === 'string' ? body.order_number.trim() : '';
  const customerName = typeof body.customer_name === 'string' ? body.customer_name.trim() : null;
  const phone = normalizePhone(body.phone);
  const city = typeof body.city === 'string' ? body.city.trim() : null;
  const address = typeof body.address === 'string' ? body.address.trim() : null;

  // Lines: prefer the lines array; fall back to the legacy single-line fields.
  let rawLines = [];
  if (Array.isArray(body.lines) && body.lines.length > 0) {
    rawLines = body.lines;
  } else if (typeof body.bag_code === 'string') {
    rawLines = [{ bag_code: body.bag_code, bag_name: body.bag_name }];
  }

  if (!orderNumber) return fail(res, 400, 'missing_field', 'order_number is required.');
  if (rawLines.length === 0) {
    return fail(res, 400, 'missing_field', 'lines (or bag_code) is required.');
  }
  if (!phone) {
    return fail(res, 400, 'invalid_phone',
      'Enter a valid Pakistani mobile number (03XXXXXXXXX).');
  }

  // Validate + normalise lines, deduping by bag_code (a cart holds one line
  // per bag; a repeated code in one payload is one row, not two).
  const lines = [];
  const seenCodes = new Set();
  for (const raw of rawLines) {
    if (!raw || typeof raw !== 'object') {
      return fail(res, 400, 'invalid_bag_code', 'Each line needs a bag_code.');
    }
    const bagCode = typeof raw.bag_code === 'string' ? raw.bag_code.trim().toUpperCase() : '';
    const bagName = typeof raw.bag_name === 'string' ? raw.bag_name.trim() : '';
    if (!BAG_CODES.includes(bagCode)) {
      return fail(res, 400, 'invalid_bag_code', 'bag_code must be one of ZUNIA-01..11.');
    }
    if (!bagName) return fail(res, 400, 'missing_field', 'bag_name is required for every line.');
    if (seenCodes.has(bagCode)) continue;
    seenCodes.add(bagCode);
    lines.push({ bag_code: bagCode, bag_name: bagName });
  }

  const db = supabase();

  // Existing rows for this order (idempotency is per line, not per order).
  const { data: existingRows } = await db
    .from('orders')
    .select(ROW_FIELDS)
    .eq('order_number', orderNumber)
    .in('bag_code', lines.map((l) => l.bag_code));
  const existingByCode = new Map(
    (existingRows || []).map((r) => [r.bag_code, r])
  );

  const missing = lines.filter((l) => !existingByCode.has(l.bag_code));

  if (missing.length > 0) {
    // Create the customer row by phone if it does not exist yet (idempotent
    // upsert on the phone unique key), so the admin sees every ordering
    // customer and can set their login PIN at delivery time. Every order
    // row is then linked to that customer. The checkout name is stored too
    // (only when given — never overwrite a stored name with null).
    let customerId = null;
    const { data: upserted, error: upsertErr } = await db
      .from('customers')
      .upsert({ phone, ...(customerName ? { name: customerName } : {}) }, { onConflict: 'phone' })
      .select('id')
      .single();
    if (!upsertErr && upserted) {
      customerId = upserted.id;
    } else {
      // Fallback: re-read the row (a concurrent upsert may have won).
      const { data: customer } = await db
        .from('customers')
        .select('id')
        .eq('phone', phone)
        .maybeSingle();
      if (customer) customerId = customer.id;
    }

    const { data: inserted, error } = await db
      .from('orders')
      .insert(missing.map((l) => ({
        order_number: orderNumber,
        customer_id: customerId,
        bag_code: l.bag_code,
        bag_name: l.bag_name,
        customer_name: customerName,
        phone,
        city,
        address,
        status: 'PLACED',
      })))
      .select(ROW_FIELDS);

    if (error) {
      // A race on UNIQUE(order_number, bag_code) -> re-read the rows that won.
      if (error.code === '23505') {
        const { data: raced } = await db
          .from('orders')
          .select(ROW_FIELDS)
          .eq('order_number', orderNumber)
          .in('bag_code', lines.map((l) => l.bag_code));
        const rows = orderRowsInLineOrder(lines, raced || []);
        return ok(res, {
          order: rows[0] || null,
          orders: rows,
          already_recorded: rows.length === lines.length,
        });
      }
      return fail(res, 500, 'server_error', 'Could not record the order.');
    }
    for (const row of inserted || []) existingByCode.set(row.bag_code, row);
  }

  const rows = orderRowsInLineOrder(lines, Array.from(existingByCode.values()));
  return ok(res, {
    order: rows[0] || null,
    orders: rows,
    already_recorded: missing.length === 0,
  });
});

// Return the stored rows in the order the checkout listed the lines.
function orderRowsInLineOrder(lines, rows) {
  const byCode = new Map(rows.map((r) => [r.bag_code, r]));
  return lines.map((l) => byCode.get(l.bag_code)).filter(Boolean);
}
