// Shared HTTP helpers for the Vercel Serverless Functions.
// Every route answers JSON: success { ok: true, ... },
// error { ok: false, error: "code", message: "..." } with a proper status.
function send(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.end(JSON.stringify(body));
}

function ok(res, data) {
  send(res, 200, Object.assign({ ok: true }, data || {}));
}

function fail(res, status, code, message) {
  send(res, status, { ok: false, error: code, message: message || code });
}

// Parse a JSON request body. Returns {} for an empty body, null on bad JSON.
function readJson(req) {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) req.destroy(); // 1MB cap
    });
    req.on('end', () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (_) {
        resolve(null);
      }
    });
    req.on('error', () => resolve(null));
  });
}

// Only allow the given HTTP method; otherwise 405.
function requireMethod(req, res, method) {
  if (req.method !== method) {
    fail(res, 405, 'method_not_allowed', 'Use ' + method);
    return false;
  }
  return true;
}

// Wrap a handler so an unexpected throw becomes a clean 500 JSON response
// instead of an unhandled crash (the checkout calls /api/orders/record
// best-effort and must never see a raw crash).
function safe(handler) {
  return async (req, res) => {
    try {
      await handler(req, res);
    } catch (err) {
      console.error(err);
      fail(res, 500, 'server_error', 'Something went wrong. Please try again.');
    }
  };
}

module.exports = { send, ok, fail, readJson, requireMethod, safe };
