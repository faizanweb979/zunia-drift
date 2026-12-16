# ZUNIA Loyalty Points System — Design (v2, locked rules 15 Dec 2026)

Status: BUILT 16 Dec 2026 — code complete, independent re-QA SHIP (52/52 checks pass,
0 defects). NOT YET LIVE — the parent pushes it. The backend needs Supabase +
Vercel env vars before it works live (see loyalty-README.md). PIN login
replaced the WhatsApp OTP login 16 Dec 2026 (OTP abandoned: Meta charges
~$0.015/message and needs a payment method, so it could never be free).
Implementation notes vs this doc: orders/record accepts ONE payload with
`lines:[{bag_code,bag_name}]` (one row per line, UNIQUE(order_number, bag_code));
credit_points is order-level (+300 once per order even for multi-bag orders);
a third atomic SQL function `adjust_points` was added for admin adjustments;
admin login has a best-effort in-memory rate limit. Admin credentials live in
Vercel env vars (ADMIN_USERNAME + ADMIN_PASSWORD_HASH), never in the repo.
Live site this plugs into: https://zunia-drift.vercel.app/ (repo faizanweb979/zunia-drift).
The site today is one static page — no backend, no database, no login, no stored
orders. Orders exist only as a WhatsApp message. Everything below is ADDITIVE:
the existing design, wheel, rail, checkout and WhatsApp flow are untouched.

## Locked rules (Faizan, 15 Dec 2026)

- **R1 — Earn:** every successfully delivered AND paid order earns exactly **300 points**,
  regardless of order price or bargaining (Rs 1,500 or Rs 1,000 — same 300).
- **R2 — Redeem threshold:** a customer can claim a free bag after reaching **1,000 points**.
  3 orders = 900 (not enough). 4 orders = 1,200 (enough). Claiming deducts exactly
  1,000 points; the remainder stays (e.g. 1,200 → 200 left).
- **R3 — Admin picks the bag:** the customer claims "a free bag" — they do NOT choose
  which one. The admin selects any available handbag from the 11-bag catalog at
  approval time. If a bag is unavailable, the admin picks another before approving.
- **R4 — Admin approval only:** only admin-approved rewards are processed. A claim is
  PENDING until the admin approves (with bag selected) or rejects it. Nothing ships
  on a claim alone.
- **R5 — No expiry:** points never expire. No expiry job, no expiry column logic.
- **R6 — Delivery on free bags:** the customer pays delivery charges for free reward
  orders. The reward itself (the bag) is free; delivery is charged. (OPEN INPUT:
  the standard delivery fee amount — Faizan to set, e.g. a flat Rs amount.)

## Business math — read before building (flagged, not decided for him)

- Free bag after 4 orders. At Rs 1,500/order: Rs 6,000 of sales → Rs 1,500 bag free
  = **25% give-back**. At bargained Rs 1,000/order: Rs 4,000 of sales → same bag
  = **37.5% give-back**.
- For comparison: threshold 1,500 = free bag after 5 orders = 20% (30% bargained).
  Threshold 3,000 = free bag after 10 orders = 10% (15% bargained).
- Faizan confirmed 1,000 on 15 Dec, then LOCKED it 16 Dec 2026 ("Keep 1,000 — free bag
  every 4 orders"): a free bag after 4 orders = ~25% give-back at Rs 1,500,
  ~37.5% at a bargained Rs 1,000. That is the accepted cost; do not re-ask.

## How it works (flows)

### Customer earns points
1. Customer orders on the site as today (WhatsApp checkout, COD). One small addition:
   the site also saves the order in the backend (best-effort; if that call fails the
   WhatsApp order still goes through — WhatsApp is the real order channel).
2. Order sits as PLACED. No points yet — an order number alone earns nothing,
   because today anyone can generate one without ordering or paying.
3. Faizan or Zain marks the order DELIVERED + PAID in the admin dashboard.
   The backend then credits +300 points automatically (one ledger entry).
4. Customer sees the +300 on their loyalty page.

### Customer claims a free bag
1. Loyalty page shows balance, order history, past rewards. Claim button is enabled
   only at balance >= 1,000; otherwise it shows how many points are still needed.
2. Customer taps "Claim free bag" → a claim is created as PENDING. No points are
   deducted yet. Only one PENDING claim per customer at a time.
3. Admin opens the claim, selects any available bag from the catalog, confirms the
   delivery fee, and approves — OR rejects with a reason.
4. On approval (inside one database transaction): 1,000 points are deducted from
   the customer's balance (ledger entry REDEEM, -1,000), the reward becomes
   APPROVED with the chosen bag + delivery fee, and the reward order is created.
   The customer is told the bag + delivery fee and pays delivery on delivery (COD,
   same as normal orders). Admin marks it FULFILLED once handed over.
5. On rejection: no points move; the customer is told why and can claim again later.

### Admin adjustments
- If a delivered order is later returned/cancelled, the admin can post a manual
  ADJUST ledger entry (e.g. -300 with a note). Adjustments are ledger entries like
  everything else — never a silent edit of a balance number.

## Customer page (new file: loyalty.html on the Drift site)

- Balance (big, clear), points still needed for the next free bag, progress bar.
- Order history: each order with status (Placed / Delivered +300 / Cancelled).
- Rewards: past claims with status (Pending / Approved / Rejected / Fulfilled).
- Claim button (enabled only at >= 1,000 and with no claim already pending).
- Login: phone number + 4-digit PIN set by the admin (see "Backend" below).
  No passwords for customers to invent, no codes sent anywhere. One account
  per phone number. This is also the identity the order is linked to.

## Admin dashboard (new protected page: admin.html, or a small separate admin view)

- Orders list: all orders with customer, bag, phone, status. One tap:
  "Mark delivered + paid" (credits +300) / "Cancel".
- Claims list: pending claims with customer balance. Approve flow: pick a bag from
  the 11-bag catalog dropdown, confirm delivery fee, approve. Or reject + reason.
- Points ledger: every earn/redeem/adjust entry with date and note.
- Admin login: one admin account, password + server-side session. The dashboard
  is never a public page.

## Backend (new — the site has none today)

- **Hosting:** Vercel Serverless Functions inside the same zunia-drift project.
  The static site stays static; the functions are separate endpoints.
- **Database:** Supabase (free tier is enough at this size) — Postgres.
- **Auth:** phone + 4-digit PIN for customers (no passwords, no codes).
  PINs are set ONLY by the admin in the dashboard (never self-set on first
  login — that would let anyone claim any phone number) and shared with the
  customer on the existing WhatsApp order chat. Stored only as a bcrypt hash
  (cost 10) in `customers.pin_hash`; the plain PIN is returned exactly once,
  by the admin "Reset PIN" response, and never logged. A customer can change
  their own PIN after logging in (current PIN required). 5 wrong PINs lock
  the account for 15 minutes (`failed_login_attempts`, `locked_until`);
  setting/resetting a PIN clears the lock. Admin: password login.
- **Endpoints (only these — 5 Serverless Functions total, under Vercel's
  12-function Hobby limit; consolidated 16 Dec 2026 after a 15-function
  deploy failed at the deploy step):**
  - `POST /api/auth?step=login` { phone, pin } → 7-day customer token.
    Errors: invalid_phone, invalid_pin (bad format or wrong PIN),
    pin_not_set (no PIN yet — ask Faizan/Zain on WhatsApp), account_locked
    (429, 5 wrong PINs → 15 min lock).
  - `POST /api/auth?step=change-pin` { old_pin, new_pin } → customer Bearer
    token required; current PIN must match.
  - `GET /api/me` → balance, orders, rewards for the logged-in customer.
  - `POST /api/orders` { order_number, bag_code, name, phone, city, address }
    → creates a PLACED order (called by the checkout, best-effort). Creates
    the customer row by phone if missing, so the admin can set their PIN.
  - `POST /api/claims` → creates a PENDING claim (only if balance >= 1,000 and no
    claim already pending).
  - Admin (all in `api/admin.js`, dispatch on `?route=`): `POST /api/admin?route=login`,
    `GET /api/admin?route=orders`, `POST /api/admin?route=order-deliver&id=...`,
    `POST /api/admin?route=order-cancel&id=...`, `GET /api/admin?route=claims`,
    `POST /api/admin?route=claim-approve&id=...` { bag_code, delivery_fee_pkr },
    `POST /api/admin?route=claim-reject&id=...` { reason },
    `GET /api/admin?route=ledger`, `POST /api/admin?route=adjust`
    { customer_id, points, note }, `GET /api/admin?route=customers`
    (includes `pin_set` per customer, never the hash),
    `POST /api/admin?route=pin-set` { customer_id | phone, pin },
    `POST /api/admin?route=pin-reset` { customer_id | phone } → returns the
    new random 4-digit PIN once, so the admin can share it on WhatsApp.

## Database structure

```sql
customers
  id            uuid PK
  phone         text UNIQUE NOT NULL        -- E.164, e.g. 923209020941; one account per phone
  name          text
  points_balance int NOT NULL DEFAULT 0    -- cached total; ledger is source of truth
  pin_hash      text                        -- bcrypt hash (cost 10) of the 4-digit login PIN; NULL = no PIN set yet
  failed_login_attempts int NOT NULL DEFAULT 0  -- wrong-PIN counter; 5 -> locked 15 min
  locked_until  timestamptz                 -- NULL = not locked
  created_at    timestamptz DEFAULT now()

orders
  id              uuid PK
  order_number    text UNIQUE NOT NULL      -- ZN-xxxxxx from the checkout
  customer_id     uuid REFERENCES customers -- linked by phone; null until matched
  bag_code        text NOT NULL             -- ZUNIA-01..11
  bag_name        text NOT NULL
  customer_name   text
  phone           text NOT NULL
  city            text
  address         text
  status          text NOT NULL DEFAULT 'PLACED'
                    -- PLACED | DELIVERED_PAID | CANCELLED
  points_awarded  boolean NOT NULL DEFAULT false  -- +300 credited exactly once
  points_awarded_at timestamptz
  created_at      timestamptz DEFAULT now()

points_ledger  (append-only; never UPDATE or DELETE rows)
  id            uuid PK
  customer_id   uuid REFERENCES customers NOT NULL
  order_id      uuid REFERENCES orders       -- set for EARN entries
  reward_id     uuid REFERENCES rewards      -- set for REDEEM entries
  type          text NOT NULL                -- EARN | REDEEM | ADJUST
  points        int NOT NULL                 -- +300 | -1000 | +/-adjust
  balance_after int NOT NULL
  note          text
  created_at    timestamptz DEFAULT now()

rewards  (claims)
  id              uuid PK
  customer_id     uuid REFERENCES customers NOT NULL
  points_cost     int NOT NULL DEFAULT 1000
  status          text NOT NULL DEFAULT 'PENDING'
                    -- PENDING | APPROVED | REJECTED | FULFILLED
  bag_code        text          -- NULL until admin selects at approval
  bag_name        text
  delivery_fee_pkr int          -- set by admin at approval (Faizan to set standard fee)
  delivery_paid   boolean NOT NULL DEFAULT false
  reject_reason   text
  created_at      timestamptz DEFAULT now()
  decided_at      timestamptz
  decided_by      text          -- admin id

admin_users
  id            uuid PK
  username      text UNIQUE NOT NULL
  password_hash text NOT NULL   -- bcrypt; never store plain text
  created_at    timestamptz DEFAULT now()

otps  (UNUSED since 16 Dec 2026 — the WhatsApp OTP login was removed; the
  table is left in place, harmless. No code reads or writes it.)
  phone         text NOT NULL
  code_hash     text NOT NULL
  expires_at    timestamptz NOT NULL
  attempts      int NOT NULL DEFAULT 0
  created_at    timestamptz DEFAULT now()
```

## Security rules (why this design is safe)

1. **Points live only on the server.** The browser never decides a balance. A
   customer editing localStorage or page JS cannot create points — the ledger only
   changes through the backend, and EARN entries only come from the admin marking
   an order delivered + paid.
2. **An order number earns nothing by itself.** Points credit only on the admin's
   delivered+paid action, and `points_awarded` blocks double-crediting the same
   order. Fake orders placed without payment never reach that step.
3. **Redemption is checked twice** — at claim time (balance >= 1,000, no pending
   claim) AND at approval time inside a transaction (balance re-checked, points
   deducted atomically). Two simultaneous claims cannot both succeed.
4. **Admin-only actions are server-checked.** The dashboard being hidden is not
   the protection; every admin endpoint re-checks the admin session on the server.
5. **PINs are bcrypt-hashed, admin-set, and lockout-guarded.** A customer
   PIN is never stored or logged in plain text (the reset response returns it
   once, for the admin to share on WhatsApp). PINs are never self-set on
   first login, so nobody can claim someone else's phone number. 5 wrong
   PINs lock the account for 15 minutes, and a wrong PIN never reveals
   whether the phone exists. The "no PIN set" message only tells the
   customer to ask Faizan/Zain on WhatsApp — that is the intended UX.
6. **Ledger is append-only.** Balances are recomputed from it; corrections go in
   as ADJUST entries with a note. No silent edits, no hidden history.
7. **Customer data (names, phones, addresses) lives in the database, not in a
   public file.** Only the logged-in customer sees their own rows; the admin sees
   all. Nothing customer-specific is ever rendered into the public site.
8. **Existing site is untouched by design.** The new pages and endpoints are
   separate files. The only change to the current checkout is one extra
   best-effort call to record the order — if it fails, the WhatsApp order still
   works exactly as today.

## What is still needed from Faizan before building

1. Standard delivery fee for free-bag orders (Rs amount)?
2. ~~OTP channel: WhatsApp Business API (needs Meta setup) or SMS provider?~~
   RESOLVED 16 Dec 2026 — PIN login (option A): 100% free, no provider, no
   Meta setup. WhatsApp OTP (and Firebase OTP) rejected on cost.
3. Admin login: who is the admin (Faizan only, or Faizan + Zain)?
