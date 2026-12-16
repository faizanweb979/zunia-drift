-- ZUNIA Loyalty Points System — Supabase schema
-- Run this in the Supabase SQL editor (one project, free tier is enough).
-- Locked rules: +300 per delivered+paid order; redeem at 1,000 (deduct exactly
-- 1,000, remainder stays); admin picks ANY of the 11 bags at approval; only
-- admin-approved rewards ship; points NEVER expire; customer pays delivery on
-- free-bag orders (fee entered by admin at approval, no fixed fee anywhere).
-- Security: RLS is enabled on every table with NO permissive anon policies.
-- All access goes through the Vercel API with the SERVICE ROLE key (server-side
-- only). The money operations run inside SECURITY DEFINER functions so they are
-- atomic; the API calls them via rpc.

-- ---------------------------------------------------------------- tables ---
create table if not exists public.customers (
  id             uuid primary key default gen_random_uuid(),
  phone          text unique not null,          -- digits starting 92, e.g. 923209020941
  name           text,
  points_balance int not null default 0,        -- cached total; ledger is source of truth
  pin_hash       text,                          -- bcrypt hash of the 4-digit login PIN (cost 10); NULL = no PIN set yet, admin sets it
  failed_login_attempts int not null default 0, -- wrong-PIN counter; 5 -> locked 15 min
  locked_until   timestamptz,                   -- NULL = not locked
  created_at     timestamptz not null default now()
);

create table if not exists public.orders (
  id                uuid primary key default gen_random_uuid(),
  order_number      text not null,               -- ZN-xxxxxx from the checkout
  customer_id       uuid references public.customers(id),
  bag_code          text not null,              -- ZUNIA-01..11
  bag_name          text not null,
  customer_name     text,
  phone             text not null,
  city              text,
  address           text,
  status            text not null default 'PLACED'
                    check (status in ('PLACED', 'DELIVERED_PAID', 'CANCELLED')),
  points_awarded    boolean not null default false,  -- +300 credited exactly once
  points_awarded_at timestamptz,
  created_at        timestamptz not null default now(),
  -- One row per bag line of an order (a multi-bag order keeps every bag).
  unique (order_number, bag_code)
);

create table if not exists public.rewards (
  id               uuid primary key default gen_random_uuid(),
  customer_id      uuid references public.customers(id) not null,
  points_cost      int not null default 1000,
  status           text not null default 'PENDING'
                   check (status in ('PENDING', 'APPROVED', 'REJECTED', 'FULFILLED')),
  bag_code         text,                        -- NULL until admin selects at approval
  bag_name         text,
  delivery_fee_pkr int,                         -- set by admin at approval
  delivery_paid    boolean not null default false,
  reject_reason    text,
  created_at       timestamptz not null default now(),
  decided_at       timestamptz,
  decided_by       text                         -- admin username
);

-- NOTE: rewards is created BEFORE points_ledger because points_ledger
-- references it (reward_id). A fresh single-pass run failed on this
-- forward reference on 16 Dec 2026; keep this order.
create table if not exists public.points_ledger (
  id            uuid primary key default gen_random_uuid(),
  customer_id   uuid references public.customers(id) not null,
  order_id      uuid references public.orders(id),
  reward_id     uuid references public.rewards(id),
  type          text not null check (type in ('EARN', 'REDEEM', 'ADJUST')),
  points        int not null,                   -- +300 | -1000 | +/-adjust
  balance_after int not null,
  note          text,
  created_at    timestamptz not null default now()
);

create table if not exists public.admin_users (
  id            uuid primary key default gen_random_uuid(),
  username      text unique not null,
  password_hash text not null,                  -- bcrypt; never store plain text
  created_at    timestamptz not null default now()
);
-- NOTE: admin login checks ADMIN_USERNAME + ADMIN_PASSWORD_HASH env vars, NOT
-- this table. The table exists per the design doc for future multi-admin use.

create table if not exists public.otps (
  id         uuid primary key default gen_random_uuid(),
  phone      text not null,
  code_hash  text not null,                     -- HMAC-SHA256(code, OTP_SECRET)
  expires_at timestamptz not null,             -- 10 minutes
  attempts   int not null default 0,           -- max 5 verify attempts
  created_at timestamptz not null default now()
);

create index if not exists idx_orders_phone       on public.orders(phone);
create index if not exists idx_orders_customer_id on public.orders(customer_id);
create index if not exists idx_orders_status      on public.orders(status);

-- D4 migration (2026-12-16): orders used to be unique on order_number alone,
-- so a multi-bag order kept only its first bag. Fresh projects get the
-- composite key from the CREATE TABLE above; a project that already ran the
-- old schema needs this swap (safe: the old key allowed only one row per
-- order_number, so no existing data can violate the new key).
alter table public.orders drop constraint if exists orders_order_number_key;
do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'orders_order_number_bag_code_key'
  ) then
    alter table public.orders
      add constraint orders_order_number_bag_code_key
      unique (order_number, bag_code);
  end if;
end $$;
create index if not exists idx_ledger_customer_id on public.points_ledger(customer_id);
create index if not exists idx_rewards_customer_id on public.rewards(customer_id);
create index if not exists idx_rewards_status     on public.rewards(status);
create index if not exists idx_otps_phone         on public.otps(phone);

-- ------------------------------------------------- row level security -----
-- Defence-in-depth: RLS ON everywhere, and NO policy grants anon/authenticated
-- any access. All reads/writes go through the API with the service-role key.
alter table public.customers     enable row level security;
alter table public.orders        enable row level security;
alter table public.points_ledger enable row level security;
alter table public.rewards       enable row level security;
alter table public.admin_users   enable row level security;
alter table public.otps          enable row level security;
-- (intentionally no CREATE POLICY statements: default deny for every role
-- except the service role, which bypasses RLS.)

-- ------------------------------------------- atomic money functions -------
-- credit_points: mark one order DELIVERED_PAID and credit +300 exactly once.
-- An order is one row per bag line, but +300 is credited once per ORDER
-- (order_number), not once per line: delivering any line marks ALL lines of
-- that order delivered, and a second deliver (any line) is a no-op.
-- Idempotent: if any line of the order already has points_awarded, returns
-- the current balance with points_credited = false and does NOT insert
-- another ledger row. The SELECT ... FOR UPDATE locks every line of the
-- order, so two simultaneous delivers of different lines serialize.
create or replace function public.credit_points(p_order_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_order      public.orders%rowtype;
  v_balance    int;
  v_already    boolean;
begin
  select * into v_order from public.orders where id = p_order_id;
  if not found then
    raise exception 'order_not_found';
  end if;

  if v_order.status = 'CANCELLED' then
    raise exception 'order_cancelled';
  end if;

  -- Lock every line of this order, then apply the order-level guard.
  select coalesce(bool_or(points_awarded), false) into v_already
    from public.orders where order_number = v_order.order_number for update;

  -- Idempotency guard: already credited -> no-op, return current balance.
  if v_already then
    select points_balance into v_balance
      from public.customers where id = v_order.customer_id;
    return jsonb_build_object(
      'points_credited', false,
      'balance', coalesce(v_balance, 0)
    );
  end if;

  if v_order.customer_id is null then
    raise exception 'order_has_no_customer';
  end if;

  update public.orders
     set status = 'DELIVERED_PAID',
         points_awarded = true,
         points_awarded_at = now()
   where order_number = v_order.order_number;

  update public.customers
     set points_balance = points_balance + 300
   where id = v_order.customer_id
   returning points_balance into v_balance;

  insert into public.points_ledger
    (customer_id, order_id, type, points, balance_after, note)
  values
    (v_order.customer_id, p_order_id, 'EARN', 300, v_balance,
     'Delivered + paid order ' || v_order.order_number);

  return jsonb_build_object('points_credited', true, 'balance', v_balance);
end;
$$;

-- approve_reward: re-check balance >= 1000 inside the transaction, deduct
-- exactly 1,000 (REDEEM ledger row), and approve the reward with the bag the
-- admin picked + the delivery fee the admin entered. Raises an exception when
-- the balance is insufficient or the reward is not PENDING; the API surfaces
-- that as "insufficient_points" / "reward_not_pending".
create or replace function public.approve_reward(
  p_reward_id uuid,
  p_bag_code text,
  p_bag_name text,
  p_delivery_fee int
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_reward  public.rewards%rowtype;
  v_balance int;
begin
  select * into v_reward from public.rewards where id = p_reward_id for update;
  if not found then
    raise exception 'reward_not_found';
  end if;

  if v_reward.status <> 'PENDING' then
    raise exception 'reward_not_pending';
  end if;

  -- Lock the customer row so two simultaneous approvals cannot both pass.
  select points_balance into v_balance
    from public.customers where id = v_reward.customer_id for update;

  if v_balance is null then
    raise exception 'customer_not_found';
  end if;

  if v_balance < 1000 then
    raise exception 'insufficient_points';
  end if;

  v_balance := v_balance - 1000;

  update public.customers
     set points_balance = v_balance
   where id = v_reward.customer_id;

  insert into public.points_ledger
    (customer_id, reward_id, type, points, balance_after, note)
  values
    (v_reward.customer_id, p_reward_id, 'REDEEM', -1000, v_balance,
     'Free bag approved: ' || p_bag_code);

  update public.rewards
     set status = 'APPROVED',
         bag_code = p_bag_code,
         bag_name = p_bag_name,
         delivery_fee_pkr = p_delivery_fee,
         decided_at = now()
   where id = p_reward_id;

  return jsonb_build_object(
    'reward_id', p_reward_id,
    'status', 'APPROVED',
    'balance', v_balance
  );
end;
$$;

-- adjust_points: manual points correction, atomic like the other money ops.
-- Validates points != 0 and a non-empty note, locks the customer row, refuses
-- a balance below 0, updates the cached balance and inserts the ADJUST ledger
-- row in the same transaction. Returns the new balance + the ledger row id.
-- Raises 'customer_not_found' / 'balance_below_zero' / 'invalid_points' /
-- 'invalid_note'; the API maps those to 404 / 400 responses.
create or replace function public.adjust_points(
  p_customer_id uuid,
  p_points int,
  p_note text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_balance  int;
  v_entry_id uuid;
begin
  if p_points is null or p_points = 0 then
    raise exception 'invalid_points';
  end if;

  if p_note is null or btrim(p_note) = '' then
    raise exception 'invalid_note';
  end if;

  -- Lock the customer row so two simultaneous adjusts cannot both pass on
  -- the same stale balance.
  select points_balance into v_balance
    from public.customers where id = p_customer_id for update;
  if not found then
    raise exception 'customer_not_found';
  end if;

  v_balance := v_balance + p_points;

  if v_balance < 0 then
    raise exception 'balance_below_zero';
  end if;

  update public.customers
     set points_balance = v_balance
   where id = p_customer_id;

  insert into public.points_ledger
    (customer_id, type, points, balance_after, note)
  values
    (p_customer_id, 'ADJUST', p_points, v_balance, p_note)
  returning id into v_entry_id;

  return jsonb_build_object(
    'balance', v_balance,
    'ledger_entry_id', v_entry_id
  );
end;
$$;

-- Revoke default execute from anon/authenticated so the functions are only
-- reachable through the service-role client used by the API.
revoke all on function public.credit_points(uuid) from public;
revoke all on function public.approve_reward(uuid, text, text, int) from public;
revoke all on function public.adjust_points(uuid, int, text) from public;
grant execute on function public.credit_points(uuid) to service_role;
grant execute on function public.approve_reward(uuid, text, text, int) to service_role;
grant execute on function public.adjust_points(uuid, int, text) to service_role;
