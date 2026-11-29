
create table public.saas_plans(
 id uuid primary key default gen_random_uuid(), name text not null check(length(trim(name)) between 2 and 80),
 price numeric(14,2) not null check(price>=0 and price::text<>'NaN'),currency text not null check(currency ~ '^[A-Z]{3}$'),
 term_days int not null check(term_days between 1 and 1095),trial_days int not null default 0 check(trial_days between 0 and 365),
 allow_quotes boolean not null default true, commission_pct numeric(5,2) not null check(commission_pct between 0 and 100 and commission_pct::text<>'NaN'),
 active boolean not null default false,created_at timestamptz not null default now()
);
create table public.saas_subscriptions(
 id uuid primary key default gen_random_uuid(),org_id uuid not null references public.organizations(id),plan_id uuid not null references public.saas_plans(id),
 requested_by uuid not null default auth.uid() references public.profiles(id),is_trial boolean not null default false,
 payment_reference text check(length(trim(payment_reference)) between 3 and 120),status text not null default 'pending' check(status in ('pending','approved','rejected')),
 plan_name text not null,amount numeric(14,2) not null,currency text not null,term_days int not null,allow_quotes boolean not null,commission_pct numeric(5,2) not null,
 starts_at timestamptz,ends_at timestamptz,review_note text,reviewed_by uuid references public.profiles(id),reviewed_at timestamptz,created_at timestamptz not null default now()
);
create unique index swv_saas_one_pending on public.saas_subscriptions(org_id) where status='pending';
create unique index swv_saas_trial_once on public.saas_subscriptions(org_id) where status='approved' and is_trial;
create unique index swv_saas_unique_payment on public.saas_subscriptions(lower(trim(payment_reference))) where status='approved' and amount>0;
create index swv_saas_subscription_period on public.saas_subscriptions(org_id,starts_at,ends_at) where status='approved';
create table public.saas_booking_terms(
 booking_id uuid primary key references public.bookings(id),org_id uuid not null references public.organizations(id),subscription_id uuid not null references public.saas_subscriptions(id),
 commission_pct numeric(5,2) not null,created_at timestamptz not null default now()
);
create table public.saas_commissions(
 invoice_id uuid primary key references public.invoices(id),booking_id uuid not null references public.bookings(id),org_id uuid not null references public.organizations(id),
 gross_amount numeric(14,2) not null check(gross_amount>=0),currency text not null,commission_pct numeric(5,2) not null,
 commission_amount numeric(14,2) not null check(commission_amount>=0 and commission_amount<=gross_amount),
 provider_net numeric(14,2) generated always as (gross_amount-commission_amount) stored,
 created_at timestamptz not null default now()
);
alter table public.saas_plans enable row level security;
alter table public.saas_subscriptions enable row level security;
alter table public.saas_booking_terms enable row level security;
alter table public.saas_commissions enable row level security;
revoke all on public.saas_plans,public.saas_subscriptions,public.saas_booking_terms,public.saas_commissions from public,anon,authenticated;
grant select on public.saas_plans,public.saas_subscriptions,public.saas_booking_terms,public.saas_commissions to authenticated;
grant insert(name,price,currency,term_days,trial_days,allow_quotes,commission_pct,active),update(active) on public.saas_plans to authenticated;
grant insert(org_id,plan_id,is_trial,payment_reference),update(status,review_note) on public.saas_subscriptions to authenticated;
create policy swv_plan_read on public.saas_plans for select to authenticated using(active or public.has_role(auth.uid(),'admin'));
create policy swv_plan_create on public.saas_plans for insert to authenticated with check(public.has_role(auth.uid(),'admin'));
create policy swv_plan_update on public.saas_plans for update to authenticated using(public.has_role(auth.uid(),'admin')) with check(public.has_role(auth.uid(),'admin'));
create policy swv_sub_read on public.saas_subscriptions for select to authenticated using(public.can_bill_org(org_id) or public.has_role(auth.uid(),'admin'));
create policy swv_sub_request on public.saas_subscriptions for insert to authenticated with check(public.can_bill_org(org_id) and requested_by=auth.uid());
create policy swv_sub_review on public.saas_subscriptions for update to authenticated using(public.has_role(auth.uid(),'admin') and status='pending') with check(public.has_role(auth.uid(),'admin'));
create policy swv_terms_read on public.saas_booking_terms for select to authenticated using(public.can_bill_org(org_id) or public.has_role(auth.uid(),'admin'));
create policy swv_comm_read on public.saas_commissions for select to authenticated using(public.can_bill_org(org_id) or public.has_role(auth.uid(),'admin'));
create or replace function swv_internal.saas_subscription_guard() returns trigger language plpgsql security definer set search_path='' as $$
declare p public.saas_plans%rowtype; last_end timestamptz;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 perform 1 from public.organizations where id=new.org_id for update;
 if tg_op='INSERT' then
  if not public.can_bill_org(new.org_id) or new.requested_by<>auth.uid() then raise exception 'Organization billing permission required';end if;
  select * into p from public.saas_plans where id=new.plan_id and active for share;
  if p.id is null then raise exception 'Plan unavailable';end if;
  if new.is_trial and (p.trial_days=0 or exists(select 1 from public.saas_subscriptions s where s.org_id=new.org_id and s.status='approved')) then raise exception 'Trial only available before first approved subscription';end if;
  new.plan_name=p.name;new.amount=case when new.is_trial then 0 else p.price end;new.currency=p.currency;new.term_days=case when new.is_trial then p.trial_days else p.term_days end;
  new.allow_quotes=p.allow_quotes;new.commission_pct=p.commission_pct;new.status='pending';
  if new.amount>0 and new.payment_reference is null then raise exception 'Full payment reference required';end if;
  if new.amount=0 then new.payment_reference=null;end if;
 else
  if not public.has_role(auth.uid(),'admin') or new.requested_by=auth.uid() or old.status<>'pending' or new.status not in ('approved','rejected') or length(trim(coalesce(new.review_note,'')))<3 then raise exception 'Independent platform review required';end if;
  new.reviewed_by=auth.uid();new.reviewed_at=now();
  if new.status='approved' then
   if new.is_trial and exists(select 1 from public.saas_subscriptions s where s.org_id=new.org_id and s.status='approved') then raise exception 'Trial no longer eligible';end if;
   select max(ends_at) into last_end from public.saas_subscriptions where org_id=new.org_id and status='approved';
   new.starts_at=greatest(now(),coalesce(last_end,now()));new.ends_at=new.starts_at+make_interval(days=>new.term_days);
  end if;
  perform public.notify_org(new.org_id,'billing','Subscription '||new.status,new.plan_name||': '||new.review_note,'/live/index.html');
 end if;return new;
end $$;
create trigger swv_saas_subscription_guard before insert or update on public.saas_subscriptions for each row execute function swv_internal.saas_subscription_guard();
create or replace function swv_internal.saas_quote_entitlement() returns trigger language plpgsql security definer set search_path='' as $$
begin
 -- Existing unenrolled organizations retain current access; no involuntary charges.
 if exists(select 1 from public.saas_subscriptions s where s.org_id=new.org_id and s.status='approved') and not exists(select 1 from public.saas_subscriptions s where s.org_id=new.org_id and s.status='approved' and s.starts_at<=now() and s.ends_at>now() and s.allow_quotes) then raise exception 'Active subscription with quotation access required';end if;
 return new;
end $$;
create trigger swv_saas_quote_entitlement before insert on public.quotes for each row execute function swv_internal.saas_quote_entitlement();
create or replace function swv_internal.saas_snapshot_booking() returns trigger language plpgsql security definer set search_path='' as $$
begin
 insert into public.saas_booking_terms(booking_id,org_id,subscription_id,commission_pct)
 select new.id,new.org_id,s.id,s.commission_pct from public.saas_subscriptions s where s.org_id=new.org_id and s.status='approved' and s.starts_at<=now() and s.ends_at>now() order by s.starts_at desc limit 1;
 return new;
end $$;
create trigger swv_saas_snapshot_booking after insert on public.bookings for each row execute function swv_internal.saas_snapshot_booking();
create or replace function swv_internal.saas_record_commission() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.status='paid' and old.status is distinct from new.status then
 insert into public.saas_commissions(invoice_id,booking_id,org_id,gross_amount,currency,commission_pct,commission_amount)
 select new.id,new.booking_id,new.org_id,new.amount,new.currency,t.commission_pct,round(new.amount*t.commission_pct/100,2)
 from public.saas_booking_terms t where t.booking_id=new.booking_id and t.org_id=new.org_id on conflict(invoice_id) do nothing;
 end if;return new;
end $$;
create trigger swv_saas_record_commission after update of status on public.invoices for each row execute function swv_internal.saas_record_commission();
revoke all on function swv_internal.saas_subscription_guard(),swv_internal.saas_quote_entitlement(),swv_internal.saas_snapshot_booking(),swv_internal.saas_record_commission() from public,anon,authenticated;
