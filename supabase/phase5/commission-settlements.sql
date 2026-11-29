
create table public.saas_commission_settlements(
 id uuid primary key default gen_random_uuid(),
 invoice_id uuid not null references public.saas_commissions(invoice_id),
 org_id uuid not null references public.organizations(id),
 requested_by uuid not null default auth.uid() references public.profiles(id),
 amount numeric(14,2) not null check(amount>0),currency text not null,
 method text not null check(method in ('bank_transfer','mobile_money','cash','card')),
 reference text not null check(length(trim(reference)) between 3 and 120),
 status text not null default 'pending' check(status in ('pending','approved','rejected')),
 review_note text,reviewed_by uuid references public.profiles(id),reviewed_at timestamptz,created_at timestamptz not null default now()
);
create unique index swv_settlement_one_live on public.saas_commission_settlements(invoice_id) where status in ('pending','approved');
create unique index swv_settlement_reference on public.saas_commission_settlements(method,lower(trim(reference))) where status='approved';
create index swv_settlement_org on public.saas_commission_settlements(org_id,created_at);
alter table public.saas_commission_settlements enable row level security;
revoke all on public.saas_commission_settlements from public,anon,authenticated;
grant select on public.saas_commission_settlements to authenticated;
grant insert(invoice_id,method,reference),update(status,review_note) on public.saas_commission_settlements to authenticated;
create policy swv_settlement_read on public.saas_commission_settlements for select to authenticated using(public.can_bill_org(org_id) or public.has_role(auth.uid(),'admin'));
create policy swv_settlement_submit on public.saas_commission_settlements for insert to authenticated with check(requested_by=auth.uid() and public.can_bill_org(org_id));
create policy swv_settlement_review on public.saas_commission_settlements for update to authenticated using(status='pending' and public.has_role(auth.uid(),'admin')) with check(public.has_role(auth.uid(),'admin'));
create or replace function swv_internal.guard_commission_settlement() returns trigger language plpgsql security definer set search_path='' as $$
declare c public.saas_commissions%rowtype;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 select * into c from public.saas_commissions where invoice_id=new.invoice_id for update;
 if c.invoice_id is null or c.commission_amount<=0 then raise exception 'No commission due';end if;
 if tg_op='INSERT' then
  if not public.can_bill_org(c.org_id) or new.requested_by<>auth.uid() then raise exception 'Organization billing permission required';end if;
  new.org_id=c.org_id;new.amount=c.commission_amount;new.currency=c.currency;new.status='pending';new.reference=trim(new.reference);new.created_at=now();
  if exists(select 1 from public.saas_commission_settlements s where s.invoice_id=c.invoice_id and s.status in ('pending','approved')) then raise exception 'Commission already submitted or settled';end if;
 else
  if not public.has_role(auth.uid(),'admin') or old.requested_by=auth.uid() or old.status<>'pending' or new.status not in ('approved','rejected') or length(trim(coalesce(new.review_note,''))) not between 3 and 500 then raise exception 'Independent platform review required';end if;
  new.reviewed_by=auth.uid();new.reviewed_at=now();
  perform public.notify_org(c.org_id,'billing','Commission settlement '||new.status,new.review_note,'/live/index.html');
 end if;
 return new;
end $$;
create trigger swv_guard_commission_settlement before insert or update on public.saas_commission_settlements for each row execute function swv_internal.guard_commission_settlement();
revoke all on function swv_internal.guard_commission_settlement() from public,anon,authenticated;
create or replace function swv_internal.audit_commission_settlement() returns trigger language plpgsql security definer set search_path='' as $$
begin
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'commission_settlement_'||new.status,'saas_commission_settlements',new.id::text,jsonb_build_object('invoice_id',new.invoice_id,'amount',new.amount,'currency',new.currency));
 return new;
end $$;
create trigger swv_audit_commission_settlement after insert or update on public.saas_commission_settlements for each row execute function swv_internal.audit_commission_settlement();
revoke all on function swv_internal.audit_commission_settlement() from public,anon,authenticated;
-- Server-side totals, respecting caller RLS on both source tables.
create view public.saas_commission_balances with (security_invoker=true) as
select c.org_id,c.currency,count(*) as invoice_count,sum(c.gross_amount) as gross_amount,
 sum(c.commission_amount) as accrued_commission,
 sum(case when s.status='approved' then c.commission_amount else 0 end) as settled_commission,
 sum(case when s.status='pending' then c.commission_amount else 0 end) as pending_review,
 sum(case when s.status is distinct from 'approved' then c.commission_amount else 0 end) as outstanding_commission,
 sum(c.provider_net) as provider_net
from public.saas_commissions c
left join public.saas_commission_settlements s on s.invoice_id=c.invoice_id and s.status in ('pending','approved')
group by c.org_id,c.currency;
revoke all on public.saas_commission_balances from public,anon,authenticated;
grant select on public.saas_commission_balances to authenticated;
alter publication supabase_realtime add table public.saas_commission_settlements,public.saas_subscriptions,public.saas_commissions;
