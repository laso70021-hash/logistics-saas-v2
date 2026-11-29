
-- Phase 8A: support and booking dispute cases, administrative reporting.
create table public.platform_cases (
 id uuid primary key default gen_random_uuid(),
 opened_by uuid not null default auth.uid() references public.profiles(id),
 kind text not null check(kind in ('support','dispute')),
 booking_id uuid references public.bookings(id),
 org_id uuid references public.organizations(id),
 subject text not null check(length(trim(subject)) between 3 and 150),
 description text not null check(length(trim(description)) between 10 and 3000),
 status text not null default 'open' check(status in ('open','in_review','resolved','closed')),
 created_at timestamptz not null default now(),updated_at timestamptz not null default now()
);
create unique index swv_open_booking_dispute on public.platform_cases(booking_id,opened_by) where kind='dispute' and status in ('open','in_review');
create table public.platform_case_events (
 id uuid primary key default gen_random_uuid(),case_id uuid not null references public.platform_cases(id),
 actor_id uuid not null default auth.uid() references public.profiles(id),
 action text not null check(action in ('reply','in_review','resolved','closed')),
 message text not null check(length(trim(message)) between 3 and 3000),
 created_at timestamptz not null default now()
);
alter table public.platform_cases enable row level security;
alter table public.platform_case_events enable row level security;
revoke all on public.platform_cases,public.platform_case_events from public,anon,authenticated;
grant select on public.platform_cases,public.platform_case_events to authenticated;
grant insert(kind,booking_id,subject,description) on public.platform_cases to authenticated;
grant insert(case_id,action,message) on public.platform_case_events to authenticated;
create policy swv_case_read on public.platform_cases for select to authenticated using(opened_by=auth.uid() or public.has_role(auth.uid(),'admin') or (kind='dispute' and public.can_dispatch_org(org_id)) or (kind='dispute' and exists(select 1 from public.bookings b where b.id=booking_id and b.customer_id=auth.uid())));
create policy swv_case_open on public.platform_cases for insert to authenticated with check(opened_by=auth.uid());
create policy swv_case_event_read on public.platform_case_events for select to authenticated using(exists(select 1 from public.platform_cases c where c.id=case_id));
create policy swv_case_event_create on public.platform_case_events for insert to authenticated with check(actor_id=auth.uid() and exists(select 1 from public.platform_cases c where c.id=case_id));
create or replace function swv_internal.guard_platform_case() returns trigger language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
 if auth.uid() is null or new.opened_by<>auth.uid() then raise exception 'Authentication required';end if;
 if new.kind='dispute' then
  select * into b from public.bookings where id=new.booking_id;
  if b.id is null or not (b.customer_id=auth.uid() or public.can_dispatch_org(b.org_id)) then raise exception 'Booking party required';end if;
  new.org_id=b.org_id;
 elsif new.booking_id is not null then raise exception 'Use dispute for a booking-linked case';end if;
 new.status='open';new.created_at=now();new.updated_at=now();return new;
end $$;
create trigger swv_guard_case before insert on public.platform_cases for each row execute function swv_internal.guard_platform_case();
create or replace function swv_internal.apply_case_event() returns trigger language plpgsql security definer set search_path='' as $$
declare c public.platform_cases%rowtype; admin_ok boolean; cust uuid;
begin
 if auth.uid() is null or new.actor_id<>auth.uid() then raise exception 'Authentication required';end if;
 select * into c from public.platform_cases where id=new.case_id for update;
 admin_ok=public.has_role(auth.uid(),'admin');
 select customer_id into cust from public.bookings where id=c.booking_id;
 if c.id is null or not (admin_ok or c.opened_by=auth.uid() or (c.kind='dispute' and (cust=auth.uid() or public.can_dispatch_org(c.org_id)))) then raise exception 'Case permission denied';end if;
 if c.status in ('resolved','closed') and new.action<>'closed' then raise exception 'Case already resolved or closed';end if;
 if new.action<>'reply' then
  if not admin_ok or not ((c.status='open' and new.action='in_review') or (c.status in ('open','in_review') and new.action='resolved') or (c.status='resolved' and new.action='closed')) then raise exception 'Invalid administrative case transition';end if;
  update public.platform_cases set status=new.action,updated_at=now() where id=c.id;
 else update public.platform_cases set updated_at=now() where id=c.id;end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'case_'||new.action,'platform_cases',c.id::text,jsonb_build_object('kind',c.kind,'action',new.action));
 insert into public.notifications(user_id,kind,title,body,link) select distinct u,'support','Case '||new.action,c.subject,'/live/index.html' from (select c.opened_by u union select cust where c.kind='dispute' union select m.user_id from public.organization_members m where c.kind='dispute' and m.org_id=c.org_id and m.role in ('owner','admin','dispatcher')) t where u is not null and u<>auth.uid();
 return new;
end $$;
create trigger swv_apply_case_event after insert on public.platform_case_events for each row execute function swv_internal.apply_case_event();
revoke all on function swv_internal.guard_platform_case(),swv_internal.apply_case_event() from public,anon,authenticated;
-- Metrics use full source counts, not truncated frontend lists.
create view public.platform_admin_metrics with (security_invoker=true) as
select (select count(*) from public.organizations) organizations,(select count(*) from public.profiles) users,
(select count(*) from public.bookings) bookings,(select count(*) from public.bookings where status not in ('delivered','cancelled')) active_bookings,
(select count(*) from public.bookings where status='delivered') delivered_bookings,
(select count(*) from public.marketplace_profiles where status='pending') pending_verifications,
(select count(*) from public.platform_cases where status in ('open','in_review')) open_cases,
(select count(*) from public.warehouses) warehouses
where public.has_role(auth.uid(),'admin');
create view public.platform_route_report with (security_invoker=true) as
select r.origin,r.destination,coalesce(r.transport_mode,'unspecified') transport_mode,count(*) requests,
count(b.id) bookings,count(b.id) filter(where b.status='delivered') delivered
from public.shipment_requests r left join public.bookings b on b.request_id=r.id
where public.has_role(auth.uid(),'admin') group by r.origin,r.destination,r.transport_mode;
revoke all on public.platform_admin_metrics,public.platform_route_report from public,anon,authenticated;
grant select on public.platform_admin_metrics,public.platform_route_report to authenticated;
-- Prevent client-written audit events from masquerading as server events.
revoke insert,update,delete on public.audit_logs from authenticated,anon;
alter publication supabase_realtime add table public.platform_cases,public.platform_case_events;
