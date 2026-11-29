
-- Phase 3: controlled booking and manual payment workflow.
create table public.booking_actions (
 id uuid primary key default gen_random_uuid(), actor_id uuid not null default auth.uid() references public.profiles(id),
 action text not null check(action in ('cancel_request','reject_quote','withdraw_quote','cancel_booking')),
 target_id uuid not null, reason text not null check(length(trim(reason)) between 3 and 500),
 created_at timestamptz not null default now()
);
alter table public.booking_actions enable row level security;
revoke all on public.booking_actions from public,anon,authenticated;
grant select on public.booking_actions to authenticated;
grant insert(action,target_id,reason) on public.booking_actions to authenticated;
create policy swv_actions_read on public.booking_actions for select to authenticated using(actor_id=auth.uid() or public.has_role(auth.uid(),'admin'));
create policy swv_actions_insert on public.booking_actions for insert to authenticated with check(actor_id=auth.uid());

create table public.invoice_payment_claims (
 id uuid primary key default gen_random_uuid(), invoice_id uuid not null references public.invoices(id),
 submitted_by uuid not null default auth.uid() references public.profiles(id),
 method text not null check(method in ('bank_transfer','mobile_money','cash','card')),
 reference text not null check(length(trim(reference)) between 3 and 120),
 status text not null default 'pending' check(status in ('pending','approved','rejected')),
 review_note text, reviewed_by uuid references public.profiles(id), reviewed_at timestamptz,
 created_at timestamptz not null default now()
);
create unique index swv_one_open_payment_claim on public.invoice_payment_claims(invoice_id) where status in ('pending','approved');
create unique index swv_approved_payment_reference on public.invoice_payment_claims(method,lower(trim(reference))) where status='approved';
alter table public.invoice_payment_claims enable row level security;
revoke all on public.invoice_payment_claims from public,anon,authenticated;
grant select on public.invoice_payment_claims to authenticated;
grant insert(invoice_id,method,reference) on public.invoice_payment_claims to authenticated;
grant update(status,review_note) on public.invoice_payment_claims to authenticated;
create policy swv_payment_read on public.invoice_payment_claims for select to authenticated using(exists(select 1 from public.invoices i where i.id=invoice_id and (i.customer_id=auth.uid() or public.can_bill_org(i.org_id) or public.has_role(auth.uid(),'admin'))));
create policy swv_payment_submit on public.invoice_payment_claims for insert to authenticated with check(submitted_by=auth.uid() and exists(select 1 from public.invoices i where i.id=invoice_id and i.customer_id=auth.uid()));
create policy swv_payment_review on public.invoice_payment_claims for update to authenticated using(status='pending' and exists(select 1 from public.invoices i where i.id=invoice_id and public.can_bill_org(i.org_id))) with check(exists(select 1 from public.invoices i where i.id=invoice_id and public.can_bill_org(i.org_id)));

create or replace function swv_internal.payment_claim_guard() returns trigger language plpgsql security definer set search_path='' as $$
declare i public.invoices%rowtype;
begin
 select * into i from public.invoices where id=new.invoice_id for update;
 if auth.uid() is null or i.id is null or i.status<>'unpaid' then raise exception 'Invoice is not payable';end if;
 if exists(select 1 from public.bookings b where b.id=i.booking_id and b.status='cancelled') then raise exception 'Cancelled booking cannot be paid';end if;
 if tg_op='INSERT' then
  if new.submitted_by is distinct from auth.uid() or i.customer_id<>auth.uid() or new.status<>'pending' then raise exception 'Customer payment submission only';end if;
  new.reference=trim(new.reference);new.created_at=now();
  perform public.notify_org(i.org_id,'payment','Payment verification requested',i.invoice_number,'/live/index.html');
 else
  if not public.can_bill_org(i.org_id) or old.status<>'pending' or new.status not in ('approved','rejected') or new.submitted_by=auth.uid() then raise exception 'Independent authorized billing review required';end if;
  if length(trim(coalesce(new.review_note,'')))<3 then raise exception 'Review note required';end if;
  new.reviewed_by=auth.uid();new.reviewed_at=now();
  if new.status='approved' then update public.invoices set status='paid',payment_method=new.method,payment_reference=new.reference,paid_at=now() where id=i.id;end if;
  insert into public.notifications(user_id,kind,title,body,link) values(i.customer_id,'payment','Payment claim '||new.status,i.invoice_number||': '||new.review_note,'/live/index.html');
 end if;
 return new;
end $$;
revoke all on function swv_internal.payment_claim_guard() from public,anon,authenticated;
create trigger swv_payment_guard before insert or update on public.invoice_payment_claims for each row execute function swv_internal.payment_claim_guard();
-- Invoice status can now be changed only by the controlled workflows, not directly by a browser.
revoke update on public.invoices from authenticated,anon;

create or replace function swv_internal.guard_quote_terms() returns trigger language plpgsql security definer set search_path='' as $$
declare r public.shipment_requests%rowtype;
begin
 if tg_op='INSERT' then
  select * into r from public.shipment_requests where id=new.request_id for update;
  if auth.uid() is null or new.created_by<>auth.uid() or not public.can_dispatch_org(new.org_id) or r.id is null or r.customer_id=auth.uid() or r.status not in ('open','quoted') or not exists(select 1 from public.provider_capabilities c where c.org_id=new.org_id and c.capability=r.required_capability) then raise exception 'Organization cannot quote this request';end if;
  if new.price<=0 or new.price::text in ('NaN','Infinity','-Infinity') or new.eta_days is null or new.eta_days<1 or new.currency !~ '^[A-Z]{3}$' then raise exception 'Valid price, currency and ETA required';end if;
  if exists(select 1 from public.quotes q where q.request_id=new.request_id and q.org_id=new.org_id and q.status='pending') then raise exception 'Withdraw existing pending quote first';end if;
 else
  if (new.request_id,new.org_id,new.created_by,new.price,new.currency,new.eta_days,new.message) is distinct from (old.request_id,old.org_id,old.created_by,old.price,old.currency,old.eta_days,old.message) then raise exception 'Submitted quotation terms are immutable';end if;
  if new.status<>old.status and (old.status<>'pending' or new.status not in ('accepted','rejected','withdrawn')) then raise exception 'Quote is already closed';end if;
 end if;return new;
end $$;
revoke all on function swv_internal.guard_quote_terms() from public,anon,authenticated;
create trigger swv_quote_terms before insert or update on public.quotes for each row execute function swv_internal.guard_quote_terms();
revoke update on public.quotes,public.shipment_requests from authenticated,anon;
-- Preserve existing accept_quote API and invoice trigger. Lock the request first, consistently with quote submission/cancellation.
create or replace function public.accept_quote(_quote_id uuid) returns uuid language plpgsql security definer set search_path='' as $$
declare q public.quotes%rowtype; r public.shipment_requests%rowtype; bid uuid; rid uuid;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 select request_id into rid from public.quotes where id=_quote_id;
 select * into r from public.shipment_requests where id=rid for update;
 if r.id is null or r.customer_id<>auth.uid() then raise exception 'Quote not available';end if;
 select * into q from public.quotes where id=_quote_id for update;
 if r.status not in ('open','quoted') or q.status<>'pending' then raise exception 'Quote can no longer be accepted';end if;
 update public.quotes set status='accepted' where id=q.id;
 update public.quotes set status='rejected' where request_id=r.id and id<>q.id and status='pending';
 update public.shipment_requests set status='booked' where id=r.id;
 insert into public.bookings(request_id,quote_id,customer_id,org_id,tracking_code) values(r.id,q.id,r.customer_id,q.org_id,'SWV-'||upper(replace(gen_random_uuid()::text,'-',''))) returning id into bid;
 insert into public.booking_events(booking_id,status,note,created_by) values(bid,'booked','Booking confirmed',auth.uid());
 return bid;
end $$;
revoke execute on function public.accept_quote(uuid) from public,anon;
grant execute on function public.accept_quote(uuid) to authenticated;
-- Internal notification helper must not be a browser-callable messaging endpoint.
revoke execute on function public.notify_org(uuid,text,text,text,text) from public,anon,authenticated;

create or replace function swv_internal.apply_booking_action() returns trigger language plpgsql security definer set search_path='' as $$
declare r public.shipment_requests%rowtype; q public.quotes%rowtype; b public.bookings%rowtype; i public.invoices%rowtype; rid uuid;
begin
 if auth.uid() is null or new.actor_id<>auth.uid() then raise exception 'Authentication required';end if;
 if new.action='cancel_request' then
  select * into r from public.shipment_requests where id=new.target_id for update;
  if r.id is null or r.customer_id<>auth.uid() or r.status not in ('open','quoted') then raise exception 'Request cannot be cancelled';end if;
  update public.shipment_requests set status='cancelled' where id=r.id;
  update public.quotes set status='rejected' where request_id=r.id and status='pending';
  perform public.notify_org(x.org_id,'booking','Request cancelled',new.reason,'/live/index.html') from (select distinct org_id from public.quotes where request_id=r.id) x;
 elsif new.action in ('reject_quote','withdraw_quote') then
  select request_id into rid from public.quotes where id=new.target_id;
  select * into r from public.shipment_requests where id=rid for update;
  select * into q from public.quotes where id=new.target_id for update;
  if q.id is null or r.status not in ('open','quoted') or q.status<>'pending' then raise exception 'Quote is already closed';end if;
  if new.action='reject_quote' then
   if r.customer_id<>auth.uid() then raise exception 'Customer only';end if;
   update public.quotes set status='rejected' where id=q.id;
   perform public.notify_org(q.org_id,'quote','Quotation rejected',new.reason,'/live/index.html');
  else
   if not public.can_dispatch_org(q.org_id) then raise exception 'Provider dispatcher only';end if;
   update public.quotes set status='withdrawn' where id=q.id;
   insert into public.notifications(user_id,kind,title,body,link) values(r.customer_id,'quote','Quotation withdrawn',new.reason,'/live/index.html');
  end if;
 elsif new.action='cancel_booking' then
  select * into b from public.bookings where id=new.target_id for update;
  if b.id is null or (b.customer_id<>auth.uid() and not public.can_dispatch_org(b.org_id)) or b.status<>'booked' then raise exception 'Only the customer or dispatcher can cancel before pickup';end if;
  select * into i from public.invoices where booking_id=b.id for update;
  if i.id is null or i.status<>'unpaid' or exists(select 1 from public.invoice_payment_claims p where p.invoice_id=i.id and p.status in ('pending','approved')) then raise exception 'Payment review or refund required before cancellation';end if;
  if exists(select 1 from public.warehouse_packages p where p.booking_id=b.id) then raise exception 'Resolve linked warehouse inventory before cancellation';end if;
  update public.bookings set status='cancelled' where id=b.id;
  update public.invoices set status='void' where id=i.id;
  delete from public.booking_positions where booking_id=b.id;
  insert into public.notifications(user_id,kind,title,body,link) values(b.customer_id,'booking','Booking cancelled',b.tracking_code||': '||new.reason,'/live/index.html');
  perform public.notify_org(b.org_id,'booking','Booking cancelled',b.tracking_code||': '||new.reason,'/live/index.html');
  insert into public.notifications(user_id,kind,title,body,link) select a.user_id,'booking','Assignment cancelled',b.tracking_code,'/live/index.html' from public.rider_accounts a where a.driver_id=b.driver_id;
 end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),new.action,'booking_workflow',new.target_id::text,jsonb_build_object('reason',new.reason));
 return new;
end $$;
revoke all on function swv_internal.apply_booking_action() from public,anon,authenticated;
create trigger swv_apply_booking_action after insert on public.booking_actions for each row execute function swv_internal.apply_booking_action();
alter publication supabase_realtime add table public.invoices,public.invoice_payment_claims,public.quotes,public.shipment_requests,public.notifications;
