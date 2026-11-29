
-- Invoice state exposed without amount/reference to authorized booking participants.
create or replace function swv_internal.dispatch_payment_state(bid uuid)
returns text language plpgsql stable security definer set search_path='' as $$
declare i public.invoices%rowtype;
begin
 if auth.uid() is null or not (public.can_see_booking(bid) or swv_internal.is_assigned_rider(bid) or public.has_role(auth.uid(),'admin')) then return null;end if;
 select * into i from public.invoices where booking_id=bid;
 if i.id is null then return 'unavailable';end if;
 if i.status='paid' then return 'verified';end if;
 if i.status='void' then return 'void';end if;
 if exists(select 1 from public.invoice_payment_claims where invoice_id=i.id and status='pending') then return 'pending';end if;
 return 'due';
end $$;
revoke all on function swv_internal.dispatch_payment_state(uuid) from public,anon;
grant execute on function swv_internal.dispatch_payment_state(uuid) to authenticated;
create or replace function public.swv_dispatch_payment_states(p_ids uuid[])
returns table(booking_id uuid,payment_state text) language sql stable security invoker set search_path='' as $$
select b.id,swv_internal.dispatch_payment_state(b.id) from public.bookings b
where cardinality(p_ids)<=500 and b.id=any(p_ids)
$$;
revoke all on function public.swv_dispatch_payment_states(uuid[]) from public,anon,authenticated;
grant execute on function public.swv_dispatch_payment_states(uuid[]) to authenticated;

-- Exactly one payment-due prompt per booking; retries use the existing claim workflow.
create unique index if not exists swv_dispatch_payment_prompt_once on public.notifications(user_id,link) where kind='dispatch_payment_due';
create or replace function swv_internal.prompt_dispatch_payment(bid uuid) returns void
language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype; i public.invoices%rowtype;
begin
 select * into b from public.bookings where id=bid;
 select * into i from public.invoices where booking_id=bid;
 if b.id is null or b.status not in ('booked','picked_up') or i.id is null or i.status<>'unpaid' or exists(select 1 from public.invoice_payment_claims where invoice_id=i.id and status='pending') then return;end if;
 insert into public.notifications(user_id,kind,title,body,link)
 values(b.customer_id,'dispatch_payment_due','Payment required before transit',b.tracking_code||' is being prepared or collected. Pay the invoice and submit your reference for provider verification.','/live/index.html?booking='||b.id)
 on conflict(user_id,link) where kind='dispatch_payment_due' do nothing;
end $$;
revoke all on function swv_internal.prompt_dispatch_payment(uuid) from public,anon,authenticated;
create or replace function swv_internal.payment_prompt_on_pick() returns trigger
language plpgsql security definer set search_path='' as $$
begin
 if new.status='picked' and (tg_op='INSERT' or old.status is distinct from new.status) and new.booking_id is not null then
 perform swv_internal.prompt_dispatch_payment(new.booking_id);end if;
 return new;
end $$;
create trigger swv_payment_prompt_pick after insert or update on public.warehouse_packages for each row execute function swv_internal.payment_prompt_on_pick();
revoke all on function swv_internal.payment_prompt_on_pick() from public,anon,authenticated;
create or replace function swv_internal.payment_gate_on_event() returns trigger
language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
 if new.status='picked_up' then perform swv_internal.prompt_dispatch_payment(new.booking_id);end if;
 if new.status='in_transit' then
 select * into b from public.bookings where id=new.booking_id for update;
 if b.status='picked_up' and not exists(select 1 from public.invoices i where i.booking_id=b.id and i.status='paid') then raise exception 'Confirm full payment receipt before starting transit';end if;
 end if;
 return new;
end $$;
create trigger swv_payment_gate_dispatch before insert on public.booking_events for each row execute function swv_internal.payment_gate_on_event();
revoke all on function swv_internal.payment_gate_on_event() from public,anon,authenticated;

create or replace function swv_internal.notify_payment_dispatch_ready() returns trigger
language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype; rid uuid;
begin
 if old.status is distinct from new.status and new.status='paid' then
 select * into b from public.bookings where id=new.booking_id;
 if b.status in ('booked','picked_up') then
 perform public.notify_org(b.org_id,'payment','Payment received — dispatch authorized',b.tracking_code||': payment verified. Confirm physical pickup/departure before updating transit.','/live/index.html?booking='||b.id);
 select user_id into rid from public.rider_accounts where driver_id=b.driver_id;
 if rid is not null then insert into public.notifications(user_id,kind,title,body,link) values(rid,'payment','Payment verified — continue delivery',b.tracking_code||': confirm actual departure after pickup.','/live/index.html?booking='||b.id);end if;
 end if;
 end if;
 return new;
end $$;
create trigger swv_payment_dispatch_ready after update on public.invoices for each row execute function swv_internal.notify_payment_dispatch_ready();
revoke all on function swv_internal.notify_payment_dispatch_ready() from public,anon,authenticated;
