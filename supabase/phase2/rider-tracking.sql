
create table public.rider_accounts(
 user_id uuid primary key references public.profiles(id),
 driver_id uuid not null unique references public.drivers(id),
 created_at timestamptz not null default now()
);
alter table public.rider_accounts enable row level security;
revoke all on public.rider_accounts from public,anon,authenticated;
grant select,insert,delete on public.rider_accounts to authenticated;
create policy rider_account_read on public.rider_accounts for select to authenticated using(user_id=auth.uid() or public.has_role(auth.uid(),'admin'));
create policy rider_account_link on public.rider_accounts for insert to authenticated with check(public.has_role(auth.uid(),'admin'));
create policy rider_account_revoke on public.rider_accounts for delete to authenticated using(public.has_role(auth.uid(),'admin'));
create or replace function swv_internal.guard_rider_account() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if exists(select 1 from public.user_roles where user_id=new.user_id and role='admin') or exists(select 1 from public.organization_members where user_id=new.user_id) or exists(select 1 from public.shipment_requests where customer_id=new.user_id) or exists(select 1 from public.bookings where customer_id=new.user_id) then raise exception 'Use a dedicated account with no customer requests or organization membership';end if;
 if not exists(select 1 from public.drivers where id=new.driver_id and is_active) then raise exception 'Driver must be active';end if;return new;
end $$;
create trigger swv_guard_rider_account before insert on public.rider_accounts for each row execute function swv_internal.guard_rider_account();
alter table public.bookings add column rider_state text not null default 'pending' check(rider_state in ('pending','accepted','rejected'));
alter table public.booking_events add column recipient_name text;
alter table public.booking_events add column proof_reference text;
create or replace function swv_internal.is_assigned_rider(bid uuid) returns boolean language sql stable security definer set search_path='' as $$
select auth.uid() is not null and exists(select 1 from public.bookings b join public.rider_accounts a on a.driver_id=b.driver_id join public.drivers d on d.id=a.driver_id where b.id=bid and a.user_id=auth.uid() and d.is_active and d.org_id=b.org_id and not exists(select 1 from public.organization_members m where m.user_id=a.user_id) and not exists(select 1 from public.user_roles r where r.user_id=a.user_id and r.role='admin'))
$$;
create or replace function swv_internal.rider_request(rid uuid) returns boolean language sql stable security definer set search_path='' as $$
select exists(select 1 from public.bookings b where b.request_id=rid and swv_internal.is_assigned_rider(b.id))
$$;
create or replace function swv_internal.rider_vehicle(vid uuid) returns boolean language sql stable security definer set search_path='' as $$
select exists(select 1 from public.bookings b where b.vehicle_id=vid and swv_internal.is_assigned_rider(b.id))
$$;
revoke all on function swv_internal.is_assigned_rider(uuid),swv_internal.rider_request(uuid),swv_internal.rider_vehicle(uuid) from public,anon;
grant execute on function swv_internal.is_assigned_rider(uuid),swv_internal.rider_request(uuid),swv_internal.rider_vehicle(uuid) to authenticated;
create policy rider_read_booking on public.bookings for select to authenticated using(swv_internal.is_assigned_rider(id));
create policy rider_read_request on public.shipment_requests for select to authenticated using(swv_internal.rider_request(id));
create policy rider_read_vehicle on public.vehicles for select to authenticated using(swv_internal.rider_vehicle(id));
create policy rider_read_events on public.booking_events for select to authenticated using(swv_internal.is_assigned_rider(booking_id));
create policy rider_read_driver on public.drivers for select to authenticated using(exists(select 1 from public.rider_accounts a where a.driver_id=drivers.id and a.user_id=auth.uid()));
create or replace function swv_internal.reset_rider_state() returns trigger language plpgsql set search_path='' as $$
begin
 if new.driver_id is distinct from old.driver_id or new.vehicle_id is distinct from old.vehicle_id then
  if old.status not in ('booked') and old.rider_state='accepted' then raise exception 'Accepted in-progress assignment cannot be changed';end if;
  if new.driver_id is null and new.rider_state='rejected' then return new;end if;
  new.rider_state='pending';
 end if;return new;
end $$;
create trigger swv_reset_rider_state before update on public.bookings for each row execute function swv_internal.reset_rider_state();
create table public.rider_responses(
 id uuid primary key default gen_random_uuid(),booking_id uuid not null references public.bookings(id),
 actor_id uuid not null default auth.uid() references public.profiles(id),
 action text not null check(action in ('accepted','rejected')),reason text,created_at timestamptz not null default now()
);
alter table public.rider_responses enable row level security;
revoke all on public.rider_responses from public,anon,authenticated;
grant select,insert on public.rider_responses to authenticated;
create policy rider_response_read on public.rider_responses for select to authenticated using(actor_id=auth.uid() or public.can_see_booking(booking_id) or public.has_role(auth.uid(),'admin'));
create policy rider_response_insert on public.rider_responses for insert to authenticated with check(actor_id=auth.uid() and swv_internal.is_assigned_rider(booking_id));
create or replace function swv_internal.apply_rider_response() returns trigger language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
 select * into b from public.bookings where id=new.booking_id for update;
 if new.actor_id is distinct from auth.uid() or not swv_internal.is_assigned_rider(b.id) or b.rider_state<>'pending' or b.status in ('delivered','cancelled') or b.vehicle_id is null then raise exception 'Assignment is not available';end if;
 if new.action='rejected' then
  if b.status<>'booked' or length(trim(coalesce(new.reason,'')))<3 then raise exception 'Rejection requires a reason and a booking before pickup';end if;
  update public.bookings set rider_state='rejected',driver_id=null,vehicle_id=null where id=b.id;
 else update public.bookings set rider_state='accepted' where id=b.id;
 end if;new.created_at=now();return new;
end $$;
create trigger swv_apply_rider_response before insert on public.rider_responses for each row execute function swv_internal.apply_rider_response();
-- AFTER insert is essential: the INSERT policy must evaluate the still-assigned rider before rejection clears the assignment.
drop trigger swv_apply_rider_response on public.rider_responses;
create trigger swv_apply_rider_response after insert on public.rider_responses for each row execute function swv_internal.apply_rider_response();

drop policy "Operators add booking events" on public.booking_events;
create policy assigned_rider_add_event on public.booking_events for insert to authenticated with check(created_by=auth.uid() and status<>'booked' and swv_internal.is_assigned_rider(booking_id));
create or replace function swv_internal.guard_rider_event() returns trigger language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
 if new.status='booked' then return new;end if;
 select * into b from public.bookings where id=new.booking_id for update;
 if new.created_by is distinct from auth.uid() or not swv_internal.is_assigned_rider(b.id) or b.rider_state<>'accepted' or b.status in ('delivered','cancelled') then raise exception 'Only the assigned accepting rider may update delivery';end if;
 if new.status=b.status then raise exception 'Duplicate delivery stage';end if;
 if new.status='cancelled' then raise exception 'Delivery cancellation requires separate dispatcher workflow';end if;
 if new.status='delivered' and (length(trim(coalesce(new.recipient_name,'')))<2 or length(trim(coalesce(new.proof_reference,'')))<3) then raise exception 'Recipient and proof reference required';end if;
 new.created_at=now();return new;
end $$;
create trigger swv_guard_rider_event before insert on public.booking_events for each row execute function swv_internal.guard_rider_event();
create table public.booking_positions(
 booking_id uuid primary key references public.bookings(id),actor_id uuid not null default auth.uid() references public.profiles(id),
 lat double precision not null check(lat between -90 and 90),lng double precision not null check(lng between -180 and 180),
 accuracy_m double precision not null check(accuracy_m between 0 and 10000),
 recorded_at timestamptz not null,updated_at timestamptz not null default now()
);
alter table public.booking_positions enable row level security;
revoke all on public.booking_positions from public,anon,authenticated;
grant select,insert,update on public.booking_positions to authenticated;
create policy booking_position_read on public.booking_positions for select to authenticated using(public.can_see_booking(booking_id) or swv_internal.is_assigned_rider(booking_id) or public.has_role(auth.uid(),'admin'));
create policy booking_position_insert on public.booking_positions for insert to authenticated with check(actor_id=auth.uid() and swv_internal.is_assigned_rider(booking_id));
create policy booking_position_update on public.booking_positions for update to authenticated using(swv_internal.is_assigned_rider(booking_id)) with check(actor_id=auth.uid() and swv_internal.is_assigned_rider(booking_id));
create or replace function swv_internal.guard_booking_position() returns trigger language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
 select * into b from public.bookings where id=new.booking_id for share;
 if new.actor_id is distinct from auth.uid() or not swv_internal.is_assigned_rider(b.id) or b.rider_state<>'accepted' or b.status in ('delivered','cancelled') then raise exception 'GPS sharing requires accepted active assignment';end if;
 if new.recorded_at<now()-interval '90 seconds' or new.recorded_at>now()+interval '30 seconds' then raise exception 'Stale or future GPS position';end if;
 if tg_op='UPDATE' then
  if new.booking_id<>old.booking_id or new.recorded_at<=old.recorded_at then raise exception 'GPS position must be newer';end if;
  if old.actor_id=new.actor_id and old.updated_at>now()-interval '4 seconds' then raise exception 'GPS updates too frequent';end if;
 end if;
 new.updated_at=now();return new;
end $$;
create trigger swv_guard_position before insert or update on public.booking_positions for each row execute function swv_internal.guard_booking_position();
revoke all on function swv_internal.guard_rider_account(),swv_internal.reset_rider_state(),swv_internal.apply_rider_response(),swv_internal.guard_rider_event(),swv_internal.guard_booking_position() from public,anon,authenticated;
alter publication supabase_realtime add table public.bookings,public.booking_events,public.booking_positions;
