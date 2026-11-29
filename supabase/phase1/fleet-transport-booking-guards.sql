
-- Incremental Phase 1: reuse the existing logistics tables.
alter table public.shipment_requests add column if not exists transport_mode text;
alter table public.shipment_requests add constraint swv_transport_mode_check check (transport_mode is null or transport_mode in ('truck','van','pickup','car','motorcycle','bicycle','ship','air_cargo','train'));
alter table public.vehicles add column if not exists default_driver_id uuid references public.drivers(id) on delete set null;
alter table public.vehicles add column if not exists last_service_date date;
alter table public.vehicles add column if not exists next_service_date date;
alter table public.vehicles add constraint swv_service_date_check check (next_service_date is null or last_service_date is null or next_service_date >= last_service_date);
create unique index if not exists swv_default_driver_unique on public.vehicles(default_driver_id) where default_driver_id is not null;
create unique index if not exists swv_active_booking_driver_unique on public.bookings(driver_id) where driver_id is not null and status not in ('delivered','cancelled');
create unique index if not exists swv_active_booking_vehicle_unique on public.bookings(vehicle_id) where vehicle_id is not null and status not in ('delivered','cancelled');

create schema if not exists swv_internal;
revoke all on schema swv_internal from public,anon,authenticated;
create or replace function swv_internal.transport_mode(v text) returns text
language sql immutable set search_path='' as $$
select case
when lower(coalesce(v,'')) ~ 'motorcycle|motorbike|scooter|boda' then 'motorcycle'
when lower(coalesce(v,'')) ~ 'bicycle|cycling|^bike$' then 'bicycle'
when lower(coalesce(v,'')) ~ 'ship|ferry|boat|vessel' then 'ship'
when lower(coalesce(v,'')) ~ 'air|plane|aircraft' then 'air_cargo'
when lower(coalesce(v,'')) ~ 'train|rail' then 'train'
when lower(coalesce(v,'')) ~ 'pickup|pick-up|pick up' then 'pickup'
when lower(coalesce(v,'')) ~ 'van' then 'van'
when lower(coalesce(v,'')) ~ 'truck|lorry|trailer' then 'truck'
when lower(coalesce(v,'')) ~ 'car|sedan|suv' then 'car'
else null end
$$;
create or replace function swv_internal.guard_booking() returns trigger
language plpgsql security definer set search_path='' as $$
declare d public.drivers%rowtype; v public.vehicles%rowtype; wanted text; assignment_changed boolean; progressing boolean;
begin
  if tg_op='UPDATE' then
    if new.org_id is distinct from old.org_id or new.customer_id is distinct from old.customer_id or new.request_id is distinct from old.request_id or new.quote_id is distinct from old.quote_id then raise exception 'Booking ownership is immutable'; end if;
    if old.status in ('delivered','cancelled') and (new.status is distinct from old.status or new.driver_id is distinct from old.driver_id or new.vehicle_id is distinct from old.vehicle_id) then raise exception 'Closed booking cannot be changed'; end if;
    if new.status is distinct from old.status and not (
      (old.status='booked' and new.status in ('picked_up','cancelled')) or
      (old.status='picked_up' and new.status in ('in_transit','cancelled')) or
      (old.status='in_transit' and new.status in ('at_hub','out_for_delivery','cancelled')) or
      (old.status='at_hub' and new.status in ('in_transit','out_for_delivery','cancelled')) or
      (old.status='out_for_delivery' and new.status in ('delivered','cancelled'))
    ) then raise exception 'Invalid booking status transition: % to %',old.status,new.status; end if;
    assignment_changed := new.driver_id is distinct from old.driver_id or new.vehicle_id is distinct from old.vehicle_id;
    progressing := new.status is distinct from old.status and new.status <> 'cancelled';
  else assignment_changed := true; progressing := new.status <> 'booked'; end if;
  if not assignment_changed and not progressing then return new; end if;
  if new.status in ('picked_up','in_transit','at_hub','out_for_delivery','delivered') and (new.driver_id is null or new.vehicle_id is null) then raise exception 'Driver and vehicle required before pickup'; end if;
  if new.driver_id is not null then
    select * into d from public.drivers where id=new.driver_id;
    if d.id is null or d.org_id<>new.org_id or (assignment_changed and not d.is_active) then raise exception 'Driver unavailable for this organization'; end if;
  end if;
  if new.vehicle_id is not null then
    select * into v from public.vehicles where id=new.vehicle_id;
    if v.id is null or v.org_id<>new.org_id or (assignment_changed and not v.is_active) then raise exception 'Vehicle unavailable for this organization'; end if;
    select transport_mode into wanted from public.shipment_requests where id=new.request_id;
    if wanted is not null and swv_internal.transport_mode(v.vehicle_type) is distinct from wanted then raise exception 'Vehicle does not match booked transport mode'; end if;
  end if;
  if new.status='picked_up' and progressing and (not d.is_active or not v.is_active) then raise exception 'Assigned resources must be active at pickup'; end if;
  return new;
end $$;
revoke all on function swv_internal.guard_booking() from public,anon,authenticated;
create trigger swv_guard_booking before insert or update on public.bookings for each row execute function swv_internal.guard_booking();

create or replace function swv_internal.guard_vehicle() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if new.default_driver_id is not null and not exists(select 1 from public.drivers d where d.id=new.default_driver_id and d.org_id=new.org_id and d.is_active) then raise exception 'Default driver must be active in the same organization'; end if;
  if tg_op='UPDATE' and exists(select 1 from public.bookings b where b.vehicle_id=old.id and b.status not in ('delivered','cancelled')) and (new.org_id is distinct from old.org_id or new.vehicle_type is distinct from old.vehicle_type or new.is_active is distinct from old.is_active or new.default_driver_id is distinct from old.default_driver_id or new.next_service_date is distinct from old.next_service_date or new.last_service_date is distinct from old.last_service_date) then raise exception 'Reserved or in-use vehicle cannot be reassigned or rescheduled'; end if;
  return new;
end $$;
revoke all on function swv_internal.guard_vehicle() from public,anon,authenticated;
create trigger swv_guard_vehicle before insert or update on public.vehicles for each row execute function swv_internal.guard_vehicle();

create or replace function swv_internal.guard_driver() returns trigger
language plpgsql security definer set search_path='' as $$
begin
  if (new.org_id is distinct from old.org_id or new.is_active is distinct from old.is_active) and (exists(select 1 from public.bookings b where b.driver_id=old.id and b.status not in ('delivered','cancelled')) or exists(select 1 from public.vehicles v where v.default_driver_id=old.id)) then raise exception 'Release driver assignments before changing organization or availability'; end if;
  return new;
end $$;
revoke all on function swv_internal.guard_driver() from public,anon,authenticated;
create trigger swv_guard_driver before update on public.drivers for each row execute function swv_internal.guard_driver();

create or replace function swv_internal.guard_request_mode() returns trigger
language plpgsql set search_path='' as $$
begin
  if old.status='booked' and (new.transport_mode is distinct from old.transport_mode or new.status is distinct from old.status) then raise exception 'Booked request transport and status are locked'; end if;
  if old.status='quoted' and new.transport_mode is distinct from old.transport_mode then raise exception 'Transport mode cannot change after quotations'; end if;
  return new;
end $$;
revoke all on function swv_internal.guard_request_mode() from public,anon,authenticated;
create trigger swv_guard_request_mode before update on public.shipment_requests for each row execute function swv_internal.guard_request_mode();

-- Preserve the existing public tracking RPC, but remove unnecessary API access to the DDL event helper.
revoke execute on function public.rls_auto_enable() from public,anon,authenticated;
