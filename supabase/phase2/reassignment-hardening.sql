-- Prevent stale location after reassignment and restrict response metadata.
revoke insert on public.rider_responses from authenticated;
grant insert(booking_id,action,reason) on public.rider_responses to authenticated;
create or replace function swv_internal.clear_reassigned_position() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.driver_id is distinct from old.driver_id or new.vehicle_id is distinct from old.vehicle_id then
  delete from public.booking_positions where booking_id=new.id;
 end if;return new;
end $$;
revoke all on function swv_internal.clear_reassigned_position() from public,anon,authenticated;
create trigger swv_clear_reassigned_position after update on public.bookings for each row execute function swv_internal.clear_reassigned_position();
create policy dedicated_rider_no_customer_request on public.shipment_requests as restrictive for insert to authenticated with check(not exists(select 1 from public.rider_accounts a where a.user_id=auth.uid()));
