create or replace function swv_internal.require_packed_pickup() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.status='picked_up' and exists(select 1 from public.warehouse_packages p where p.booking_id=new.booking_id and p.status not in ('packed','released')) then raise exception 'Warehouse must complete packing before rider pickup';end if;
 return new;
end $$;
revoke all on function swv_internal.require_packed_pickup() from public,anon,authenticated;
create trigger swv_require_packed_pickup before insert on public.booking_events for each row execute function swv_internal.require_packed_pickup();
