
create or replace function public.swv_fleet_candidates(p_booking uuid)
returns jsonb language plpgsql stable security invoker set search_path='' as $$
declare b public.bookings%rowtype; r public.shipment_requests%rowtype; vs jsonb; ds jsonb; today date:=(now() at time zone 'Africa/Dar_es_Salaam')::date; admin_ok boolean;
begin
 if auth.uid() is null then raise exception 'Authentication required' using errcode='42501';end if;
 select * into b from public.bookings where id=p_booking;
 admin_ok:=public.has_role(auth.uid(),'admin');
 if b.id is null or not (admin_ok or public.can_dispatch_org(b.org_id)) then raise exception 'Booking unavailable or permission denied' using errcode='42501';end if;
 if b.status<>'booked' then raise exception 'Only bookings awaiting pickup can be evaluated';end if;
 select * into r from public.shipment_requests where id=b.request_id;
 if r.transport_mode is null or r.weight_kg is null or r.weight_kg<=0 then raise exception 'Recorded transport mode and positive weight are required';end if;
 select coalesce(jsonb_agg(to_jsonb(t) order by t.capacity_kg,t.vehicle_id),'[]'::jsonb) into vs from (
 select v.id vehicle_id,v.plate_number,v.vehicle_type,v.capacity_kg,v.next_service_date,
 v.id=b.vehicle_id currently_assigned,
 case when v.next_service_date is null then 'unknown' else 'scheduled' end maintenance_record,
 case when exists(select 1 from public.drivers d where d.id=v.default_driver_id and d.org_id=b.org_id and d.is_active and not exists(select 1 from public.bookings z where z.driver_id=d.id and z.id<>b.id and z.status not in ('delivered','cancelled'))) then v.default_driver_id else null end available_default_driver_id
 from public.vehicles v where v.org_id=b.org_id and v.is_active
 and swv_internal.transport_mode(v.vehicle_type)=r.transport_mode and v.capacity_kg>=r.weight_kg
 and (v.next_service_date is null or v.next_service_date>greatest(today,coalesce(r.pickup_date,today)))
 and not exists(select 1 from public.bookings z where z.vehicle_id=v.id and z.id<>b.id and z.status not in ('delivered','cancelled'))
 order by v.capacity_kg,v.id limit 50) t;
 select coalesce(jsonb_agg(to_jsonb(t) order by t.driver_id),'[]'::jsonb) into ds from (
 select d.id driver_id,d.full_name,d.id=b.driver_id currently_assigned
 from public.drivers d where d.org_id=b.org_id and d.is_active
 and not exists(select 1 from public.bookings z where z.driver_id=d.id and z.id<>b.id and z.status not in ('delivered','cancelled'))
 order by d.id limit 100) t;
 return jsonb_build_object('booking_id',b.id,'mode',r.transport_mode,'weight_kg',r.weight_kg,'pickup_date',r.pickup_date,'as_of',now(),'vehicles',vs,'drivers',ds,'vehicle_limit',50,'driver_limit',100);
end $$;
revoke all on function public.swv_fleet_candidates(uuid) from public,anon,authenticated;
grant execute on function public.swv_fleet_candidates(uuid) to authenticated;

create or replace function public.swv_storage_candidates(p_package uuid)
returns jsonb language plpgsql stable security invoker set search_path='' as $$
declare p public.warehouse_packages%rowtype; candidates jsonb;
begin
 if auth.uid() is null then raise exception 'Authentication required' using errcode='42501';end if;
 select * into p from public.warehouse_packages where id=p_package;
 if p.id is null or not (public.has_role(auth.uid(),'admin') or swv_internal.can_warehouse(p.org_id)) then raise exception 'Package unavailable or permission denied' using errcode='42501';end if;
 if p.status<>'received' or p.quarantined then raise exception 'Only received packages awaiting putaway are eligible';end if;
 select coalesce(jsonb_agg(to_jsonb(t) order by t.floor_code,t.rack_code,t.level_no,t.bin_no),'[]'::jsonb) into candidates from (
 select b.id bin_id,f.code floor_code,o.code rack_code,b.level_no,b.bin_no
 from public.warehouse_bins b join public.warehouse_objects o on o.id=b.rack_id and o.org_id=p.org_id join public.warehouse_floors f on f.id=o.floor_id and f.org_id=p.org_id
 where b.org_id=p.org_id and b.warehouse_id=p.warehouse_id
 and not exists(select 1 from public.warehouse_packages x where x.bin_id=b.id)
 and not exists(select 1 from public.warehouse_control_actions a where a.target_bin_id=b.id and a.kind='transfer' and a.status='pending')
 order by f.code,o.code,b.level_no,b.bin_no limit 50) t;
 return jsonb_build_object('package_id',p.id,'as_of',now(),'candidates',candidates,'limit',50,'basis','Unoccupied, unreserved bins in the current warehouse; physical dimensions and load limits must be checked manually.');
end $$;
revoke all on function public.swv_storage_candidates(uuid) from public,anon,authenticated;
grant execute on function public.swv_storage_candidates(uuid) to authenticated;

create or replace function public.swv_warehouse_document_check(p_booking uuid)
returns jsonb language plpgsql stable security invoker set search_path='' as $$
declare b public.bookings%rowtype; total bigint; packed bigint; quarantined bigint; moving bigint; current_docs jsonb;
begin
 if auth.uid() is null then raise exception 'Authentication required' using errcode='42501';end if;
 select * into b from public.bookings where id=p_booking;
 if b.id is null or not (public.has_role(auth.uid(),'admin') or swv_internal.can_warehouse(b.org_id)) then raise exception 'Booking unavailable or permission denied' using errcode='42501';end if;
 select count(*),count(*) filter(where p.status in ('packed','released')),count(*) filter(where p.quarantined),
 count(*) filter(where exists(select 1 from public.warehouse_control_actions a where a.package_id=p.id and a.kind='transfer' and a.status='pending' and a.transfer_stage='dispatched'))
 into total,packed,quarantined,moving from public.warehouse_packages p where p.booking_id=b.id and p.org_id=b.org_id and p.customer_id=b.customer_id;
 select coalesce(jsonb_agg(jsonb_build_object('kind',d.kind,'number',d.document_number,'state',d.state) order by d.kind),'[]'::jsonb) into current_docs from public.shipping_documents d where d.booking_id=b.id and d.kind in ('packing_list','warehouse_receipt') and d.state<>'void';
 return jsonb_build_object('as_of',now(),'booking_id',b.id,'booking_status',b.status,'linked_packages',total,'packed_or_released',packed,'quarantined',quarantined,'dispatched_transfers',moving,
 'packing_list_ready',b.status<>'cancelled' and total>0 and total=packed and quarantined=0 and moving=0,
 'warehouse_receipt_ready',b.status<>'cancelled' and total>0 and quarantined=0 and moving=0,'existing_documents',current_docs);
end $$;
revoke all on function public.swv_warehouse_document_check(uuid) from public,anon,authenticated;
grant execute on function public.swv_warehouse_document_check(uuid) to authenticated;
