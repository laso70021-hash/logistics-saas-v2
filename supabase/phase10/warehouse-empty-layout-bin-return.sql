
alter table public.warehouse_packages add column return_reason text check(return_reason is null or length(trim(return_reason)) between 3 and 500);
grant update(return_reason) on public.warehouse_packages to authenticated;
CREATE OR REPLACE FUNCTION swv_internal.guard_warehouse_package()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare b public.bookings%rowtype; op public.warehouse_exception_actions%rowtype;
begin
 if tg_op='UPDATE' then
  -- A physically returned package keeps its identity, quantity, booking and movement history.
  if old.status='stored' and new.status='received' then
   if auth.uid() is null or not swv_internal.can_warehouse(old.org_id) or old.quarantined or old.bin_id is null or new.bin_id is not null or length(trim(coalesce(new.return_reason,''))) not between 3 and 500
   or (new.org_id,new.warehouse_id,new.customer_id,new.booking_id,new.code,new.sku,new.name,new.quantity,new.quarantined,new.parent_package_id,new.exception_action_id) is distinct from (old.org_id,old.warehouse_id,old.customer_id,old.booking_id,old.code,old.sku,old.name,old.quantity,old.quarantined,old.parent_package_id,old.exception_action_id)
   or exists(select 1 from public.warehouse_control_actions a where a.package_id=old.id and a.status='pending')
   or exists(select 1 from public.warehouse_exception_actions e where e.package_id=old.id and e.state='pending')
   then raise exception 'Package cannot be returned to receiving; check stock locks and reason';end if;
   if old.booking_id is not null then
    select * into b from public.bookings where id=old.booking_id and org_id=old.org_id for share;
    if b.id is null or b.status<>'booked' then raise exception 'Only stock awaiting booking pickup can return to receiving';end if;
   end if;
   perform 1 from public.warehouse_bins where id=old.bin_id for update;
   insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'warehouse_bin_cleared','warehouse_packages',old.id::text,jsonb_build_object('org_id',old.org_id,'warehouse_id',old.warehouse_id,'bin_id',old.bin_id,'reason',trim(new.return_reason),'quantity',old.quantity));
   new.return_reason=trim(new.return_reason);new.updated_at=clock_timestamp();return new;
  end if;
  if new.return_reason is distinct from old.return_reason then raise exception 'Return reason is only valid when clearing a bin';end if;
  new.return_reason=null;
  if old.status='written_off' then raise exception 'Written-off package is immutable';end if;
  if new.exception_action_id is distinct from old.exception_action_id then
   select * into op from public.warehouse_exception_actions a where a.id=new.exception_action_id and a.package_id=old.id and a.package_version=old.updated_at and a.org_id=old.org_id;
   if op.id is null or auth.uid() is null or not swv_internal.can_warehouse(old.org_id) then raise exception 'Invalid exception action';end if;
   if not ((op.kind='split' and op.state='recorded' and op.requested_by=auth.uid() and new.quantity=old.quantity-op.pick_quantity and new.status='stored' and new.quarantined=false)
    or (op.kind='quarantine' and op.state='recorded' and op.requested_by=auth.uid() and new.quarantined and new.quantity=old.quantity and new.status=old.status)
    or (op.kind='release' and op.state='approved' and op.reviewed_by=auth.uid() and not new.quarantined and new.quantity=old.quantity and new.status=old.status)
    or (op.kind='writeoff' and op.state='approved' and op.reviewed_by=auth.uid() and new.status='written_off' and new.quantity=0 and new.bin_id is null and not new.quarantined))
    or (new.org_id,new.warehouse_id,new.customer_id,new.booking_id,new.code,new.sku,new.name,new.parent_package_id) is distinct from (old.org_id,old.warehouse_id,old.customer_id,old.booking_id,old.code,old.sku,old.name,old.parent_package_id)
    or (op.kind<>'writeoff' and new.bin_id is distinct from old.bin_id) then raise exception 'Exception action does not match package change';end if;
   new.updated_at=clock_timestamp();return new;
  end if;
  if old.quarantined then raise exception 'Package quarantined; approved release or write-off required';end if;
  if new.quarantined is distinct from old.quarantined or new.parent_package_id is distinct from old.parent_package_id then raise exception 'Protected inventory fields';end if;
  if exists(select 1 from public.warehouse_control_actions a where a.package_id=old.id and a.kind='transfer' and a.status='pending') then raise exception 'Package locked by active transfer';end if;
 end if;
 if new.bin_id is not null then
  perform 1 from public.warehouse_bins where id=new.bin_id for update;
  if exists(select 1 from public.warehouse_control_actions a where a.target_bin_id=new.bin_id and a.kind='transfer' and a.status='pending') then raise exception 'Storage bin reserved for transfer';end if;
 end if;
 if tg_op='INSERT' then
  if new.parent_package_id is not null then
   select * into op from public.warehouse_exception_actions a where a.id=new.exception_action_id and a.package_id=new.parent_package_id and a.kind='split' and a.state='recorded' and a.requested_by=auth.uid();
   if op.id is null or new.id is distinct from op.child_package_id or new.status<>'picked' or new.bin_id is not null or new.quantity<>op.pick_quantity or new.booking_id is distinct from op.target_booking_id or not swv_internal.can_warehouse(new.org_id) or not exists(select 1 from public.warehouse_packages p where p.id=op.package_id and p.org_id=new.org_id and p.warehouse_id=new.warehouse_id and p.customer_id is not distinct from new.customer_id and p.sku=new.sku and p.name=new.name) then raise exception 'Invalid split child';end if;
   new.updated_at=clock_timestamp();return new;
  end if;
  if new.quarantined or new.exception_action_id is not null then raise exception 'Protected inventory fields';end if;
  if new.status<>'received' or new.bin_id is not null then raise exception 'New packages must be received first';end if;
 else
  if (new.org_id,new.code,new.sku,new.name,new.customer_id) is distinct from (old.org_id,old.code,old.sku,old.name,old.customer_id) then raise exception 'Package identity cannot be changed';end if;
  if old.status='released' then raise exception 'Released packages are immutable';end if;
  if (new.warehouse_id,new.quantity,new.bin_id) is distinct from (old.warehouse_id,old.quantity,old.bin_id) and old.status='stored' and new.status='stored' then
   if not exists(select 1 from public.warehouse_control_actions a left join public.warehouse_bins dest on dest.id=a.target_bin_id where a.package_id=old.id and a.status='approved' and a.reviewed_by=auth.uid() and a.package_version=old.updated_at and a.expected_quantity=old.quantity and a.source_bin_id=old.bin_id and ((a.kind='adjust' and new.quantity=a.observed_quantity and new.warehouse_id=old.warehouse_id and new.bin_id=old.bin_id) or (a.kind='transfer' and new.quantity=old.quantity and new.bin_id=a.target_bin_id and new.warehouse_id=dest.warehouse_id and dest.org_id=old.org_id))) then raise exception 'Approved inventory control required';end if;
  elsif (new.warehouse_id,new.quantity) is distinct from (old.warehouse_id,old.quantity) then raise exception 'Warehouse and quantity cannot be changed directly';end if;
  if new.status<>old.status and not ((old.status='received' and new.status='stored') or (old.status='stored' and new.status='picked') or (old.status='picked' and new.status='packed') or (old.status='packed' and new.status='released')) then raise exception 'Invalid warehouse status transition';end if;
  if old.status in ('picked','packed') and new.booking_id is distinct from old.booking_id then raise exception 'Booking locked after picking';end if;
 end if;
 if new.booking_id is not null then
  select * into b from public.bookings where id=new.booking_id and org_id=new.org_id for share;
  if b.id is null or new.customer_id is distinct from b.customer_id then raise exception 'Booking must belong to the package customer and organization';end if;
  if b.status='cancelled' then raise exception 'Booking cancelled';end if;
  if new.status='released' and b.status not in ('picked_up','in_transit','at_hub','out_for_delivery','delivered') then raise exception 'Booking pickup must be recorded before warehouse release';end if;
 end if;
 if new.status in ('picked','packed','released') and new.booking_id is null then raise exception 'Select a confirmed booking before picking';end if;
 new.updated_at=clock_timestamp();return new;
end $function$
;
create or replace function public.swv_create_empty_warehouse(p_org uuid,p_code text,p_name text)
returns uuid language plpgsql security invoker set search_path='' as $$
declare w uuid; f uuid; i int;
begin
 if auth.uid() is null or not swv_internal.can_warehouse(p_org) then raise exception 'Warehouse permission required' using errcode='42501';end if;
 if length(trim(coalesce(p_name,''))) not between 1 and 100 or upper(trim(coalesce(p_code,''))) !~ '^[A-Z0-9]{1,16}$' then raise exception 'Valid warehouse code and name required';end if;
 insert into public.warehouses(org_id,code,name) values(p_org,upper(trim(p_code)),trim(p_name)) returning id into w;
 insert into public.warehouse_floors(org_id,warehouse_id,code,name,width,height) values(p_org,w,'F01','Ground Floor',120,80) returning id into f;
 for i in 0..7 loop
 insert into public.warehouse_objects(org_id,warehouse_id,floor_id,code,kind,x,y,width,height,levels,bins_per_level)
 values(p_org,w,f,'R'||lpad((i+1)::text,2,'0'),'rack',28+(i%4)*17,7+(i/4)*37,11,29,6,2);
 end loop;
 insert into public.warehouse_objects(org_id,warehouse_id,floor_id,code,kind,x,y,width,height,levels,bins_per_level) values
 (p_org,w,f,'RECEIVING','receiving',2,2,20,24,0,0),(p_org,w,f,'STAGING','staging',2,29,20,23,0,0),(p_org,w,f,'DISPATCH','dispatch',2,55,20,23,0,0),(p_org,w,f,'OFFICE','office',96,2,22,24,0,0),(p_org,w,f,'PACKING','packing',96,29,22,23,0,0),(p_org,w,f,'OUTBOUND','dispatch',96,55,22,23,0,0);
 return w;
end $$;
revoke all on function public.swv_create_empty_warehouse(uuid,text,text) from public,anon,authenticated;
grant execute on function public.swv_create_empty_warehouse(uuid,text,text) to authenticated;
