
alter table public.warehouse_control_actions add column transfer_stage text check(transfer_stage in ('requested','dispatched','received','cancelled','returned'));
alter table public.warehouse_control_actions add column dispatched_at timestamptz;
alter table public.warehouse_control_actions add column dispatched_by uuid references public.profiles(id);
update public.warehouse_control_actions set transfer_stage=case status when 'approved' then 'received' when 'rejected' then 'cancelled' else 'requested' end where kind='transfer';
create unique index swv_reserved_transfer_bin on public.warehouse_control_actions(target_bin_id) where kind='transfer' and status='pending';
grant update(transfer_stage) on public.warehouse_control_actions to authenticated;
drop policy swv_wh_control_review on public.warehouse_control_actions;
create policy swv_wh_control_review on public.warehouse_control_actions for update to authenticated using(status='pending' and swv_internal.can_warehouse(org_id)) with check(swv_internal.can_warehouse(org_id) and status in ('pending','approved','rejected'));
CREATE OR REPLACE FUNCTION swv_internal.guard_wh_control()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare p public.warehouse_packages%rowtype; dest public.warehouse_bins%rowtype;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 select * into p from public.warehouse_packages where id=new.package_id for update;
 if p.id is null or not swv_internal.can_warehouse(p.org_id) then raise exception 'Warehouse permission denied';end if;
 if tg_op='INSERT' then
  if exists(select 1 from public.warehouse_control_actions a where a.package_id=p.id and a.kind='transfer' and a.status='pending') then raise exception 'Package has an active transfer';end if;
  if p.status<>'stored' or p.bin_id is null then raise exception 'Only stored packages can be counted or transferred';end if;
  new.org_id=p.org_id;new.expected_quantity=p.quantity;new.source_warehouse_id=p.warehouse_id;new.source_bin_id=p.bin_id;new.package_version=p.updated_at;
  new.status=case when new.kind='count' then 'recorded' else 'pending' end;
  if new.kind in ('count','adjust') then
   if new.observed_quantity is null or new.target_bin_id is not null then raise exception 'Physical quantity required';end if;
   if new.kind='adjust' and (new.observed_quantity<=0 or new.observed_quantity=p.quantity) then raise exception 'Adjustment requires a different positive quantity; record zero as a count exception';end if;
  elsif new.kind='transfer' then
   select * into dest from public.warehouse_bins where id=new.target_bin_id and org_id=p.org_id for update;
   new.transfer_stage='requested';
   if exists(select 1 from public.warehouse_control_actions a where a.target_bin_id=new.target_bin_id and a.kind='transfer' and a.status='pending') then raise exception 'Destination bin already reserved';end if;
   if p.booking_id is not null and exists(select 1 from public.bookings b where b.id=p.booking_id and b.status<>'booked') then raise exception 'Transfer requires booking before pickup';end if;
   if dest.id is null or dest.id=p.bin_id or new.observed_quantity is not null or exists(select 1 from public.warehouse_packages x where x.bin_id=dest.id) then raise exception 'Choose a different available bin in the same organization';end if;
  end if;
 else
  if old.kind='transfer' and old.status='pending' and new.status='pending' then
   if old.transfer_stage<>'requested' or new.transfer_stage<>'dispatched' or length(trim(coalesce(new.review_note,''))) not between 3 and 500 then raise exception 'Only requested transfers may be dispatched with a note';end if;
   if p.status<>'stored' or p.updated_at is distinct from old.package_version or p.bin_id is distinct from old.source_bin_id then raise exception 'Package changed; reject and resubmit';end if;
   if p.booking_id is not null and exists(select 1 from public.bookings b where b.id=p.booking_id and b.status<>'booked') then raise exception 'Transfer requires booking before pickup';end if;
   new.dispatched_by=auth.uid();new.dispatched_at=clock_timestamp();return new;
  end if;
  if old.status<>'pending' or new.status not in ('approved','rejected') or old.requested_by=auth.uid() or length(trim(coalesce(new.review_note,''))) not between 3 and 500 or not exists(select 1 from public.organization_members m where m.org_id=p.org_id and m.user_id=auth.uid() and m.role in ('owner','admin')) then raise exception 'Independent organization manager review required';end if;
  if old.kind='transfer' then
   if new.status='approved' and old.transfer_stage<>'dispatched' then raise exception 'Dispatch required before receiving';end if;
   new.transfer_stage=case when new.status='approved' then 'received' when old.transfer_stage='dispatched' then 'returned' else 'cancelled' end;
  else new.transfer_stage=null;end if;
  if new.status='approved' then
   if new.kind='transfer' then perform 1 from public.warehouse_bins where id=new.target_bin_id for update;end if;
   if p.status<>'stored' or p.updated_at is distinct from old.package_version or p.quantity<>old.expected_quantity or p.bin_id is distinct from old.source_bin_id then raise exception 'Package changed; reject and submit a new request';end if;
   if exists(select 1 from public.bookings b where b.id=p.booking_id and b.status in ('picked_up','in_transit','at_hub','out_for_delivery','delivered','cancelled')) then raise exception 'Cannot modify stock after booking pickup or cancellation';end if;
   if new.kind='transfer' and exists(select 1 from public.warehouse_packages x where x.bin_id=new.target_bin_id) then raise exception 'Destination bin is occupied';end if;
  end if;
  new.reviewed_by=auth.uid();new.reviewed_at=now();
 end if;return new;
end $function$
;
CREATE OR REPLACE FUNCTION swv_internal.guard_warehouse_package()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare b public.bookings%rowtype;
begin
 if tg_op='UPDATE' then
  if exists(select 1 from public.warehouse_control_actions a where a.package_id=old.id and a.kind='transfer' and a.status='pending') then raise exception 'Package locked by active transfer';end if;
 end if;
 if new.bin_id is not null then
  perform 1 from public.warehouse_bins where id=new.bin_id for update;
  if exists(select 1 from public.warehouse_control_actions a where a.target_bin_id=new.bin_id and a.kind='transfer' and a.status='pending') then raise exception 'Storage bin reserved for transfer';end if;
 end if;
 if tg_op='INSERT' then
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
CREATE OR REPLACE FUNCTION swv_internal.guard_warehouse_object()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare f public.warehouse_floors%rowtype;
begin
 select * into f from public.warehouse_floors where id=new.floor_id and org_id=new.org_id and warehouse_id=new.warehouse_id for update;
 if f.id is null or new.x+new.width>f.width or new.y+new.height>f.height then raise exception 'Object outside floor boundaries'; end if;
 if tg_op='UPDATE' and (new.org_id,new.warehouse_id,new.floor_id,new.code,new.kind) is distinct from (old.org_id,old.warehouse_id,old.floor_id,old.code,old.kind) then raise exception 'Object identity is immutable'; end if;
 if tg_op='UPDATE' and (new.levels,new.bins_per_level) is distinct from (old.levels,old.bins_per_level) then
  if not swv_internal.can_warehouse(new.org_id) or new.kind<>'rack' or new.levels<old.levels or new.bins_per_level<old.bins_per_level then raise exception 'Only authorized rack expansion is supported';end if;
 end if;
 if exists(select 1 from public.warehouse_objects o where o.floor_id=new.floor_id and o.id<>new.id and new.x<o.x+o.width and o.x<new.x+new.width and new.y<o.y+o.height and o.y<new.y+new.height) then raise exception 'Layout object overlaps another object';end if;
 return new;
end $function$
;
grant update(levels,bins_per_level) on public.warehouse_objects to authenticated;
create or replace function swv_internal.expand_warehouse_bins() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if (new.levels,new.bins_per_level) is distinct from (old.levels,old.bins_per_level) then
 insert into public.warehouse_bins(org_id,warehouse_id,rack_id,level_no,bin_no)
 select new.org_id,new.warehouse_id,new.id,l,b from generate_series(1,new.levels) l cross join generate_series(1,new.bins_per_level) b on conflict(rack_id,level_no,bin_no) do nothing;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'rack_expanded','warehouse_objects',new.id::text,jsonb_build_object('old_levels',old.levels,'old_bins_per_level',old.bins_per_level,'levels',new.levels,'bins_per_level',new.bins_per_level));
 end if;return new;
end $$;
create trigger swv_expand_bins after update on public.warehouse_objects for each row execute function swv_internal.expand_warehouse_bins();
revoke all on function swv_internal.expand_warehouse_bins() from public,anon,authenticated;
