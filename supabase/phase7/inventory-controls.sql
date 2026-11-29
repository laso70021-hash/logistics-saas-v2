
create table public.warehouse_control_actions(
 id uuid primary key default gen_random_uuid(),org_id uuid not null references public.organizations(id),package_id uuid not null references public.warehouse_packages(id),
 kind text not null check(kind in ('count','adjust','transfer')),status text not null check(status in ('recorded','pending','approved','rejected')),
 expected_quantity integer not null, observed_quantity integer check(observed_quantity>=0),
 source_warehouse_id uuid not null references public.warehouses(id),source_bin_id uuid not null references public.warehouse_bins(id),
 target_bin_id uuid references public.warehouse_bins(id),package_version timestamptz not null,
 reason text not null check(length(trim(reason)) between 3 and 500),
 requested_by uuid not null default auth.uid() references public.profiles(id),created_at timestamptz not null default now(),
 reviewed_by uuid references public.profiles(id),reviewed_at timestamptz,review_note text
);
create unique index swv_wh_one_pending_control on public.warehouse_control_actions(package_id) where status='pending';
create index swv_wh_controls_org on public.warehouse_control_actions(org_id,created_at);
alter table public.warehouse_control_actions enable row level security;
revoke all on public.warehouse_control_actions from public,anon,authenticated;
grant select on public.warehouse_control_actions to authenticated;
grant insert(package_id,kind,observed_quantity,target_bin_id,reason),update(status,review_note) on public.warehouse_control_actions to authenticated;
create policy swv_wh_control_read on public.warehouse_control_actions for select to authenticated using(swv_internal.can_warehouse(org_id) or public.has_role(auth.uid(),'admin'));
create policy swv_wh_control_insert on public.warehouse_control_actions for insert to authenticated with check(requested_by=auth.uid() and swv_internal.can_warehouse(org_id));
create policy swv_wh_control_review on public.warehouse_control_actions for update to authenticated using(status='pending' and swv_internal.can_warehouse(org_id)) with check(swv_internal.can_warehouse(org_id) and status in ('approved','rejected'));
alter table public.warehouse_movements add column previous_quantity integer;
alter table public.warehouse_movements add column from_warehouse_id uuid references public.warehouses(id);
alter table public.warehouse_movements add column to_warehouse_id uuid references public.warehouses(id);
create or replace function swv_internal.guard_wh_control() returns trigger language plpgsql security definer set search_path='' as $$
declare p public.warehouse_packages%rowtype; dest public.warehouse_bins%rowtype;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 select * into p from public.warehouse_packages where id=new.package_id for update;
 if p.id is null or not swv_internal.can_warehouse(p.org_id) then raise exception 'Warehouse permission denied';end if;
 if tg_op='INSERT' then
  if p.status<>'stored' or p.bin_id is null then raise exception 'Only stored packages can be counted or transferred';end if;
  new.org_id=p.org_id;new.expected_quantity=p.quantity;new.source_warehouse_id=p.warehouse_id;new.source_bin_id=p.bin_id;new.package_version=p.updated_at;
  new.status=case when new.kind='count' then 'recorded' else 'pending' end;
  if new.kind in ('count','adjust') then
   if new.observed_quantity is null or new.target_bin_id is not null then raise exception 'Physical quantity required';end if;
   if new.kind='adjust' and (new.observed_quantity<=0 or new.observed_quantity=p.quantity) then raise exception 'Adjustment requires a different positive quantity; record zero as a count exception';end if;
  elsif new.kind='transfer' then
   select * into dest from public.warehouse_bins where id=new.target_bin_id and org_id=p.org_id;
   if dest.id is null or dest.id=p.bin_id or new.observed_quantity is not null or exists(select 1 from public.warehouse_packages x where x.bin_id=dest.id) then raise exception 'Choose a different available bin in the same organization';end if;
  end if;
 else
  if old.status<>'pending' or new.status not in ('approved','rejected') or old.requested_by=auth.uid() or length(trim(coalesce(new.review_note,''))) not between 3 and 500 or not exists(select 1 from public.organization_members m where m.org_id=p.org_id and m.user_id=auth.uid() and m.role in ('owner','admin')) then raise exception 'Independent organization manager review required';end if;
  if new.status='approved' then
   if p.status<>'stored' or p.updated_at is distinct from old.package_version or p.quantity<>old.expected_quantity or p.bin_id is distinct from old.source_bin_id then raise exception 'Package changed; reject and submit a new request';end if;
   if exists(select 1 from public.bookings b where b.id=p.booking_id and b.status in ('picked_up','in_transit','at_hub','out_for_delivery','delivered','cancelled')) then raise exception 'Cannot modify stock after booking pickup or cancellation';end if;
   if new.kind='transfer' and exists(select 1 from public.warehouse_packages x where x.bin_id=new.target_bin_id) then raise exception 'Destination bin is occupied';end if;
  end if;
  new.reviewed_by=auth.uid();new.reviewed_at=now();
 end if;return new;
end $$;
create trigger swv_wh_control_guard before insert or update on public.warehouse_control_actions for each row execute function swv_internal.guard_wh_control();
create or replace function swv_internal.guard_warehouse_package() returns trigger language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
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
end $$;
create or replace function swv_internal.log_warehouse_movement() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if tg_op='INSERT' then
 insert into public.warehouse_movements(org_id,package_id,status,to_bin_id,quantity,actor_id,to_warehouse_id) values(new.org_id,new.id,new.status,new.bin_id,new.quantity,auth.uid(),new.warehouse_id);
 elsif (old.status,old.bin_id,old.booking_id,old.quantity,old.warehouse_id) is distinct from (new.status,new.bin_id,new.booking_id,new.quantity,new.warehouse_id) then
 insert into public.warehouse_movements(org_id,package_id,previous_status,status,from_bin_id,to_bin_id,quantity,actor_id,previous_quantity,from_warehouse_id,to_warehouse_id) values(new.org_id,new.id,old.status,new.status,old.bin_id,new.bin_id,new.quantity,auth.uid(),old.quantity,old.warehouse_id,new.warehouse_id);
 end if;return new;
end $$;
create or replace function swv_internal.apply_wh_control() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if tg_op='UPDATE' and new.status='approved' then
  if new.kind='adjust' then update public.warehouse_packages set quantity=new.observed_quantity where id=new.package_id;
  elsif new.kind='transfer' then update public.warehouse_packages p set bin_id=new.target_bin_id,warehouse_id=b.warehouse_id from public.warehouse_bins b where p.id=new.package_id and b.id=new.target_bin_id;end if;
 end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'warehouse_'||new.kind||'_'||new.status,'warehouse_control_actions',new.id::text,jsonb_build_object('package_id',new.package_id,'expected',new.expected_quantity,'observed',new.observed_quantity,'source_bin',new.source_bin_id,'target_bin',new.target_bin_id));return new;
end $$;
create trigger swv_wh_control_apply after insert or update on public.warehouse_control_actions for each row execute function swv_internal.apply_wh_control();
revoke all on function swv_internal.guard_wh_control(),swv_internal.apply_wh_control(),swv_internal.guard_warehouse_package(),swv_internal.log_warehouse_movement() from public,anon,authenticated;
alter publication supabase_realtime add table public.warehouse_control_actions,public.warehouse_packages,public.warehouse_movements;
