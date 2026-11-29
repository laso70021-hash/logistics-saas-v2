
alter table public.warehouse_packages add column quarantined boolean not null default false;
alter table public.warehouse_packages add column parent_package_id uuid references public.warehouse_packages(id);
alter table public.warehouse_packages add column exception_action_id uuid;
alter table public.warehouse_packages drop constraint warehouse_packages_quantity_check;
alter table public.warehouse_packages drop constraint warehouse_packages_status_check;
alter table public.warehouse_packages add constraint warehouse_packages_status_check check(status in ('received','stored','picked','packed','released','written_off'));
alter table public.warehouse_packages add constraint warehouse_packages_quantity_check check((status='written_off' and quantity=0) or (status<>'written_off' and quantity>0));
alter table public.warehouse_packages add constraint swv_quarantine_stored check(not quarantined or status='stored');
grant select(quarantined,parent_package_id) on public.warehouse_packages to authenticated;
create table public.warehouse_exception_actions(
 id uuid primary key default gen_random_uuid(),org_id uuid not null references public.organizations(id),package_id uuid not null references public.warehouse_packages(id),
 kind text not null check(kind in ('split','quarantine','release','writeoff')),state text not null check(state in ('recorded','pending','approved','rejected')),
 package_version timestamptz not null, original_quantity int not null, pick_quantity int,
 target_booking_id uuid references public.bookings(id),child_package_id uuid unique,
 reason text not null check(length(trim(reason)) between 3 and 500),requested_by uuid not null default auth.uid() references public.profiles(id),created_at timestamptz not null default now(),
 reviewed_by uuid references public.profiles(id),reviewed_at timestamptz,review_note text
);
create unique index swv_exception_pending on public.warehouse_exception_actions(package_id) where state='pending';
alter table public.warehouse_exception_actions enable row level security;
revoke all on public.warehouse_exception_actions from public,anon,authenticated;
grant select on public.warehouse_exception_actions to authenticated;
grant insert(package_id,kind,pick_quantity,target_booking_id,reason),update(state,review_note) on public.warehouse_exception_actions to authenticated;
create policy swv_exception_read on public.warehouse_exception_actions for select to authenticated using(swv_internal.can_warehouse(org_id) or public.has_role(auth.uid(),'admin'));
create policy swv_exception_create on public.warehouse_exception_actions for insert to authenticated with check(requested_by=auth.uid() and swv_internal.can_warehouse(org_id));
create policy swv_exception_review on public.warehouse_exception_actions for update to authenticated using(state='pending' and swv_internal.can_warehouse(org_id)) with check(state in ('approved','rejected') and swv_internal.can_warehouse(org_id));
create or replace function swv_internal.guard_exception_action() returns trigger language plpgsql security definer set search_path='' as $$
declare p public.warehouse_packages%rowtype; b public.bookings%rowtype;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 select * into p from public.warehouse_packages where id=new.package_id for update;
 if p.id is null or not swv_internal.can_warehouse(p.org_id) then raise exception 'Warehouse permission denied';end if;
 if tg_op='UPDATE' then
  if old.state<>'pending' or new.state not in ('approved','rejected') or old.requested_by=auth.uid() or length(trim(coalesce(new.review_note,''))) not between 3 and 500 or not exists(select 1 from public.organization_members m where m.org_id=p.org_id and m.user_id=auth.uid() and m.role in ('owner','admin')) then raise exception 'Independent organization manager review required';end if;
  if new.state='approved' and (not p.quarantined or p.status<>'stored' or p.updated_at is distinct from old.package_version or (new.kind='writeoff' and p.booking_id is not null)) then raise exception 'Package changed or linked to booking; reject and resolve first';end if;
  new.reviewed_by=auth.uid();new.reviewed_at=now();return new;
 end if;
 if p.status<>'stored' or exists(select 1 from public.warehouse_control_actions a where a.package_id=p.id and a.status='pending') or exists(select 1 from public.warehouse_exception_actions a where a.package_id=p.id and a.state='pending') then raise exception 'Stored package without pending controls required';end if;
 new.org_id=p.org_id;new.package_version=p.updated_at;new.original_quantity=p.quantity;
 if p.booking_id is not null then
  select * into b from public.bookings where id=p.booking_id for update;
  if b.status<>'booked' then raise exception 'Booking already picked up or cancelled';end if;
 end if;
 if new.kind='split' then
  if p.quarantined or p.booking_id is not null or p.customer_id is null or new.pick_quantity is null or new.pick_quantity<=0 or new.pick_quantity>=p.quantity then raise exception 'Split requires unbooked non-quarantined customer stock and a smaller positive quantity';end if;
  select * into b from public.bookings where id=new.target_booking_id and org_id=p.org_id and customer_id=p.customer_id and status='booked' for update;
  if b.id is null then raise exception 'Select confirmed booking for same customer and organization';end if;
  if exists(select 1 from public.shipping_documents d where d.booking_id=b.id and d.kind in ('packing_list','warehouse_receipt') and d.state<>'void') then raise exception 'Void current warehouse documents before partial picking';end if;
  new.state='recorded';new.child_package_id=gen_random_uuid();
 else
  if new.pick_quantity is not null or new.target_booking_id is not null then raise exception 'Unexpected split fields';end if;
  if new.kind='quarantine' then
   if p.quarantined then raise exception 'Package already quarantined';end if;
   new.state='recorded';
  else
   if not p.quarantined then raise exception 'Quarantine package first';end if;
   if new.kind='writeoff' and p.booking_id is not null then raise exception 'Write-off requires unbooked stock; resolve booking first';end if;
   new.state='pending';
  end if;
 end if;return new;
end $$;
create trigger swv_guard_exception before insert or update on public.warehouse_exception_actions for each row execute function swv_internal.guard_exception_action();
revoke all on function swv_internal.guard_exception_action() from public,anon,authenticated;
CREATE OR REPLACE FUNCTION swv_internal.guard_warehouse_package()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare b public.bookings%rowtype; op public.warehouse_exception_actions%rowtype;
begin
 if tg_op='UPDATE' then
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
 if p.quarantined then raise exception 'Package quarantined';end if;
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
CREATE OR REPLACE FUNCTION swv_internal.customer_package_status(pid uuid)
 RETURNS text
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO ''
AS $function$
select case when p.quarantined then 'quarantined' when exists(select 1 from public.warehouse_control_actions a where a.package_id=p.id and a.kind='transfer' and a.status='pending' and a.transfer_stage='dispatched') then 'transfer_in_transit' else p.status end
from public.warehouse_packages p
where p.id=pid and auth.uid() is not null and (p.customer_id=auth.uid() or swv_internal.can_warehouse(p.org_id) or public.has_role(auth.uid(),'admin'))
$function$
;
CREATE OR REPLACE FUNCTION swv_internal.guard_shipping_document()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare b public.bookings%rowtype; r public.shipment_requests%rowtype; o public.organizations%rowtype; i public.invoices%rowtype; e public.booking_events%rowtype; items jsonb; mode text;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 if tg_op='UPDATE' then
  if old.state='void' or new.state<>'void' or length(trim(coalesce(new.void_reason,''))) not between 3 and 500 or not (swv_internal.can_issue_document(old.org_id,old.kind) or public.has_role(auth.uid(),'admin')) then raise exception 'Authorized void reason required';end if;
  new.voided_by=auth.uid();new.voided_at=now();return new;
 end if;
 select * into b from public.bookings where id=new.booking_id for share;
 if b.id is null or b.status='cancelled' or not swv_internal.can_issue_document(b.org_id,new.kind) then raise exception 'Booking unavailable or document permission denied';end if;
 select * into r from public.shipment_requests where id=b.request_id;
 select * into o from public.organizations where id=b.org_id;
 mode=r.transport_mode;
 if new.kind='bill_of_lading' and mode is distinct from 'ship' then raise exception 'Maritime draft requires a ship booking';end if;
 if new.kind='air_waybill' and mode is distinct from 'air_cargo' then raise exception 'Air waybill draft requires an air cargo booking';end if;
 new.org_id=b.org_id;new.customer_id=b.customer_id;new.issued_by=auth.uid();new.created_at=now();
 new.state=case when new.kind in ('bill_of_lading','air_waybill','commercial_invoice') then 'draft' else 'issued' end;
 new.document_number='SWV-'||case new.kind when 'bill_of_lading' then 'BL' when 'air_waybill' then 'AWB' when 'commercial_invoice' then 'CI' when 'transport_invoice' then 'INV' when 'packing_list' then 'PL' when 'warehouse_receipt' then 'WR' when 'delivery_note' then 'DN' else 'BC' end||'-'||upper(replace(new.id::text,'-',''));
 new.snapshot=jsonb_build_object('provider',o.name,'provider_city',o.city,'provider_country',o.country,'tracking_code',b.tracking_code,'booking_status',b.status,'customer_name',(select full_name from public.profiles where id=b.customer_id),'service_type',r.service_type,'transport_mode',mode,'origin',r.origin,'destination',r.destination,'cargo_type',r.cargo_type,'weight_kg',r.weight_kg,'pickup_date',r.pickup_date);
 if new.kind in ('packing_list','warehouse_receipt') and exists(select 1 from public.warehouse_packages p where p.booking_id=b.id and p.quarantined) then raise exception 'Resolve quarantined goods before issuing warehouse documents';end if;
 if new.kind in ('packing_list','warehouse_receipt') then
  select coalesce(jsonb_agg(jsonb_build_object('package_code',p.code,'sku',p.sku,'description',p.name,'quantity',p.quantity,'status',p.status,'warehouse',w.name) order by p.code),'[]'::jsonb) into items
  from public.warehouse_packages p join public.warehouses w on w.id=p.warehouse_id
  where p.booking_id=b.id and p.org_id=b.org_id and p.customer_id=b.customer_id and (new.kind='warehouse_receipt' or p.status in ('packed','released'));
  if jsonb_array_length(items)=0 then raise exception 'Required warehouse package records unavailable';end if;
  if new.kind='packing_list' and exists(select 1 from public.warehouse_packages p where p.booking_id=b.id and p.status not in ('packed','released')) then raise exception 'All linked packages must be packed';end if;
  new.snapshot=new.snapshot||jsonb_build_object('items',items);
 elsif new.kind='delivery_note' then
  select * into e from public.booking_events where booking_id=b.id and status='delivered' order by created_at desc limit 1;
  if b.status<>'delivered' or e.id is null or nullif(trim(e.recipient_name),'') is null or nullif(trim(e.proof_reference),'') is null then raise exception 'Completed delivery and recorded proof required';end if;
  new.snapshot=new.snapshot||jsonb_build_object('recipient',e.recipient_name,'proof_reference',e.proof_reference,'delivered_at',e.created_at);
 elsif new.kind='transport_invoice' then
  select * into i from public.invoices where booking_id=b.id;
  if i.id is null or i.status='void' then raise exception 'Active transport invoice required';end if;
  new.snapshot=new.snapshot||jsonb_build_object('invoice_number',i.invoice_number,'amount',i.amount,'currency',i.currency,'invoice_status',i.status,'due_date',i.due_date,'paid_at',i.paid_at);
 elsif new.kind='commercial_invoice' then
  new.snapshot=new.snapshot||jsonb_build_object('missing_fields','Seller and buyer legal addresses, item descriptions and commodity codes, quantities, unit values, currency, trade terms, origin, tax and customs details. Transport charge is not cargo value.');
 elsif new.kind='bill_of_lading' then
  new.snapshot=new.snapshot||jsonb_build_object('missing_fields','Carrier authorization, shipper and consignee legal details, vessel/voyage, ports, marks, package count, freight terms and carrier signatures.');
 elsif new.kind='air_waybill' then
  new.snapshot=new.snapshot||jsonb_build_object('missing_fields','Carrier-assigned AWB number, shipper and consignee details, airports, routing, charges, handling information and carrier authorization.');
 end if;
 return new;
end $function$
;

create or replace function swv_internal.apply_exception_action() returns trigger language plpgsql security definer set search_path='' as $$
declare p public.warehouse_packages%rowtype;
begin
 if tg_op='INSERT' and new.kind='split' then
  select * into p from public.warehouse_packages where id=new.package_id;
  update public.warehouse_packages set quantity=quantity-new.pick_quantity,exception_action_id=new.id where id=p.id;
  insert into public.warehouse_packages(id,org_id,warehouse_id,customer_id,booking_id,code,sku,name,quantity,status,parent_package_id,exception_action_id)
  values(new.child_package_id,p.org_id,p.warehouse_id,p.customer_id,new.target_booking_id,'SPL-'||upper(replace(new.child_package_id::text,'-','')),p.sku,p.name,new.pick_quantity,'picked',p.id,new.id);
 elsif tg_op='INSERT' and new.kind='quarantine' then
  update public.warehouse_packages set quarantined=true,exception_action_id=new.id where id=new.package_id;
 elsif tg_op='UPDATE' and new.state='approved' then
  if new.kind='release' then update public.warehouse_packages set quarantined=false,exception_action_id=new.id where id=new.package_id;
  elsif new.kind='writeoff' then update public.warehouse_packages set quarantined=false,status='written_off',quantity=0,bin_id=null,exception_action_id=new.id where id=new.package_id;end if;
 end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'warehouse_'||new.kind||'_'||new.state,'warehouse_exception_actions',new.id::text,jsonb_build_object('package',new.package_id,'original_quantity',new.original_quantity,'pick_quantity',new.pick_quantity,'child_package',new.child_package_id,'reason',new.reason,'review',new.review_note));
 return new;
end $$;
create trigger swv_apply_exception after insert or update on public.warehouse_exception_actions for each row execute function swv_internal.apply_exception_action();
revoke all on function swv_internal.apply_exception_action() from public,anon,authenticated;
alter publication supabase_realtime add table public.warehouse_exception_actions;
