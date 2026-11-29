
-- Preserve the actual transfer stage and dispatch note in the immutable audit ledger.
create or replace function swv_internal.apply_wh_control() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if tg_op='UPDATE' and new.status='approved' then
  if new.kind='adjust' then update public.warehouse_packages set quantity=new.observed_quantity where id=new.package_id;
  elsif new.kind='transfer' then update public.warehouse_packages p set bin_id=new.target_bin_id,warehouse_id=b.warehouse_id from public.warehouse_bins b where p.id=new.package_id and b.id=new.target_bin_id;end if;
 end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details)
 values(auth.uid(),'warehouse_'||new.kind||'_'||coalesce(new.transfer_stage,new.status),'warehouse_control_actions',new.id::text,
 jsonb_build_object('package_id',new.package_id,'expected',new.expected_quantity,'observed',new.observed_quantity,'source_bin',new.source_bin_id,'target_bin',new.target_bin_id,'stage',new.transfer_stage,'reason',new.reason,'note',new.review_note,'dispatched_by',new.dispatched_by,'dispatched_at',new.dispatched_at));return new;
end $$;
revoke all on function swv_internal.apply_wh_control() from public,anon,authenticated;

-- Customer-safe status projection, with no exposure of internal transfer reasons or destination bins.
create or replace function swv_internal.customer_package_status(pid uuid) returns text language sql stable security definer set search_path='' as $$
select case when exists(select 1 from public.warehouse_control_actions a where a.package_id=p.id and a.kind='transfer' and a.status='pending' and a.transfer_stage='dispatched') then 'transfer_in_transit' else p.status end
from public.warehouse_packages p
where p.id=pid and auth.uid() is not null and (p.customer_id=auth.uid() or swv_internal.can_warehouse(p.org_id) or public.has_role(auth.uid(),'admin'))
$$;
revoke all on function swv_internal.customer_package_status(uuid) from public,anon;
grant execute on function swv_internal.customer_package_status(uuid) to authenticated;
create view public.warehouse_customer_inventory with (security_invoker=true) as
select p.id,p.org_id,p.warehouse_id,p.customer_id,p.booking_id,p.code,p.sku,p.name,p.quantity,
swv_internal.customer_package_status(p.id) as status,
case when swv_internal.customer_package_status(p.id)='transfer_in_transit' then null else p.bin_id end as bin_id,
p.created_at,p.updated_at from public.warehouse_packages p;
revoke all on public.warehouse_customer_inventory from public,anon,authenticated;
grant select on public.warehouse_customer_inventory to authenticated;
