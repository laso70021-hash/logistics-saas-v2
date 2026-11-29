
alter table public.warehouse_control_actions add constraint swv_transfer_stage_consistent check(
 (kind<>'transfer' and transfer_stage is null) or
 (kind='transfer' and transfer_stage is not null and
 ((status='pending' and transfer_stage in ('requested','dispatched')) or
 (status='approved' and transfer_stage='received') or
 (status='rejected' and transfer_stage in ('cancelled','returned'))))
);
create or replace function swv_internal.guard_transfer_document() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 if new.kind='warehouse_receipt' and exists(
 select 1 from public.warehouse_packages p join public.warehouse_control_actions a on a.package_id=p.id
 where p.booking_id=new.booking_id and a.kind='transfer' and a.status='pending' and a.transfer_stage='dispatched'
 ) then raise exception 'Warehouse receipt unavailable while linked package is in transit';end if;
 return new;
end $$;
create trigger swv_transfer_document_guard before insert on public.shipping_documents for each row execute function swv_internal.guard_transfer_document();
revoke all on function swv_internal.guard_transfer_document() from public,anon,authenticated;
