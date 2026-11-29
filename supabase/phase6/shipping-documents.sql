
create table public.shipping_documents(
 id uuid primary key default gen_random_uuid(),
 booking_id uuid not null references public.bookings(id),org_id uuid not null references public.organizations(id),customer_id uuid not null references public.profiles(id),
 kind text not null check(kind in ('booking_confirmation','transport_invoice','packing_list','warehouse_receipt','delivery_note','bill_of_lading','air_waybill','commercial_invoice')),
 document_number text not null unique, state text not null check(state in ('issued','draft','void')),
 snapshot jsonb not null, issued_by uuid not null default auth.uid() references public.profiles(id), created_at timestamptz not null default now(),
 void_reason text,voided_by uuid references public.profiles(id),voided_at timestamptz
);
create unique index swv_doc_one_current on public.shipping_documents(booking_id,kind) where state<>'void';
create index swv_doc_org on public.shipping_documents(org_id,created_at);
create index swv_doc_customer on public.shipping_documents(customer_id,created_at);
alter table public.shipping_documents enable row level security;
revoke all on public.shipping_documents from public,anon,authenticated;
grant select on public.shipping_documents to authenticated;
grant insert(booking_id,kind),update(state,void_reason) on public.shipping_documents to authenticated;
create or replace function swv_internal.can_issue_document(o uuid,k text) returns boolean language sql stable security definer set search_path='' as $$
select auth.uid() is not null and case
when k in ('transport_invoice','commercial_invoice') then public.can_bill_org(o)
when k in ('packing_list','warehouse_receipt') then swv_internal.can_warehouse(o)
else public.can_dispatch_org(o) end
$$;
revoke all on function swv_internal.can_issue_document(uuid,text) from public,anon;
grant execute on function swv_internal.can_issue_document(uuid,text) to authenticated;
create policy swv_documents_read on public.shipping_documents for select to authenticated using(customer_id=auth.uid() or swv_internal.can_issue_document(org_id,kind) or public.has_role(auth.uid(),'admin') or (kind='delivery_note' and swv_internal.is_assigned_rider(booking_id)));
create policy swv_documents_create on public.shipping_documents for insert to authenticated with check(issued_by=auth.uid() and swv_internal.can_issue_document(org_id,kind));
create policy swv_documents_void on public.shipping_documents for update to authenticated using(state<>'void' and (swv_internal.can_issue_document(org_id,kind) or public.has_role(auth.uid(),'admin'))) with check(state='void' and (swv_internal.can_issue_document(org_id,kind) or public.has_role(auth.uid(),'admin')));
create or replace function swv_internal.guard_shipping_document() returns trigger language plpgsql security definer set search_path='' as $$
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
end $$;
create trigger swv_guard_shipping_document before insert or update on public.shipping_documents for each row execute function swv_internal.guard_shipping_document();
revoke all on function swv_internal.guard_shipping_document() from public,anon,authenticated;
create or replace function swv_internal.audit_shipping_document() returns trigger language plpgsql security definer set search_path='' as $$
begin
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),case when tg_op='INSERT' then 'document_created' else 'document_voided' end,'shipping_documents',new.id::text,jsonb_build_object('number',new.document_number,'kind',new.kind,'state',new.state,'reason',new.void_reason));return new;
end $$;
create trigger swv_audit_shipping_document after insert or update on public.shipping_documents for each row execute function swv_internal.audit_shipping_document();
revoke all on function swv_internal.audit_shipping_document() from public,anon,authenticated;
-- Verification requires login; no public document contents or customer identity.
create view public.shipping_document_verification with (security_invoker=true) as
select d.id,d.document_number,d.kind,d.state,d.created_at,
case when d.state='void' then 'void' when b.status='cancelled' then 'booking_cancelled' when b.id is null then 'booking_status_unavailable' else d.state end as verification_state
from public.shipping_documents d left join public.bookings b on b.id=d.booking_id;
revoke all on public.shipping_document_verification from public,anon,authenticated;
grant select on public.shipping_document_verification to authenticated;
alter publication supabase_realtime add table public.shipping_documents;
