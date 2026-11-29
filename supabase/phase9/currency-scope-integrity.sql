CREATE OR REPLACE FUNCTION public.swv_ai_report(p_topic text, p_org uuid DEFAULT NULL::uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE
 SET search_path TO ''
AS $function$
declare u uuid:=auth.uid(); admin_ok boolean; scope text; result jsonb; today date:=(now() at time zone 'Africa/Dar_es_Salaam')::date;
begin
 if u is null or p_topic is null or p_topic not in ('shipments','fleet','warehouse','finance','demand','support') then raise exception 'Invalid report request' using errcode='42501';end if;
 admin_ok:=public.has_role(u,'admin');
 if admin_ok then
   scope:=case when p_org is null then 'platform' else 'organization' end;
   if p_org is not null and not exists(select 1 from public.organizations o where o.id=p_org) then raise exception 'Organization unavailable' using errcode='42501';end if;
 elsif p_org is not null then
   scope:='organization';
   if not public.is_org_member(p_org) or not (case p_topic when 'warehouse' then swv_internal.can_warehouse(p_org) when 'finance' then public.can_bill_org(p_org) else public.can_dispatch_org(p_org) end) then raise exception 'Report permission denied' using errcode='42501';end if;
 else
   scope:='customer';
   if exists(select 1 from public.organization_members m where m.user_id=u) or exists(select 1 from public.rider_accounts a where a.user_id=u) or p_topic not in ('shipments','finance','support') then raise exception 'Report scope denied' using errcode='42501';end if;
 end if;
 if p_topic='shipments' then
 select jsonb_build_object('total',count(*),'active',count(*) filter(where b.status not in ('delivered','cancelled')),
 'delivered',count(*) filter(where b.status='delivered'),'cancelled',count(*) filter(where b.status='cancelled'),
 'overdue_pickup',count(*) filter(where b.status='booked' and r.pickup_date<today),
 'unassigned_bookings',count(*) filter(where b.status='booked' and (b.driver_id is null or b.vehicle_id is null)),
 'moving_without_recent_gps',count(*) filter(where b.status in ('picked_up','in_transit','out_for_delivery') and (pos.recorded_at is null or pos.recorded_at<now()-interval '15 minutes')))
 into result from public.bookings b left join public.shipment_requests r on r.id=b.request_id left join public.booking_positions pos on pos.booking_id=b.id
 where (scope<>'customer' or b.customer_id=u) and (p_org is null or b.org_id=p_org);
 elsif p_topic='fleet' then
 select jsonb_build_object('active_vehicles',(select count(*) from public.vehicles v where v.is_active and (p_org is null or v.org_id=p_org)),
 'available_vehicles',(select count(*) from public.vehicles v where v.is_active and (p_org is null or v.org_id=p_org) and not exists(select 1 from public.bookings b where b.vehicle_id=v.id and b.status not in ('delivered','cancelled'))),
 'active_drivers',(select count(*) from public.drivers d where d.is_active and (p_org is null or d.org_id=p_org)),
 'available_drivers',(select count(*) from public.drivers d where d.is_active and (p_org is null or d.org_id=p_org) and not exists(select 1 from public.bookings b where b.driver_id=d.id and b.status not in ('delivered','cancelled'))),
 'service_due',(select count(*) from public.vehicles v where v.is_active and v.next_service_date<=today and (p_org is null or v.org_id=p_org))) into result;
 elsif p_topic='warehouse' then
 select jsonb_build_object('warehouses',(select count(*) from public.warehouses w where p_org is null or w.org_id=p_org),
 'bins',(select count(*) from public.warehouse_bins b where p_org is null or b.org_id=p_org),
 'occupied_bins',(select count(*) from public.warehouse_packages p where p.bin_id is not null and (p_org is null or p.org_id=p_org)),
 'reserved_bins',(select count(*) from public.warehouse_control_actions a where a.kind='transfer' and a.status='pending' and (p_org is null or a.org_id=p_org)),
 'available_stored_units',(select coalesce(sum(p.quantity),0) from public.warehouse_packages p where p.status='stored' and not p.quarantined and (p_org is null or p.org_id=p_org) and not exists(select 1 from public.warehouse_control_actions a where a.package_id=p.id and a.status='pending') and not exists(select 1 from public.warehouse_exception_actions e where e.package_id=p.id and e.state='pending')),
 'quarantined_units',(select coalesce(sum(p.quantity),0) from public.warehouse_packages p where p.quarantined and (p_org is null or p.org_id=p_org)),
 'in_transit_units',(select coalesce(sum(p.quantity),0) from public.warehouse_packages p join public.warehouse_control_actions a on a.package_id=p.id and a.kind='transfer' and a.status='pending' and a.transfer_stage='dispatched' where p_org is null or p.org_id=p_org),
 'pending_controls',(select count(*) from public.warehouse_control_actions a where a.status='pending' and (p_org is null or a.org_id=p_org)),
 'pending_exceptions',(select count(*) from public.warehouse_exception_actions e where e.state='pending' and (p_org is null or e.org_id=p_org))) into result;
 elsif p_topic='finance' then
 select jsonb_build_object('invoices_by_currency',coalesce(jsonb_agg(to_jsonb(t) order by t.currency),'[]'::jsonb)) into result from
 (select i.currency,
 count(*) filter(where i.status='paid') paid_count,count(*) filter(where i.status='unpaid') unpaid_count,
 sum(i.amount) filter(where i.status='paid') paid_amount,sum(i.amount) filter(where i.status='unpaid') unpaid_amount,
 count(*) filter(where i.status='unpaid' and i.due_date<today) overdue_count
 from public.invoices i where i.currency ~ '^[A-Z]{3}$' and (scope<>'customer' or i.customer_id=u) and (p_org is null or i.org_id=p_org) group by 1) t;
 result:=result||jsonb_build_object('invoices_with_nonstandard_currency',(select count(*) from public.invoices i where (i.currency is null or i.currency !~ '^[A-Z]{3}$') and (scope<>'customer' or i.customer_id=u) and (p_org is null or i.org_id=p_org)));
 if scope<>'customer' then
 result:=result||jsonb_build_object('commissions_by_currency',(select coalesce(jsonb_agg(to_jsonb(t) order by t.currency),'[]'::jsonb) from
 (select currency,sum(accrued_commission) accrued,sum(settled_commission) settled,sum(outstanding_commission) outstanding from public.saas_commission_balances where currency ~ '^[A-Z]{3}$' and (p_org is null or org_id=p_org) group by 1) t));
 result:=result||jsonb_build_object('commission_groups_with_nonstandard_currency',(select count(*) from public.saas_commission_balances where (currency is null or currency !~ '^[A-Z]{3}$') and (p_org is null or org_id=p_org)));
 end if;
 elsif p_topic='demand' then
 select jsonb_build_object('basis','Booking creation dates; two completed 30-day windows in EAT, not a forecast',
 'previous_30_days',count(*) filter(where (b.created_at at time zone 'Africa/Dar_es_Salaam')::date>=today-60 and (b.created_at at time zone 'Africa/Dar_es_Salaam')::date<today-30),
 'latest_30_days',count(*) filter(where (b.created_at at time zone 'Africa/Dar_es_Salaam')::date>=today-30 and (b.created_at at time zone 'Africa/Dar_es_Salaam')::date<today))
 into result from public.bookings b where (p_org is null or b.org_id=p_org) and b.status<>'cancelled';
 else
 select jsonb_build_object('open',count(*) filter(where c.status='open'),'in_review',count(*) filter(where c.status='in_review'),'resolved',count(*) filter(where c.status='resolved'),'closed',count(*) filter(where c.status='closed'))
 into result from public.platform_cases c where (scope<>'customer' or c.opened_by=u) and (p_org is null or c.org_id=p_org);
 end if;
 return jsonb_build_object('scope',scope,'topic',p_topic,'as_of',now(),'metrics',result);
end $function$
;
