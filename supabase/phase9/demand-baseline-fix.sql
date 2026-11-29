
create or replace function public.swv_demand_baseline(p_org uuid default null)
returns jsonb language plpgsql stable security invoker set search_path='' as $$
declare current_week date:=date_trunc('week',now() at time zone 'Africa/Dar_es_Salaam')::date; history jsonb; nonzero integer; total_n bigint; recent_avg numeric; baseline numeric;
begin
 -- Reuse explicit authorization for demand analysis; no access to customer/rider scopes.
 perform public.swv_ai_report('demand',p_org);
 with weeks as (select current_week-7*i start_date from generate_series(1,12) i),
 counts as (select w.start_date,count(b.id) n from weeks w left join public.bookings b
 on (b.created_at at time zone 'Africa/Dar_es_Salaam')::date>=w.start_date
 and (b.created_at at time zone 'Africa/Dar_es_Salaam')::date<w.start_date+7
 and b.status<>'cancelled' and (p_org is null or b.org_id=p_org) group by w.start_date)
 select jsonb_agg(jsonb_build_object('week_start',start_date,'bookings',n) order by start_date),count(*) filter(where n>0),sum(n),avg(n) filter(where start_date>=current_week-28)
 into history,nonzero,total_n,recent_avg from counts;
 -- A simple moving-average planning baseline, not a validated predictive model.
 if nonzero>=8 and total_n>=30 then baseline:=round(recent_avg,1);end if;
 return jsonb_build_object('as_of',now(),'period','12 completed EAT calendar weeks; Monday starts','history',history,'nonzero_weeks',nonzero,'total_bookings',total_n,'baseline_next_week',baseline,'baseline_available',baseline is not null,'method','Mean of latest four completed weekly booking counts; cancelled bookings excluded. Requires at least 8 nonzero weeks and 30 total bookings in 12 weeks. Not a validated forecast or confidence interval.');
end $$;
revoke all on function public.swv_demand_baseline(uuid) from public,anon,authenticated;
grant execute on function public.swv_demand_baseline(uuid) to authenticated;
