
create or replace function swv_internal.notify_case_opened() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is null or new.opened_by<>auth.uid() then raise exception 'Case actor mismatch';end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details)
 values(auth.uid(),'case_opened','platform_cases',new.id::text,jsonb_build_object('kind',new.kind));
 insert into public.notifications(user_id,kind,title,body,link)
 select distinct t.u,'support','New '||new.kind||' case','A new case requires review.','/live/index.html'
 from (
 select user_id as u from public.user_roles where role='admin'
 union select b.customer_id from public.bookings b where new.kind='dispute' and b.id=new.booking_id
 union select m.user_id from public.organization_members m where new.kind='dispute' and m.org_id=new.org_id and m.role in ('owner','admin','dispatcher')
 ) t where t.u<>auth.uid();
 return new;
end $$;
create trigger swv_case_open_notice after insert on public.platform_cases for each row execute function swv_internal.notify_case_opened();
revoke all on function swv_internal.notify_case_opened() from public,anon,authenticated;
