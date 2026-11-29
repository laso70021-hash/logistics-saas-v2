
create or replace function swv_internal.notify_warehouse_exceptions() returns trigger language plpgsql security definer set search_path='' as $$
declare pkg text; title_text text;
begin
 if auth.uid() is null or not swv_internal.can_warehouse(new.org_id) then return new;end if;
 if tg_op='INSERT' and new.kind='quarantine' then title_text='Stock quarantined';
 elsif tg_op='INSERT' and new.state='pending' then title_text='Warehouse '||new.kind||' review required';
 elsif tg_op='UPDATE' and new.state in ('approved','rejected') then title_text='Warehouse '||new.kind||' '||new.state;
 else return new;end if;
 select code into pkg from public.warehouse_packages where id=new.package_id;
 insert into public.notifications(user_id,kind,title,body,link)
 select distinct m.user_id,'warehouse',title_text,pkg||': '||coalesce(new.review_note,new.reason),'/live/index.html'
 from public.organization_members m where m.org_id=new.org_id and m.role in ('owner','admin','warehouse_manager');
 return new;
end $$;
create trigger swv_notify_exception after insert or update on public.warehouse_exception_actions for each row execute function swv_internal.notify_warehouse_exceptions();
revoke all on function swv_internal.notify_warehouse_exceptions() from public,anon,authenticated;
-- Protect trigger-owned exception fields explicitly from normal authenticated clients.
revoke insert(quarantined,parent_package_id,exception_action_id),update(quarantined,parent_package_id,exception_action_id) on public.warehouse_packages from authenticated,anon;
