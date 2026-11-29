
create or replace function swv_internal.notify_warehouse_controls() returns trigger language plpgsql security definer set search_path='' as $$
declare title_text text; body_text text; package_code text;
begin
 if auth.uid() is null or not swv_internal.can_warehouse(new.org_id) then return new;end if;
 select code into package_code from public.warehouse_packages where id=new.package_id;
 if tg_op='INSERT' and new.kind='count' and new.observed_quantity<>new.expected_quantity then
  title_text='Warehouse count discrepancy';
  body_text=package_code||': recorded '||new.expected_quantity||', counted '||new.observed_quantity||' units. Review before adjusting.';
 elsif tg_op='INSERT' and new.status='pending' then
  title_text='Warehouse '||new.kind||' review requested';
  body_text=package_code||': '||new.reason;
 elsif tg_op='UPDATE' and new.kind='transfer' and new.transfer_stage='dispatched' and old.transfer_stage='requested' then
  title_text='Warehouse transfer dispatched';
  body_text=package_code||': destination receipt required after arrival.';
 end if;
 if title_text is not null then
  insert into public.notifications(user_id,kind,title,body,link)
  select distinct m.user_id,'warehouse',title_text,body_text,'/live/index.html'
  from public.organization_members m where m.org_id=new.org_id and m.role in ('owner','admin','warehouse_manager');
 end if;return new;
end $$;
create trigger swv_wh_control_notify after insert or update on public.warehouse_control_actions for each row execute function swv_internal.notify_warehouse_controls();
revoke all on function swv_internal.notify_warehouse_controls() from public,anon,authenticated;
