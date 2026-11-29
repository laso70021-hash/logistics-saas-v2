
create table public.staff_access_requests(
 id uuid primary key default gen_random_uuid(),
 org_id uuid not null references public.organizations(id),
 target_user_id uuid not null references public.profiles(id),
 requested_role text not null check(requested_role in ('dispatcher','warehouse_manager','finance_manager','staff')),
 action text not null check(action in ('invite','revoke')),
 state text not null check(state in ('pending','accepted','declined','cancelled','revoked')),
 reason text not null check(length(trim(reason)) between 3 and 500),
 requested_by uuid not null default auth.uid() references public.profiles(id),
 created_at timestamptz not null default now(),decided_at timestamptz,decided_by uuid references public.profiles(id)
);
create unique index swv_staff_invite_pending on public.staff_access_requests(org_id,target_user_id) where state='pending';
alter table public.staff_access_requests enable row level security;
revoke all on public.staff_access_requests from public,anon,authenticated;
grant select on public.staff_access_requests to authenticated;
grant insert(org_id,target_user_id,requested_role,action,reason),update(state) on public.staff_access_requests to authenticated;
create policy swv_staff_read on public.staff_access_requests for select to authenticated using(target_user_id=auth.uid() or public.has_role(auth.uid(),'admin') or public.is_org_manager(org_id));
create policy swv_staff_create on public.staff_access_requests for insert to authenticated with check(requested_by=auth.uid() and public.has_role(auth.uid(),'admin'));
create policy swv_staff_decide on public.staff_access_requests for update to authenticated using(state='pending' and (target_user_id=auth.uid() or public.has_role(auth.uid(),'admin'))) with check(target_user_id=auth.uid() or public.has_role(auth.uid(),'admin'));
create or replace function swv_internal.guard_staff_access() returns trigger language plpgsql security definer set search_path='' as $$
declare current_role text;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 perform 1 from public.profiles where id=new.target_user_id for update;
 perform 1 from public.organizations where id=new.org_id for update;
 select role::text into current_role from public.organization_members where org_id=new.org_id and user_id=new.target_user_id;
 if tg_op='INSERT' then
  if not public.has_role(auth.uid(),'admin') or new.target_user_id=auth.uid() or new.requested_by<>auth.uid() then raise exception 'Independent administrator required';end if;
  if new.action='invite' then
   if current_role is not null or exists(select 1 from public.organization_members where user_id=new.target_user_id) or exists(select 1 from public.rider_accounts where user_id=new.target_user_id) or exists(select 1 from public.user_roles where user_id=new.target_user_id and role='admin') then raise exception 'Invite requires an existing account without organization or rider access';end if;
   new.state='pending';
  else
   if current_role is distinct from new.requested_role then raise exception 'Only matching non-manager staff membership may be revoked';end if;
   new.state='revoked';new.decided_by=auth.uid();new.decided_at=now();
  end if;
 else
  if old.state<>'pending' or old.action<>'invite' then raise exception 'Invitation is not pending';end if;
  if new.state='cancelled' then
   if not public.has_role(auth.uid(),'admin') then raise exception 'Administrator required';end if;
  elsif new.state in ('accepted','declined') then
   if auth.uid()<>old.target_user_id then raise exception 'Only recipient can decide';end if;
   if new.state='accepted' and (exists(select 1 from public.organization_members where user_id=new.target_user_id) or exists(select 1 from public.rider_accounts where user_id=new.target_user_id) or exists(select 1 from public.user_roles where user_id=new.target_user_id and role='admin')) then raise exception 'Account no longer eligible';end if;
  else raise exception 'Invalid invitation decision';end if;
  new.decided_at=now();new.decided_by=auth.uid();
 end if;return new;
end $$;
create trigger swv_staff_guard before insert or update on public.staff_access_requests for each row execute function swv_internal.guard_staff_access();
create or replace function swv_internal.apply_staff_access() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.state='accepted' then
  insert into public.organization_members(org_id,user_id,role) select new.org_id,new.target_user_id,e from unnest(enum_range(null::public.org_role)) e where e::text=new.requested_role;
 elsif new.state='revoked' then
  delete from public.organization_members where org_id=new.org_id and user_id=new.target_user_id and role::text=new.requested_role;
 end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'staff_'||new.state,'staff_access_requests',new.id::text,jsonb_build_object('org_id',new.org_id,'target_user',new.target_user_id,'role',new.requested_role,'reason',new.reason));
 insert into public.notifications(user_id,kind,title,body,link) values(new.target_user_id,'access','Staff access '||new.state,'Organization access: '||new.requested_role,'/live/index.html');
 return new;
end $$;
create trigger swv_staff_apply after insert or update on public.staff_access_requests for each row execute function swv_internal.apply_staff_access();
revoke all on function swv_internal.guard_staff_access(),swv_internal.apply_staff_access() from public,anon,authenticated;
alter publication supabase_realtime add table public.staff_access_requests;
