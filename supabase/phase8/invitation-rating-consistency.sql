
alter table public.staff_access_requests add column organization_name text;
update public.staff_access_requests s set organization_name=o.name from public.organizations o where o.id=s.org_id;
alter table public.staff_access_requests alter column organization_name set not null;
CREATE OR REPLACE FUNCTION swv_internal.guard_staff_access()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO ''
AS $function$
declare membership_role text;
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 perform 1 from public.profiles where id=new.target_user_id for update;
 perform 1 from public.organizations where id=new.org_id for update;
 select role::text into membership_role from public.organization_members where org_id=new.org_id and user_id=new.target_user_id;
 if tg_op='INSERT' then
  select name into new.organization_name from public.organizations where id=new.org_id;
  if not public.has_role(auth.uid(),'admin') or new.target_user_id=auth.uid() or new.requested_by<>auth.uid() then raise exception 'Independent administrator required';end if;
  if new.action='invite' then
   if membership_role is not null or exists(select 1 from public.organization_members where user_id=new.target_user_id) or exists(select 1 from public.rider_accounts where user_id=new.target_user_id) or exists(select 1 from public.user_roles where user_id=new.target_user_id and role='admin') then raise exception 'Invite requires an existing account without organization or rider access';end if;
   new.state='pending';
  else
   if membership_role is distinct from new.requested_role then raise exception 'Only matching non-manager staff membership may be revoked';end if;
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
end $function$
;
create or replace view public.org_ratings with (security_invoker=true) as
select org_id,round(avg(rating),1) as avg_rating,count(*)::integer as review_count from public.reviews where not moderated_hidden group by org_id;
