
alter table public.marketplace_verification drop constraint marketplace_verification_action_check;
alter table public.marketplace_verification add constraint marketplace_verification_action_check check(action in ('submit','approve','reject','suspend','reinstate'));
create or replace function swv_internal.mp_verify() returns trigger language plpgsql security definer set search_path='' as $$
declare p public.marketplace_profiles%rowtype;
begin
 select * into p from public.marketplace_profiles where org_id=new.org_id for update;
 if auth.uid() is null or new.actor_id<>auth.uid() or p.org_id is null then raise exception 'Invalid marketplace action';end if;
 if new.action='submit' then
  if not public.is_org_manager(p.org_id) or p.status<>'draft' then raise exception 'Only a manager can submit a draft';end if;
  update public.marketplace_profiles set status='pending' where org_id=p.org_id;
 else
  if not public.has_role(auth.uid(),'admin') then raise exception 'Platform administrator required';end if;
  if new.action in ('approve','reject') and p.status<>'pending' then raise exception 'Only pending listings can be reviewed';end if;
  if new.action='suspend' and p.status<>'verified' then raise exception 'Only verified listings can be suspended';end if;
  if new.action='reinstate' and p.status<>'suspended' then raise exception 'Only suspended listings can be reinstated';end if;
  if new.action='approve' then
   update public.marketplace_profiles set status='verified' where org_id=p.org_id;
   perform swv_internal.mp_refresh_rating(p.org_id);
  else update public.marketplace_profiles set status=case when new.action in ('reject','reinstate') then 'draft' else 'suspended' end where org_id=p.org_id;end if;
  perform public.notify_org(p.org_id,'marketplace','Listing '||new.action,new.note,'/live/index.html');
 end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),new.action,'marketplace',p.org_id::text,jsonb_build_object('note',new.note));
 return new;
end $$;
create table public.review_moderation_events(
 id uuid primary key default gen_random_uuid(),review_id uuid not null references public.reviews(id),actor_id uuid not null default auth.uid() references public.profiles(id),
 action text not null check(action in ('hide','restore')),reason text not null check(length(trim(reason)) between 3 and 1000),created_at timestamptz not null default now()
);
alter table public.reviews add column moderated_hidden boolean not null default false;
revoke insert(moderated_hidden),update(moderated_hidden) on public.reviews from authenticated,anon;
alter table public.review_moderation_events enable row level security;
revoke all on public.review_moderation_events from public,anon,authenticated;
grant select on public.review_moderation_events to authenticated;
grant insert(review_id,action,reason) on public.review_moderation_events to authenticated;
create policy swv_review_mod_read on public.review_moderation_events for select to authenticated using(public.has_role(auth.uid(),'admin'));
create policy swv_review_mod_insert on public.review_moderation_events for insert to authenticated with check(actor_id=auth.uid() and public.has_role(auth.uid(),'admin'));
create or replace function swv_internal.mp_refresh_rating(oid uuid) returns void language sql security definer set search_path='' as $$
 update public.marketplace_profiles p set rating_count=x.n,rating_average=x.avg from
 (select count(*)::int n,coalesce(round(avg(r.rating),2),0) avg from public.reviews r join public.bookings b on b.id=r.booking_id and b.customer_id=r.customer_id and b.org_id=r.org_id where r.org_id=oid and b.status='delivered' and not r.moderated_hidden) x where p.org_id=oid
$$;
create or replace function swv_internal.apply_review_moderation() returns trigger language plpgsql security definer set search_path='' as $$
declare r public.reviews%rowtype;
begin
 if auth.uid() is null or new.actor_id<>auth.uid() or not public.has_role(auth.uid(),'admin') then raise exception 'Administrator required';end if;
 select * into r from public.reviews where id=new.review_id for update;
 if r.id is null or r.moderated_hidden=(new.action='hide') then raise exception 'Review already in requested state';end if;
 update public.reviews set moderated_hidden=(new.action='hide') where id=r.id;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'review_'||new.action,'reviews',r.id::text,jsonb_build_object('reason',new.reason));
 return new;
end $$;
create trigger swv_review_moderate after insert on public.review_moderation_events for each row execute function swv_internal.apply_review_moderation();
revoke all on function swv_internal.apply_review_moderation(),swv_internal.mp_refresh_rating(uuid),swv_internal.mp_verify() from public,anon,authenticated;
create table public.platform_service_routes(
 id uuid primary key default gen_random_uuid(),origin text not null check(length(trim(origin)) between 2 and 120),destination text not null check(length(trim(destination)) between 2 and 120),
 transport_mode text not null check(transport_mode in ('truck','van','pickup','car','motorcycle','bicycle','ship','air_cargo','train')),
 active boolean not null default false,updated_at timestamptz not null default now(),
 check(lower(trim(origin))<>lower(trim(destination)))
);
create unique index swv_route_unique on public.platform_service_routes(lower(trim(origin)),lower(trim(destination)),transport_mode);
alter table public.platform_service_routes enable row level security;
revoke all on public.platform_service_routes from public,anon,authenticated;
grant select on public.platform_service_routes to authenticated;
grant insert(origin,destination,transport_mode,active),update(active) on public.platform_service_routes to authenticated;
create policy swv_route_read on public.platform_service_routes for select to authenticated using(active or public.has_role(auth.uid(),'admin'));
create policy swv_route_insert on public.platform_service_routes for insert to authenticated with check(public.has_role(auth.uid(),'admin'));
create policy swv_route_update on public.platform_service_routes for update to authenticated using(public.has_role(auth.uid(),'admin')) with check(public.has_role(auth.uid(),'admin'));
create or replace function swv_internal.audit_route_config() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is null or not public.has_role(auth.uid(),'admin') then raise exception 'Administrator required';end if;
 new.updated_at=now();
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'route_'||lower(tg_op),'platform_service_routes',new.id::text,to_jsonb(new));return new;
end $$;
create trigger swv_route_audit before insert or update on public.platform_service_routes for each row execute function swv_internal.audit_route_config();
revoke all on function swv_internal.audit_route_config() from public,anon,authenticated;
