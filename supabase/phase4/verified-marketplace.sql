
create table public.marketplace_profiles(
 org_id uuid primary key references public.organizations(id),
 display_name text not null check(length(trim(display_name)) between 2 and 120),
 city text not null check(length(trim(city)) between 2 and 100),
 country text not null check(length(trim(country)) between 2 and 100),
 description text not null check(length(trim(description)) between 10 and 2000),
 status text not null default 'draft' check(status in ('draft','pending','verified','suspended')),
 rating_average numeric(3,2) not null default 0, rating_count integer not null default 0,
 updated_at timestamptz not null default now()
);
create table public.marketplace_services(
 id uuid primary key default gen_random_uuid(), org_id uuid not null references public.marketplace_profiles(org_id),
 capability public.provider_capability not null,
 title text not null check(length(trim(title)) between 2 and 120),
 description text not null check(length(trim(description)) between 5 and 1000),
 transport_mode text not null check(transport_mode in ('truck','van','pickup','car','motorcycle','bicycle','ship','air_cargo','train')),
 service_area text not null check(length(trim(service_area)) between 2 and 200),
 starting_price numeric(14,2) check(starting_price>0 and starting_price::text<>'NaN'),
 currency text not null default 'TZS' check(currency ~ '^[A-Z]{3}$'),
 active boolean not null default false,
 created_at timestamptz not null default now(),
 foreign key(org_id,capability) references public.provider_capabilities(org_id,capability),
 unique(org_id,id)
);
create table public.marketplace_verification(
 id uuid primary key default gen_random_uuid(),org_id uuid not null references public.marketplace_profiles(org_id),
 actor_id uuid not null default auth.uid() references public.profiles(id),
 action text not null check(action in ('submit','approve','reject','suspend')),
 note text not null check(length(trim(note)) between 3 and 1000),
 created_at timestamptz not null default now()
);
alter table public.shipment_requests add column marketplace_org_id uuid references public.marketplace_profiles(org_id);
alter table public.shipment_requests add column marketplace_service_id uuid;
alter table public.shipment_requests add constraint swv_marketplace_request_pair check((marketplace_org_id is null)=(marketplace_service_id is null));
alter table public.shipment_requests add foreign key(marketplace_org_id,marketplace_service_id) references public.marketplace_services(org_id,id);
create index swv_marketplace_request_org on public.shipment_requests(marketplace_org_id);
create index swv_marketplace_service_org on public.marketplace_services(org_id,active);
alter table public.marketplace_profiles enable row level security;
alter table public.marketplace_services enable row level security;
alter table public.marketplace_verification enable row level security;
revoke all on public.marketplace_profiles,public.marketplace_services,public.marketplace_verification from public,anon,authenticated;
grant select on public.marketplace_profiles,public.marketplace_services,public.marketplace_verification to authenticated;
grant insert(org_id,display_name,city,country,description),update(display_name,city,country,description) on public.marketplace_profiles to authenticated;
grant insert(org_id,capability,title,description,transport_mode,service_area,starting_price,currency,active),update(title,description,transport_mode,service_area,starting_price,currency,active) on public.marketplace_services to authenticated;
grant insert(org_id,action,note) on public.marketplace_verification to authenticated;
create policy mp_profiles_read on public.marketplace_profiles for select to authenticated using(status='verified' or public.is_org_member(org_id) or public.has_role(auth.uid(),'admin'));
create policy mp_profiles_create on public.marketplace_profiles for insert to authenticated with check(public.is_org_manager(org_id) and status='draft');
create policy mp_profiles_edit on public.marketplace_profiles for update to authenticated using(public.is_org_manager(org_id) and status<>'suspended') with check(public.is_org_manager(org_id) and status<>'suspended');
create policy mp_services_read on public.marketplace_services for select to authenticated using(public.is_org_member(org_id) or public.has_role(auth.uid(),'admin') or (active and exists(select 1 from public.marketplace_profiles p where p.org_id=marketplace_services.org_id and p.status='verified')));
create policy mp_services_create on public.marketplace_services for insert to authenticated with check(public.is_org_manager(org_id));
create policy mp_services_edit on public.marketplace_services for update to authenticated using(public.is_org_manager(org_id)) with check(public.is_org_manager(org_id));
create policy mp_verification_read on public.marketplace_verification for select to authenticated using(public.is_org_manager(org_id) or public.has_role(auth.uid(),'admin'));
create policy mp_verification_create on public.marketplace_verification for insert to authenticated with check(actor_id=auth.uid() and ((action='submit' and public.is_org_manager(org_id)) or (action<>'submit' and public.has_role(auth.uid(),'admin'))));
create or replace function swv_internal.mp_refresh_rating(oid uuid) returns void language sql security definer set search_path='' as $$
 update public.marketplace_profiles p set rating_count=x.n,rating_average=x.avg from
 (select count(*)::int n,coalesce(round(avg(r.rating),2),0) avg from public.reviews r join public.bookings b on b.id=r.booking_id and b.customer_id=r.customer_id and b.org_id=r.org_id where r.org_id=oid and b.status='delivered') x where p.org_id=oid
$$;
create or replace function swv_internal.mp_profile_guard() returns trigger language plpgsql set search_path='' as $$
begin
 if tg_op='UPDATE' and (new.display_name,new.city,new.country,new.description) is distinct from (old.display_name,old.city,old.country,old.description) then
  if old.status='suspended' then raise exception 'Suspended listing cannot be edited';end if;
  new.status='draft';
 end if;
 new.updated_at=now();return new;
end $$;
create trigger swv_mp_profile_guard before update on public.marketplace_profiles for each row execute function swv_internal.mp_profile_guard();
create or replace function swv_internal.mp_review_refresh() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if tg_op='DELETE' then perform swv_internal.mp_refresh_rating(old.org_id);return old;end if;
 perform swv_internal.mp_refresh_rating(new.org_id);return new;
end $$;
create trigger swv_mp_review_refresh after insert or update or delete on public.reviews for each row execute function swv_internal.mp_review_refresh();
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
  if new.action='approve' then
   update public.marketplace_profiles set status='verified' where org_id=p.org_id;
   perform swv_internal.mp_refresh_rating(p.org_id);
  else update public.marketplace_profiles set status=case when new.action='reject' then 'draft' else 'suspended' end where org_id=p.org_id;end if;
  perform public.notify_org(p.org_id,'marketplace','Listing '||new.action,new.note,'/live/index.html');
 end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),new.action,'marketplace',p.org_id::text,jsonb_build_object('note',new.note));
 return new;
end $$;
create trigger swv_mp_verify after insert on public.marketplace_verification for each row execute function swv_internal.mp_verify();
create or replace function swv_internal.mp_target_request() returns trigger language plpgsql security definer set search_path='' as $$
declare s public.marketplace_services%rowtype;
begin
 if tg_op='UPDATE' then
  if (new.marketplace_org_id,new.marketplace_service_id) is distinct from (old.marketplace_org_id,old.marketplace_service_id) then raise exception 'Marketplace request target is immutable';end if;return new;
 end if;
 if new.marketplace_service_id is null then return new;end if;
 select * into s from public.marketplace_services where id=new.marketplace_service_id and org_id=new.marketplace_org_id and active for share;
 if auth.uid() is null or new.customer_id<>auth.uid() or s.id is null or public.is_org_member(s.org_id) or not exists(select 1 from public.marketplace_profiles p where p.org_id=s.org_id and p.status='verified') then raise exception 'Service unavailable';end if;
 if new.transport_mode is distinct from s.transport_mode or new.required_capability<>s.capability then raise exception 'Request must match the selected service';end if;
 new.service_type=s.title;perform public.notify_org(s.org_id,'marketplace','New marketplace quotation request',s.title,'/live/index.html');return new;
end $$;
create trigger swv_mp_target_request before insert or update on public.shipment_requests for each row execute function swv_internal.mp_target_request();
create policy swv_mp_request_scope on public.shipment_requests as restrictive for select to authenticated using(marketplace_org_id is null or customer_id=auth.uid() or public.is_org_member(marketplace_org_id) or public.has_role(auth.uid(),'admin') or swv_internal.rider_request(id));
create or replace function swv_internal.mp_quote_scope() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if exists(select 1 from public.shipment_requests r where r.id=new.request_id and r.marketplace_org_id is not null and r.marketplace_org_id<>new.org_id) then raise exception 'Quotation must come from selected marketplace provider';end if;
 return new;
end $$;
create trigger swv_mp_quote_scope before insert on public.quotes for each row execute function swv_internal.mp_quote_scope();
-- Review identities and comments are restricted to booking parties; directory exposes aggregate ratings only.
drop policy "Signed-in users read reviews" on public.reviews;
create policy swv_reviews_parties on public.reviews for select to authenticated using(customer_id=auth.uid() or public.is_org_member(org_id) or public.has_role(auth.uid(),'admin'));
revoke update on public.reviews from authenticated,anon;
grant update(rating,comment) on public.reviews to authenticated;
revoke all on function swv_internal.mp_refresh_rating(uuid),swv_internal.mp_profile_guard(),swv_internal.mp_review_refresh(),swv_internal.mp_verify(),swv_internal.mp_target_request(),swv_internal.mp_quote_scope() from public,anon,authenticated;
