
-- Additive warehouse schema; no demo data.
create table public.warehouses (
 id uuid primary key default gen_random_uuid(), org_id uuid not null references public.organizations(id),
 code text not null check(code ~ '^[A-Z0-9]{1,16}$'), name text not null check(length(trim(name))>0),
 created_at timestamptz not null default now(), unique(org_id,code), unique(org_id,id)
);
create table public.warehouse_floors (
 id uuid primary key default gen_random_uuid(), org_id uuid not null, warehouse_id uuid not null,
 code text not null check(code ~ '^[A-Z0-9]{1,16}$'), name text not null check(length(trim(name))>0),
 width integer not null check(width between 10 and 1000), height integer not null check(height between 10 and 1000),
 created_at timestamptz not null default now(), foreign key(org_id,warehouse_id) references public.warehouses(org_id,id),
 unique(warehouse_id,code), unique(org_id,id), unique(org_id,warehouse_id,id)
);
create table public.warehouse_objects (
 id uuid primary key default gen_random_uuid(), org_id uuid not null, warehouse_id uuid not null, floor_id uuid not null,
 code text not null check(code ~ '^[A-Z0-9]{1,16}$'), kind text not null check(kind in ('rack','receiving','staging','packing','dispatch','office','blocked')),
 x integer not null check(x>=0), y integer not null check(y>=0), width integer not null check(width between 1 and 1000), height integer not null check(height between 1 and 1000),
 levels integer not null default 0, bins_per_level integer not null default 0,
 created_at timestamptz not null default now(),
 check((kind='rack' and levels between 1 and 12 and bins_per_level between 1 and 30) or (kind<>'rack' and levels=0 and bins_per_level=0)),
 foreign key(org_id,warehouse_id,floor_id) references public.warehouse_floors(org_id,warehouse_id,id),
 unique(floor_id,code), unique(org_id,warehouse_id,id)
);
create table public.warehouse_bins (
 id uuid primary key default gen_random_uuid(), org_id uuid not null, warehouse_id uuid not null, rack_id uuid not null,
 level_no integer not null check(level_no between 1 and 12), bin_no integer not null check(bin_no between 1 and 30),
 foreign key(org_id,warehouse_id,rack_id) references public.warehouse_objects(org_id,warehouse_id,id),
 unique(rack_id,level_no,bin_no), unique(org_id,warehouse_id,id)
);
create table public.warehouse_packages (
 id uuid primary key default gen_random_uuid(), org_id uuid not null, warehouse_id uuid not null,
 customer_id uuid references public.profiles(id), booking_id uuid references public.bookings(id),
 code text not null check(code ~ '^[A-Z0-9-]{1,40}$'), sku text not null check(length(trim(sku))>0), name text not null check(length(trim(name))>0),
 quantity integer not null check(quantity>0), status text not null default 'received' check(status in ('received','stored','picked','packed','released')),
 bin_id uuid, created_at timestamptz not null default now(), updated_at timestamptz not null default now(),
 foreign key(org_id,warehouse_id) references public.warehouses(org_id,id),
 foreign key(org_id,warehouse_id,bin_id) references public.warehouse_bins(org_id,warehouse_id,id),
 unique(org_id,code), unique(org_id,id),
 check((status='stored' and bin_id is not null) or (status<>'stored' and bin_id is null))
);
create unique index swv_bin_occupancy on public.warehouse_packages(bin_id) where bin_id is not null;
create table public.warehouse_movements (
 id uuid primary key default gen_random_uuid(), org_id uuid not null, package_id uuid not null,
 previous_status text, status text not null, from_bin_id uuid, to_bin_id uuid, quantity integer not null,
 actor_id uuid references public.profiles(id), created_at timestamptz not null default now(),
 foreign key(org_id,package_id) references public.warehouse_packages(org_id,id)
);
create index swv_warehouse_packages_org_status on public.warehouse_packages(org_id,status);
create index swv_warehouse_movements_package on public.warehouse_movements(package_id,created_at);

create or replace function swv_internal.can_warehouse(o uuid) returns boolean language sql stable security definer set search_path='' as $$
 select auth.uid() is not null and exists(select 1 from public.organization_members m where m.org_id=o and m.user_id=auth.uid() and m.role in ('owner','admin','warehouse_manager'))
$$;
revoke all on function swv_internal.can_warehouse(uuid) from public,anon;
grant usage on schema swv_internal to authenticated;
grant execute on function swv_internal.can_warehouse(uuid) to authenticated;
do $$
declare t text;
begin
 foreach t in array array['warehouses','warehouse_floors','warehouse_objects','warehouse_bins','warehouse_packages','warehouse_movements'] loop
  execute format('alter table public.%I enable row level security',t);
  execute format('revoke all on public.%I from public,anon,authenticated',t);
  execute format('grant select on public.%I to authenticated',t);
  execute format('create policy warehouse_staff_read on public.%I for select to authenticated using (swv_internal.can_warehouse(org_id) or public.has_role(auth.uid(),''admin''))',t);
 end loop;
 foreach t in array array['warehouses','warehouse_floors','warehouse_objects','warehouse_packages'] loop
  execute format('grant insert on public.%I to authenticated',t);
  execute format('create policy warehouse_staff_insert on public.%I for insert to authenticated with check (swv_internal.can_warehouse(org_id))',t);
 end loop;
 foreach t in array array['warehouse_objects','warehouse_packages'] loop
  execute format('create policy warehouse_staff_update on public.%I for update to authenticated using (swv_internal.can_warehouse(org_id)) with check (swv_internal.can_warehouse(org_id))',t);
 end loop;
end $$;
grant update(x,y,width,height) on public.warehouse_objects to authenticated;
grant update(status,bin_id,booking_id) on public.warehouse_packages to authenticated;
create policy warehouse_customer_packages on public.warehouse_packages for select to authenticated using(customer_id=auth.uid());
-- No customer layout access, no client writes to bins or movement history.

create or replace function swv_internal.guard_warehouse_object() returns trigger
language plpgsql security definer set search_path='' as $$
declare f public.warehouse_floors%rowtype;
begin
 select * into f from public.warehouse_floors where id=new.floor_id and org_id=new.org_id and warehouse_id=new.warehouse_id for update;
 if f.id is null or new.x+new.width>f.width or new.y+new.height>f.height then raise exception 'Object outside floor boundaries'; end if;
 if tg_op='UPDATE' and (new.org_id,new.warehouse_id,new.floor_id,new.code,new.kind,new.levels,new.bins_per_level) is distinct from (old.org_id,old.warehouse_id,old.floor_id,old.code,old.kind,old.levels,old.bins_per_level) then raise exception 'Object identity and bin structure are immutable'; end if;
 if exists(select 1 from public.warehouse_objects o where o.floor_id=new.floor_id and o.id<>new.id and new.x<o.x+o.width and o.x<new.x+new.width and new.y<o.y+o.height and o.y<new.y+new.height) then raise exception 'Layout object overlaps another object';end if;
 return new;
end $$;
create trigger swv_guard_object before insert or update on public.warehouse_objects for each row execute function swv_internal.guard_warehouse_object();
create or replace function swv_internal.create_warehouse_bins() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.kind='rack' then
 insert into public.warehouse_bins(org_id,warehouse_id,rack_id,level_no,bin_no)
 select new.org_id,new.warehouse_id,new.id,l,b from generate_series(1,new.levels) l cross join generate_series(1,new.bins_per_level) b;
 end if;
 return new;
end $$;
create trigger swv_create_bins after insert on public.warehouse_objects for each row execute function swv_internal.create_warehouse_bins();

create or replace function swv_internal.guard_warehouse_package() returns trigger language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
 if tg_op='INSERT' then
  if new.status<>'received' or new.bin_id is not null then raise exception 'New packages must be received first';end if;
 else
  if (new.org_id,new.warehouse_id,new.code,new.sku,new.name,new.quantity,new.customer_id) is distinct from (old.org_id,old.warehouse_id,old.code,old.sku,old.name,old.quantity,old.customer_id) then raise exception 'Package identity and received quantity cannot be changed';end if;
  if old.status='released' then raise exception 'Released packages are immutable';end if;
  if new.status<>old.status and not ((old.status='received' and new.status='stored') or (old.status='stored' and new.status='picked') or (old.status='picked' and new.status='packed') or (old.status='packed' and new.status='released')) then raise exception 'Invalid warehouse status transition';end if;
  if old.status in ('picked','packed') and new.booking_id is distinct from old.booking_id then raise exception 'Booking locked after picking';end if;
 end if;
 if new.booking_id is not null then
  select * into b from public.bookings where id=new.booking_id and org_id=new.org_id for share;
  if b.id is null or new.customer_id is distinct from b.customer_id then raise exception 'Booking must belong to the package customer and organization';end if;
  if b.status='cancelled' then raise exception 'Booking cancelled';end if;
  if new.status='released' and b.status not in ('picked_up','in_transit','at_hub','out_for_delivery','delivered') then raise exception 'Booking pickup must be recorded before warehouse release';end if;
 end if;
 if new.status in ('picked','packed','released') and new.booking_id is null then raise exception 'Select a confirmed booking before picking';end if;
 new.updated_at=now();return new;
end $$;
create trigger swv_guard_package before insert or update on public.warehouse_packages for each row execute function swv_internal.guard_warehouse_package();
create or replace function swv_internal.log_warehouse_movement() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if tg_op='INSERT' then
 insert into public.warehouse_movements(org_id,package_id,status,to_bin_id,quantity,actor_id) values(new.org_id,new.id,new.status,new.bin_id,new.quantity,auth.uid());
 elsif (old.status,old.bin_id,old.booking_id) is distinct from (new.status,new.bin_id,new.booking_id) then
 insert into public.warehouse_movements(org_id,package_id,previous_status,status,from_bin_id,to_bin_id,quantity,actor_id) values(new.org_id,new.id,old.status,new.status,old.bin_id,new.bin_id,new.quantity,auth.uid());
 end if;return new;
end $$;
create trigger swv_log_package after insert or update on public.warehouse_packages for each row execute function swv_internal.log_warehouse_movement();
revoke all on function swv_internal.guard_warehouse_object(),swv_internal.create_warehouse_bins(),swv_internal.guard_warehouse_package(),swv_internal.log_warehouse_movement() from public,anon,authenticated;
