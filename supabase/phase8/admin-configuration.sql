
create table public.platform_service_categories(
 capability public.provider_capability primary key,
 display_name text not null check(length(trim(display_name)) between 2 and 100),
 description text not null default '' check(length(description)<=1000),
 updated_at timestamptz not null default now()
);
insert into public.platform_service_categories(capability,display_name)
select v,initcap(replace(v::text,'_',' ')) from unnest(enum_range(null::public.provider_capability)) v;
create table public.platform_preferences(
 id boolean primary key default true check(id),
 support_notice text not null default '' check(length(support_notice)<=1000),
 updated_at timestamptz not null default now()
);
insert into public.platform_preferences default values;
alter table public.platform_service_categories enable row level security;
alter table public.platform_preferences enable row level security;
revoke all on public.platform_service_categories,public.platform_preferences from public,anon,authenticated;
grant select on public.platform_service_categories,public.platform_preferences to authenticated;
grant update(display_name,description) on public.platform_service_categories to authenticated;
grant update(support_notice) on public.platform_preferences to authenticated;
create policy swv_category_read on public.platform_service_categories for select to authenticated using(auth.uid() is not null);
create policy swv_category_admin on public.platform_service_categories for update to authenticated using(public.has_role(auth.uid(),'admin')) with check(public.has_role(auth.uid(),'admin'));
create policy swv_preferences_read on public.platform_preferences for select to authenticated using(auth.uid() is not null);
create policy swv_preferences_admin on public.platform_preferences for update to authenticated using(public.has_role(auth.uid(),'admin')) with check(public.has_role(auth.uid(),'admin'));
create or replace function swv_internal.audit_platform_config() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is null or not public.has_role(auth.uid(),'admin') then raise exception 'Platform administrator required';end if;
 new.updated_at=now();
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'configuration_updated',tg_table_name,case when tg_table_name='platform_service_categories' then to_jsonb(new)->>'capability' else 'singleton' end,jsonb_build_object('before',to_jsonb(old),'after',to_jsonb(new)));
 return new;
end $$;
create trigger swv_category_audit before update on public.platform_service_categories for each row execute function swv_internal.audit_platform_config();
create trigger swv_preferences_audit before update on public.platform_preferences for each row execute function swv_internal.audit_platform_config();
revoke all on function swv_internal.audit_platform_config() from public,anon,authenticated;
-- Contact inbox: preserve original submissions; handling flag is the only browser update.
revoke update,delete on public.contact_messages from authenticated,anon;
grant update(handled) on public.contact_messages to authenticated;
create or replace function swv_internal.audit_contact_handling() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is null or not public.has_role(auth.uid(),'admin') then raise exception 'Administrator required';end if;
 if new.handled is distinct from old.handled then insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'contact_handled','contact_messages',new.id::text,jsonb_build_object('handled',new.handled));end if;
 return new;
end $$;
create trigger swv_contact_audit before update on public.contact_messages for each row execute function swv_internal.audit_contact_handling();
revoke all on function swv_internal.audit_contact_handling() from public,anon,authenticated;
