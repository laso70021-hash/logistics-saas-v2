
create table public.ai_platform_settings(
 id boolean primary key default true check(id),
 enabled boolean not null default true,
 chat_enabled boolean not null default false,
 document_enabled boolean not null default false,
 max_hourly integer not null default 10 check(max_hourly between 1 and 10),
 max_daily_user integer not null default 30 check(max_daily_user between 1 and 30),
 max_daily_platform integer not null default 100 check(max_daily_platform between 1 and 100),
 updated_at timestamptz not null default now()
);
insert into public.ai_platform_settings default values;
alter table public.ai_platform_settings enable row level security;
revoke all on public.ai_platform_settings from public,anon,authenticated;
grant select on public.ai_platform_settings to authenticated,service_role;
grant update(enabled,chat_enabled,document_enabled,max_hourly,max_daily_user,max_daily_platform) on public.ai_platform_settings to authenticated;
create policy swv_ai_settings_read on public.ai_platform_settings for select to authenticated using(auth.uid() is not null);
create policy swv_ai_settings_update on public.ai_platform_settings for update to authenticated using(public.has_role(auth.uid(),'admin')) with check(public.has_role(auth.uid(),'admin'));
create trigger swv_ai_settings_audit before update on public.ai_platform_settings for each row execute function swv_internal.audit_platform_config();
alter table public.ai_usage_events add column request_kind text not null default 'report' check(request_kind in ('report','chat','case','document'));
grant insert(request_kind) on public.ai_usage_events to service_role;
create or replace function swv_internal.guard_ai_usage() returns trigger language plpgsql security definer set search_path='' as $$
declare cfg public.ai_platform_settings%rowtype;
begin
 new.created_at=clock_timestamp();
 perform pg_advisory_xact_lock(942031,1);
 select * into cfg from public.ai_platform_settings where id;
 if not found or not cfg.enabled or (new.request_kind in ('chat','case') and not cfg.chat_enabled) or (new.request_kind='document' and not cfg.document_enabled) then raise exception 'AI feature disabled';end if;
 if (select count(*) from public.ai_usage_events where created_at>=date_trunc('day',now() at time zone 'UTC') at time zone 'UTC')>=cfg.max_daily_platform then raise exception 'AI daily platform quota reached';end if;
 if (select count(*) from public.ai_usage_events where user_id=new.user_id and created_at>=now()-interval '1 hour')>=cfg.max_hourly or (select count(*) from public.ai_usage_events where user_id=new.user_id and created_at>=now()-interval '24 hours')>=cfg.max_daily_user then raise exception 'AI account quota reached';end if;
 return new;
end $$;
revoke all on function swv_internal.guard_ai_usage() from public,anon,authenticated;

-- RLS-scoped case metadata only. No free-text case messages, contact or payment details.
create or replace function public.swv_ai_case_context(p_case uuid)
returns jsonb language plpgsql stable security invoker set search_path='' as $$
declare c public.platform_cases%rowtype; n bigint; e bigint; last_event timestamptz;
begin
 if auth.uid() is null then raise exception 'Authentication required' using errcode='42501';end if;
 select * into c from public.platform_cases where id=p_case;
 if c.id is null then raise exception 'Case not accessible' using errcode='42501';end if;
 select count(*),max(created_at) into n,last_event from public.platform_case_events where case_id=c.id;
 select count(*) into e from public.platform_evidence where case_id=c.id and status<>'pending';
 return jsonb_build_object('kind',c.kind,'status',c.status,'created_at',c.created_at,'updated_at',c.updated_at,'event_count',n,'attachment_count',e,'last_event_at',last_event,'booking_linked',c.booking_id is not null);
end $$;
revoke all on function public.swv_ai_case_context(uuid) from public,anon,authenticated;
grant execute on function public.swv_ai_case_context(uuid) to authenticated;
