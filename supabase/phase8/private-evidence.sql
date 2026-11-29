
create table public.platform_evidence(
 id uuid primary key default gen_random_uuid(),
 kind text not null check(kind in ('compliance','case')),
 org_id uuid references public.organizations(id),case_id uuid references public.platform_cases(id),
 label text not null check(length(trim(label)) between 3 and 150),
 file_name text not null check(length(file_name) between 1 and 200),
 mime_type text not null check(mime_type in ('application/pdf','image/jpeg','image/png')),
 byte_size integer not null check(byte_size between 1 and 10485760),
 uploaded_by uuid not null default auth.uid() references public.profiles(id),
 status text not null default 'pending' check(status in ('pending','submitted','accepted','rejected')),
 review_note text,reviewed_by uuid references public.profiles(id),reviewed_at timestamptz,
 created_at timestamptz not null default now(),
 check((kind='compliance' and org_id is not null and case_id is null) or (kind='case' and org_id is null and case_id is not null))
);
create index swv_evidence_org on public.platform_evidence(org_id);
create index swv_evidence_case on public.platform_evidence(case_id);
alter table public.platform_evidence enable row level security;
revoke all on public.platform_evidence from public,anon,authenticated;
grant select on public.platform_evidence to authenticated;
grant insert(kind,org_id,case_id,label,file_name,mime_type,byte_size),update(status,review_note) on public.platform_evidence to authenticated;
create or replace function swv_internal.evidence_access(k text,o uuid,cid uuid,writing boolean) returns boolean
language sql stable security definer set search_path='' as $$
select auth.uid() is not null and (
 (k='compliance' and (public.is_org_manager(o) or (not writing and public.has_role(auth.uid(),'admin'))))
 or (k='case' and exists(select 1 from public.platform_cases c left join public.bookings b on b.id=c.booking_id where c.id=cid
 and (not writing or c.status in ('open','in_review'))
 and (c.opened_by=auth.uid() or public.has_role(auth.uid(),'admin') or (c.kind='dispute' and (b.customer_id=auth.uid() or public.can_dispatch_org(c.org_id))))))
)
$$;
revoke all on function swv_internal.evidence_access(text,uuid,uuid,boolean) from public,anon;
grant execute on function swv_internal.evidence_access(text,uuid,uuid,boolean) to authenticated;
create policy swv_evidence_read on public.platform_evidence for select to authenticated using(swv_internal.evidence_access(kind,org_id,case_id,false) and (status<>'pending' or uploaded_by=auth.uid() or public.has_role(auth.uid(),'admin')));
create policy swv_evidence_create on public.platform_evidence for insert to authenticated with check(uploaded_by=auth.uid() and swv_internal.evidence_access(kind,org_id,case_id,true));
create policy swv_evidence_update on public.platform_evidence for update to authenticated using((status='pending' and uploaded_by=auth.uid()) or (kind='compliance' and status='submitted' and public.has_role(auth.uid(),'admin'))) with check(swv_internal.evidence_access(kind,org_id,case_id,false));
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('platform-private-evidence','platform-private-evidence',false,10485760,array['application/pdf','image/jpeg','image/png']);
create or replace function swv_internal.evidence_object_access(path text,writing boolean) returns boolean language sql stable security definer set search_path='' as $$
select auth.uid() is not null and exists(select 1 from public.platform_evidence e where e.id::text=path
 and swv_internal.evidence_access(e.kind,e.org_id,e.case_id,writing)
 and (case when writing then e.status='pending' and e.uploaded_by=auth.uid() else e.status<>'pending' or e.uploaded_by=auth.uid() end))
$$;
revoke all on function swv_internal.evidence_object_access(text,boolean) from public,anon;
grant execute on function swv_internal.evidence_object_access(text,boolean) to authenticated;
create policy swv_platform_evidence_upload on storage.objects for insert to authenticated with check(bucket_id='platform-private-evidence' and swv_internal.evidence_object_access(name,true));
create policy swv_platform_evidence_download on storage.objects for select to authenticated using(bucket_id='platform-private-evidence' and swv_internal.evidence_object_access(name,false));
create or replace function swv_internal.guard_platform_evidence() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if auth.uid() is null then raise exception 'Authentication required';end if;
 if tg_op='INSERT' then
  if new.uploaded_by<>auth.uid() or not swv_internal.evidence_access(new.kind,new.org_id,new.case_id,true) then raise exception 'Evidence upload permission denied';end if;
  new.status='pending';return new;
 end if;
 if old.status='pending' then
  if old.uploaded_by<>auth.uid() or new.status<>'submitted' or not swv_internal.evidence_access(old.kind,old.org_id,old.case_id,true) then raise exception 'Only the uploader can submit a pending file';end if;
  if not exists(select 1 from storage.objects s where s.bucket_id='platform-private-evidence' and s.name=old.id::text and s.owner_id=auth.uid()::text and s.metadata->>'mimetype'=old.mime_type and s.metadata->>'size'=old.byte_size::text) then raise exception 'Matching uploaded file not found';end if;
  new.review_note=null;
 elsif old.kind='compliance' and old.status='submitted' then
  if not public.has_role(auth.uid(),'admin') or old.uploaded_by=auth.uid() or new.status not in ('accepted','rejected') or length(trim(coalesce(new.review_note,''))) not between 3 and 1000 then raise exception 'Independent compliance review required';end if;
  new.reviewed_by=auth.uid();new.reviewed_at=now();
 else raise exception 'Evidence history is immutable';end if;
 insert into public.audit_logs(actor_id,action,entity,entity_id,details) values(auth.uid(),'evidence_'||new.status,'platform_evidence',new.id::text,jsonb_build_object('kind',new.kind,'org_id',new.org_id,'case_id',new.case_id,'review_note',new.review_note));
 return new;
end $$;
create trigger swv_evidence_guard before insert or update on public.platform_evidence for each row execute function swv_internal.guard_platform_evidence();
revoke all on function swv_internal.guard_platform_evidence() from public,anon,authenticated;
