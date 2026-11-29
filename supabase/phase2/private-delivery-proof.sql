
insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('booking-delivery-proof','booking-delivery-proof',false,5242880,array['image/jpeg','image/png','image/webp']);
alter table public.booking_events add column photo_path text;
alter table public.booking_events add column signature_path text;
create or replace function swv_internal.proof_upload_allowed(path text) returns boolean language sql stable security definer set search_path='' as $$
 select auth.uid() is not null and path ~ '^[0-9a-f-]{36}/(photo|signature)-[0-9a-f-]{36}\.(jpg|png|webp)$' and exists(select 1 from public.bookings b where b.id::text=split_part(path,'/',1) and b.status='out_for_delivery' and b.rider_state='accepted' and swv_internal.is_assigned_rider(b.id))
$$;
create or replace function swv_internal.proof_read_allowed(path text) returns boolean language sql stable security definer set search_path='' as $$
select auth.uid() is not null and exists(select 1 from public.booking_events e where e.status='delivered' and (e.photo_path=path or e.signature_path=path) and (public.can_see_booking(e.booking_id) or swv_internal.is_assigned_rider(e.booking_id) or public.has_role(auth.uid(),'admin')))
$$;
create or replace function swv_internal.proof_pending_delete(path text) returns boolean language sql stable security definer set search_path='' as $$
select swv_internal.proof_upload_allowed(path) and not exists(select 1 from public.booking_events e where e.photo_path=path or e.signature_path=path)
$$;
revoke all on function swv_internal.proof_upload_allowed(text),swv_internal.proof_read_allowed(text),swv_internal.proof_pending_delete(text) from public,anon;
grant execute on function swv_internal.proof_upload_allowed(text),swv_internal.proof_read_allowed(text),swv_internal.proof_pending_delete(text) to authenticated;
create policy swv_proof_insert on storage.objects for insert to authenticated with check(bucket_id='booking-delivery-proof' and swv_internal.proof_upload_allowed(name));
create policy swv_proof_select on storage.objects for select to authenticated using(bucket_id='booking-delivery-proof' and (swv_internal.proof_read_allowed(name) or (owner_id=auth.uid()::text and swv_internal.proof_upload_allowed(name))));
create policy swv_proof_delete_pending on storage.objects for delete to authenticated using(bucket_id='booking-delivery-proof' and owner_id=auth.uid()::text and swv_internal.proof_pending_delete(name));
create or replace function swv_internal.guard_proof_files() returns trigger language plpgsql security definer set search_path='' as $$
declare file text; prefix text;
begin
 if new.photo_path is null and new.signature_path is null then return new;end if;
 if new.status<>'delivered' then raise exception 'Proof files are only allowed for final delivery';end if;
 foreach prefix in array array['photo','signature'] loop
  file=case when prefix='photo' then new.photo_path else new.signature_path end;
  if file is not null and (split_part(file,'/',1)<>new.booking_id::text or split_part(file,'/',2) not like prefix||'-%' or not exists(select 1 from storage.objects o where o.bucket_id='booking-delivery-proof' and o.name=file and o.owner_id=auth.uid()::text)) then raise exception 'Proof file is missing or not owned by assigned rider';end if;
 end loop;return new;
end $$;
revoke all on function swv_internal.guard_proof_files() from public,anon,authenticated;
create trigger swv_guard_proof_files before insert on public.booking_events for each row execute function swv_internal.guard_proof_files();
