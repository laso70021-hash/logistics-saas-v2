
-- Preserve the cancelled milestone in the same event history used by tracking.
create or replace function swv_internal.guard_rider_event() returns trigger language plpgsql security definer set search_path='' as $$
declare b public.bookings%rowtype;
begin
 if new.status='booked' then return new;end if;
 select * into b from public.bookings where id=new.booking_id for update;
 if new.status='cancelled' then
  if auth.uid() is null or new.created_by is distinct from auth.uid() or b.status<>'cancelled' or (b.customer_id<>auth.uid() and not public.can_dispatch_org(b.org_id)) or not exists(select 1 from public.booking_actions a where a.target_id=b.id and a.action='cancel_booking' and a.actor_id=auth.uid()) or exists(select 1 from public.booking_events e where e.booking_id=b.id and e.status='cancelled') then raise exception 'Cancellation requires authorized booking workflow';end if;
  new.created_at=now();return new;
 end if;
 if new.created_by is distinct from auth.uid() or not swv_internal.is_assigned_rider(b.id) or b.rider_state<>'accepted' or b.status in ('delivered','cancelled') then raise exception 'Only the assigned accepting rider may update delivery';end if;
 if new.status=b.status then raise exception 'Duplicate delivery stage';end if;
 if new.status='delivered' and (length(trim(coalesce(new.recipient_name,'')))<2 or length(trim(coalesce(new.proof_reference,'')))<3) then raise exception 'Recipient and proof reference required';end if;
 new.created_at=now();return new;
end $$;
create or replace function swv_internal.record_cancelled_booking() returns trigger language plpgsql security definer set search_path='' as $$
begin
 if new.action='cancel_booking' then
 insert into public.booking_events(booking_id,status,note,created_by) values(new.target_id,'cancelled',new.reason,new.actor_id);
 end if;return new;
end $$;
revoke all on function swv_internal.guard_rider_event(),swv_internal.record_cancelled_booking() from public,anon,authenticated;
-- PostgreSQL executes triggers of the same type alphabetically; apply_booking_action runs first.
create trigger swv_record_cancelled_booking after insert on public.booking_actions for each row execute function swv_internal.record_cancelled_booking();
