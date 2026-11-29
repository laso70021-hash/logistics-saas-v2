-- Phase 10A: least-privilege browser grants for server-managed entities.
-- Existing RLS policies remain unchanged. Controlled definer workflows retain their own privileges.
revoke insert,update,delete,truncate,trigger,references on public.bookings,public.organization_members,public.user_roles from public,anon,authenticated;
revoke insert,update,delete,truncate,trigger,references on public.profiles from public,anon,authenticated;
grant update(full_name,phone) on public.profiles to authenticated;
revoke all on public.rate_limits from public,anon,authenticated;
-- Retire browser access to unused legacy administrative/bypass RPCs.
revoke execute on function public.admin_set_account_type(uuid,public.account_type),public.admin_set_admin(uuid,boolean),public.create_provider_shipment(uuid,uuid,text,public.provider_capability,text,text,text,numeric,date,text,numeric,text,uuid,uuid),public.can_update_booking(uuid),public.admin_stats() from public,anon,authenticated;
