create or replace function public.farm_layout_view()
returns jsonb language sql stable security definer set search_path = ''
as $$
  select pg_catalog.jsonb_build_object('revision', revision, 'project', project)
  from farm_private.layout where singleton;
$$;
revoke all on function public.farm_layout_view() from public, anon, authenticated;
grant execute on function public.farm_layout_view() to anon;
notify pgrst, 'reload schema';
