create or replace function public.farm_layout_load(access_code text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare current_layout farm_private.layout%rowtype;
begin
  select * into strict current_layout from farm_private.layout where singleton;
  if access_code is null or (access_code !~ '^[0-9]{8}$' and char_length(access_code) not between 24 and 128) or
     current_layout.access_digest is null or
     current_layout.access_digest <> pg_catalog.sha256(pg_catalog.convert_to(access_code, 'UTF8')) then
    raise exception 'Access denied' using errcode = '42501';
  end if;
  return pg_catalog.jsonb_build_object('revision', current_layout.revision, 'project', current_layout.project);
end;
$$;

create or replace function public.farm_layout_rotate_code(access_code text, new_code text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  current_digest bytea;
  next_digest bytea;
begin
  select access_digest into strict current_digest
    from farm_private.layout where singleton for update;
  if access_code is null or (access_code !~ '^[0-9]{8}$' and char_length(access_code) not between 24 and 128) or
     current_digest is null or
     current_digest <> pg_catalog.sha256(pg_catalog.convert_to(access_code, 'UTF8')) then
    raise exception 'Access denied' using errcode = '42501';
  end if;
  if new_code is null or new_code !~ '^[0-9]{8}$' then
    raise exception 'Invalid new code' using errcode = '22023';
  end if;

  next_digest := pg_catalog.sha256(pg_catalog.convert_to(new_code, 'UTF8'));
  if next_digest = current_digest then
    raise exception 'New code matches current code' using errcode = '22023';
  end if;

  update farm_private.layout set access_digest = next_digest where singleton;
  return pg_catalog.jsonb_build_object('status', 'rotated');
end;
$$;

revoke all on function public.farm_layout_rotate_code(text,text) from public, anon, authenticated;
grant execute on function public.farm_layout_rotate_code(text,text) to anon;
notify pgrst, 'reload schema';