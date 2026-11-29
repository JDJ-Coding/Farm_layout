create schema if not exists farm_private;
revoke all on schema farm_private from public, anon, authenticated;

create table if not exists farm_private.layout (
  singleton boolean primary key default true check (singleton),
  access_digest bytea,
  revision bigint not null default 0,
  project jsonb
);

create table if not exists farm_private.history (
  revision bigint primary key,
  request_id uuid not null unique,
  editor text not null check (char_length(editor) between 1 and 64),
  saved_at timestamptz not null default clock_timestamp()
);

alter table farm_private.layout enable row level security;
alter table farm_private.history enable row level security;
revoke all on all tables in schema farm_private from public, anon, authenticated;
insert into farm_private.layout (singleton) values (true) on conflict do nothing;

create or replace function public.farm_layout_load(access_code text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare current_layout farm_private.layout%rowtype;
begin
  select * into strict current_layout from farm_private.layout where singleton;
  if access_code is null or char_length(access_code) not between 24 and 128 or
     current_layout.access_digest is null or
     current_layout.access_digest <> pg_catalog.sha256(pg_catalog.convert_to(access_code, 'UTF8')) then
    raise exception 'Access denied' using errcode = '42501';
  end if;
  return pg_catalog.jsonb_build_object('revision', current_layout.revision, 'project', current_layout.project);
end;
$$;

create or replace function public.farm_layout_history(access_code text, before_revision bigint default null)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  perform public.farm_layout_load(access_code);
  return coalesce((
    select pg_catalog.jsonb_agg(pg_catalog.to_jsonb(entries) order by entries.revision desc)
    from (
      select revision, editor, saved_at from farm_private.history
      where before_revision is null or revision < before_revision
      order by revision desc limit 30
    ) entries
  ), '[]'::jsonb);
end;
$$;

create or replace function public.farm_layout_save(
  access_code text, base_revision bigint, save_id uuid, editor_name text, payload jsonb
)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  current_layout farm_private.layout%rowtype;
  entry farm_private.history%rowtype;
  side text;
  pens jsonb;
  pen jsonb;
  cell jsonb;
  item jsonb;
  clean_name text := pg_catalog.btrim(editor_name);
begin
  perform public.farm_layout_load(access_code);
  if save_id is null or base_revision is null or base_revision < 0 or clean_name is null or
     char_length(clean_name) not between 1 and 64 or clean_name ~ '[[:cntrl:]]' then
    raise exception 'Invalid save request' using errcode = '22023';
  end if;
  if jsonb_typeof(payload) is distinct from 'object' or pg_column_size(payload) > 1048576 or
     jsonb_typeof(payload->'title') is distinct from 'string' or
     jsonb_typeof(payload->'pens') is distinct from 'object' or
     jsonb_typeof(payload->'items') is distinct from 'array' or payload ? 'feeding' then
    raise exception 'Invalid layout' using errcode = '22023';
  end if;
  foreach side in array array['left','right'] loop
    pens := payload->'pens'->side;
    if jsonb_typeof(pens) is distinct from 'array' then
      raise exception 'Invalid pens' using errcode = '22023';
    end if;
    if jsonb_array_length(pens) not between 1 and 24 then
      raise exception 'Invalid pen count' using errcode = '22023';
    end if;
    for pen in select value from pg_catalog.jsonb_array_elements(pens) loop
      if jsonb_typeof(pen) is distinct from 'array' then
        raise exception 'Invalid pen' using errcode = '22023';
      end if;
      if jsonb_array_length(pen) <> 6 then
        raise exception 'Invalid pen' using errcode = '22023';
      end if;
      for cell in select value from pg_catalog.jsonb_array_elements(pen) loop
        if jsonb_typeof(cell) is distinct from 'number' or cell::text !~ '^[0-9]{1,3}$' then
          raise exception 'Invalid livestock count' using errcode = '22023';
        end if;
      end loop;
    end loop;
  end loop;
  for item in select value from pg_catalog.jsonb_array_elements(payload->'items') loop
    if jsonb_typeof(item->'name') is distinct from 'string' or
       item->>'category' is null or item->>'category' not in ('feed','grass') or
       (item->'color' is not null and item->'color' <> 'null'::jsonb and
        (jsonb_typeof(item->'color') <> 'string' or item->>'color' !~ '^#[0-9A-Fa-f]{6}$')) or
       (item ? 'legacyIndex' and (item->>'legacyIndex' is null or item->>'legacyIndex' !~ '^[0-4]$')) then
      raise exception 'Invalid feed item' using errcode = '22023';
    end if;
  end loop;

  select * into strict current_layout from farm_private.layout where singleton for update;
  if current_layout.access_digest is distinct from pg_catalog.sha256(pg_catalog.convert_to(access_code, 'UTF8')) then
    raise exception 'Access denied' using errcode = '42501';
  end if;
  select * into entry from farm_private.history where request_id = save_id;
  if found then
    return pg_catalog.jsonb_build_object('status','saved','revision',entry.revision,'editor',entry.editor,'saved_at',entry.saved_at);
  end if;
  if current_layout.revision <> base_revision then
    return pg_catalog.jsonb_build_object('status','conflict','revision',current_layout.revision);
  end if;
  if current_layout.revision > 0 and current_layout.project = payload then
    return pg_catalog.jsonb_build_object('status','unchanged','revision',current_layout.revision);
  end if;
  update farm_private.layout
    set revision = current_layout.revision + 1, project = payload
    where singleton;
  insert into farm_private.history(revision, request_id, editor)
    values (current_layout.revision + 1, save_id, clean_name) returning * into entry;
  return pg_catalog.jsonb_build_object('status','saved','revision',entry.revision,'editor',entry.editor,'saved_at',entry.saved_at);
end;
$$;

revoke all on function public.farm_layout_load(text) from public, anon, authenticated;
revoke all on function public.farm_layout_history(text,bigint) from public, anon, authenticated;
revoke all on function public.farm_layout_save(text,bigint,uuid,text,jsonb) from public, anon, authenticated;
grant execute on function public.farm_layout_load(text) to anon;
grant execute on function public.farm_layout_history(text,bigint) to anon;
grant execute on function public.farm_layout_save(text,bigint,uuid,text,jsonb) to anon;
notify pgrst, 'reload schema';
