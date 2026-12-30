-- Lista de deseos: tabla en esquema privado, sin acceso directo desde la API.
-- Solo se entra por dos funciones que exigen la clave secreta de la lista.
create schema if not exists deseos;
revoke all on schema deseos from public;
create table deseos.lists (id bigint generated always as identity primary key, key_hash text unique not null, created_at timestamptz not null default now());
create table deseos.items (
  list_id bigint not null references deseos.lists(id) on delete cascade,
  id text not null check (id ~ '^[a-z0-9]{1,40}$'),
  data jsonb not null check (jsonb_typeof(data) = 'object' and octet_length(data::text) < 400000),
  rev bigint not null,
  primary key (list_id, id));
create index on deseos.items (list_id, rev);
create sequence deseos.rev;
alter table deseos.lists enable row level security;
alter table deseos.items enable row level security;

create function deseos.list_of(k text) returns bigint language plpgsql stable set search_path = '' as $$
declare l bigint;
begin
  select id into l from deseos.lists where key_hash = encode(sha256(convert_to(coalesce(k,''),'UTF8')),'hex');
  if l is null then raise exception 'lista no encontrada' using errcode = '28000'; end if;
  return l;
end $$;

create function public.deseos_pull(k text, since bigint default 0) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare l bigint := deseos.list_of(k);
begin
  return (select jsonb_build_object('rev', coalesce(max(rev), since), 'items', coalesce(jsonb_agg(data || jsonb_build_object('id', id) order by rev), '[]'::jsonb))
          from deseos.items where list_id = l and rev > since);
end $$;

-- patch: solo los campos cambiados, para que dos personas editen a la vez
create function public.deseos_push(k text, item_id text, patch jsonb) returns void
language plpgsql security definer set search_path = '' as $$
declare l bigint := deseos.list_of(k);
begin
  perform 1 from deseos.lists where id = l for update; -- orden estable de rev por lista
  if (select count(*) from deseos.items where list_id = l) >= 1000 and not exists (select 1 from deseos.items where list_id = l and id = item_id) then
    raise exception 'lista llena'; end if;
  insert into deseos.items values (l, item_id, patch, nextval('deseos.rev'))
  on conflict (list_id, id) do update set data = deseos.items.data || excluded.data, rev = excluded.rev;
end $$;

revoke all on function deseos.list_of(text) from public;
revoke all on function public.deseos_pull(text, bigint), public.deseos_push(text, text, jsonb) from public;
grant execute on function public.deseos_pull(text, bigint), public.deseos_push(text, text, jsonb) to anon;
