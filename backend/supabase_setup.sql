-- ============================================================
--  ReviveFood — Setup Supabase (Postgres)
--  À exécuter dans Supabase → SQL Editor (en tant que rôle "postgres").
--
--  ⚠️ Types volontairement en TEXT :
--     le backend Flask fait json.dumps()/json.loads() sur les colonnes
--     JSON et stocke created_at en chaîne ISO. NE PAS passer en jsonb /
--     timestamptz sans modifier app.py (sinon json.loads casse).
-- ============================================================

-- ──────────────────────────────────────────────
--  1) SCHÉMA
--  Sûr à lancer tel quel : les tables sont vides, on les recrée proprement.
-- ──────────────────────────────────────────────
begin;

drop table if exists public.community_recipes cascade;
drop table if exists public.cookie_consents    cascade;
drop table if exists public.sessions          cascade;
drop table if exists public.user_data         cascade;
drop table if exists public.users             cascade;

create table public.users (
    id            text primary key,
    username      text unique not null,
    name          text,
    password_hash text not null,
    created_at    text
);

create table public.sessions (
    token      text primary key,
    username   text not null,
    created_at text
);
-- logout-all / change-password / delete-account font DELETE ... WHERE username = ?
create index sessions_username_idx on public.sessions (username);

create table public.user_data (
    username      text primary key,
    fridge_items  text default '[]',
    shopping_list text default '[]',
    recipes       text default '[]',
    settings      text default '{}'
);

create table public.community_recipes (
    id          text primary key,
    author      text not null,
    author_name text not null,
    recipe      text not null,
    likes       text default '[]',
    comments    text default '[]',
    created_at  text
);
-- GET /api/community fait ORDER BY created_at DESC ; delete-account filtre par author
create index community_created_idx on public.community_recipes (created_at desc);
create index community_author_idx  on public.community_recipes (author);

create table public.cookie_consents (
    id         text primary key,
    username   text,       -- null si répondu en mode invité (non connecté)
    accepted   boolean not null,
    user_agent text,
    created_at text
);
-- Preuve RGPD : recherche par utilisateur et tri chronologique
create index cookie_consents_username_idx  on public.cookie_consents (username);
create index cookie_consents_created_idx   on public.cookie_consents (created_at desc);

commit;

-- ──────────────────────────────────────────────
--  2) VERROUILLAGE RLS  (corrige le badge "UNRESTRICTED")
--  RLS activée + aucune policy => l'API publique (clé anon / authenticated)
--  ne peut RIEN lire/écrire. Le backend Flask se connecte en tant que
--  PROPRIÉTAIRE des tables (postgres) → il contourne la RLS et continue
--  de fonctionner normalement.
-- ──────────────────────────────────────────────
alter table public.users             enable row level security;
alter table public.sessions          enable row level security;
alter table public.user_data         enable row level security;
alter table public.community_recipes enable row level security;
alter table public.cookie_consents   enable row level security;

-- Ceinture + bretelles : on retire explicitement tout droit aux rôles exposés par l'API.
revoke all on public.users             from anon, authenticated;
revoke all on public.sessions          from anon, authenticated;
revoke all on public.user_data         from anon, authenticated;
revoke all on public.community_recipes from anon, authenticated;
revoke all on public.cookie_consents   from anon, authenticated;

-- ──────────────────────────────────────────────
--  3) VÉRIFICATION (optionnel)
-- ──────────────────────────────────────────────
-- select tablename, rowsecurity from pg_tables where schemaname = 'public';
-- => rowsecurity doit être true sur les 5 tables.
