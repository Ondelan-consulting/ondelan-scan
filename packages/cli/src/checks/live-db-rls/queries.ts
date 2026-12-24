// Copyright 2026 Ondelan Conseil
// SPDX-License-Identifier: Apache-2.0

/** Static SELECT-only queries. Never interpolate user input into these strings. */

export const SQL_NO_RLS = `SELECT n.nspname AS schemaname, c.relname AS tablename
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE c.relkind = 'r'
         AND n.nspname IN ('public', 'graphql_public')
         AND c.relrowsecurity = false
       ORDER BY 1, 2`;

export const SQL_NO_POLICIES = `SELECT t.schemaname, t.tablename
       FROM pg_tables t
       LEFT JOIN pg_policies p
         ON t.schemaname = p.schemaname AND t.tablename = p.tablename
       WHERE t.schemaname IN ('public', 'graphql_public')
         AND t.rowsecurity = true
         AND p.policyname IS NULL
       ORDER BY 1, 2`;

export const SQL_OPEN_POLICIES = `SELECT schemaname, tablename, policyname, roles::text AS roles, cmd, qual, with_check
       FROM pg_policies
       WHERE schemaname IN ('public', 'graphql_public')
         AND (
           coalesce(qual, '') ~* '^\\s*\\(?true\\)?\\s*$'
           OR coalesce(with_check, '') ~* '^\\s*\\(?true\\)?\\s*$'
         )
       ORDER BY 1, 2, 3`;

export const SQL_DEFINER_NO_SEARCH_PATH = `SELECT n.nspname AS schema,
              p.proname AS function_name,
              pg_get_function_identity_arguments(p.oid) AS args
       FROM pg_proc p
       JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname IN ('public', 'graphql_public')
         AND p.prosecdef = true
         AND (p.proconfig IS NULL OR NOT EXISTS (
           SELECT 1 FROM unnest(p.proconfig) cfg WHERE cfg LIKE 'search_path=%'
         ))`;

export const SQL_VIEWS_NO_INVOKER = `SELECT c.relname AS view_name, c.reloptions
       FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname IN ('public', 'graphql_public')
         AND c.relkind = 'v'
         AND (c.reloptions IS NULL OR NOT ('security_invoker=true' = ANY (c.reloptions)))`;

export const SQL_PUBLIC_BUCKETS = `SELECT id::text, name, public FROM storage.buckets ORDER BY public DESC, name`;

export const SQL_STORAGE_OBJECT_POLICIES = `SELECT policyname, roles::text AS roles, cmd, qual
       FROM pg_policies
       WHERE schemaname = 'storage' AND tablename = 'objects'
         AND (
           roles::text ~* 'anon|public'
           OR coalesce(qual, '') ~* '^\\s*\\(?true\\)?\\s*$'
         )`;

export const SQL_USER_METADATA_POLICIES = `SELECT tablename, policyname, qual
       FROM pg_policies
       WHERE schemaname IN ('public', 'graphql_public')
         AND coalesce(qual, '') ~* 'user_metadata'`;

export const SQL_ANON_GRANTS = `SELECT grantee, table_name, privilege_type
       FROM information_schema.role_table_grants
       WHERE table_schema = 'public'
         AND grantee IN ('anon', 'public')
         AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER')
       ORDER BY table_name, grantee, privilege_type`;

export const SQL_DEFINER_EXEC_ANON = `SELECT n.nspname AS schema,
              p.proname AS function_name,
              pg_get_function_identity_arguments(p.oid) AS args
       FROM pg_proc p
       JOIN pg_namespace n ON n.oid = p.pronamespace
       WHERE n.nspname IN ('public', 'graphql_public')
         AND p.prosecdef = true
         AND (has_function_privilege('anon', p.oid, 'EXECUTE')
           OR has_function_privilege('public', p.oid, 'EXECUTE'))`;

export const LIVE_DB_QUERIES = [
  SQL_NO_RLS,
  SQL_NO_POLICIES,
  SQL_OPEN_POLICIES,
  SQL_DEFINER_NO_SEARCH_PATH,
  SQL_VIEWS_NO_INVOKER,
  SQL_PUBLIC_BUCKETS,
  SQL_STORAGE_OBJECT_POLICIES,
  SQL_USER_METADATA_POLICIES,
  SQL_ANON_GRANTS,
  SQL_DEFINER_EXEC_ANON,
] as const;
