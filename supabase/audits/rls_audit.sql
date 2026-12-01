-- The Dream Library: read-only Supabase security audit
-- Run each SELECT separately in Supabase SQL Editor so every result is visible.
-- These statements inspect configuration only; they do not change data or policies.

-- 1) Check RLS on every public application table AND storage.objects.
-- A row marked REVIEW means RLS is disabled and the table needs investigation.
WITH audited_relations AS (
    SELECT
        n.nspname AS schema_name,
        c.relname AS table_name,
        c.relrowsecurity AS rls_enabled,
        c.relforcerowsecurity AS rls_forced
    FROM pg_class AS c
    JOIN pg_namespace AS n
        ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p')

    UNION ALL

    SELECT
        n.nspname AS schema_name,
        c.relname AS table_name,
        c.relrowsecurity AS rls_enabled,
        c.relforcerowsecurity AS rls_forced
    FROM pg_class AS c
    JOIN pg_namespace AS n
        ON n.oid = c.relnamespace
    WHERE n.nspname = 'storage'
      AND c.relname = 'objects'
      AND c.relkind IN ('r', 'p')
)
SELECT
    schema_name,
    table_name,
    rls_enabled,
    rls_forced,
    CASE
        WHEN rls_enabled THEN 'RLS enabled — inspect policies'
        ELSE 'REVIEW — RLS is disabled'
    END AS review_status
FROM audited_relations
ORDER BY schema_name, table_name;

-- 2) Inspect every policy on application tables and Supabase Storage.
-- using_expression is the USING condition.
-- check_expression is the WITH CHECK condition.
SELECT
    schemaname,
    tablename,
    policyname,
    permissive,
    roles,
    cmd,
    qual AS using_expression,
    with_check AS check_expression
FROM pg_policies
WHERE schemaname IN ('public', 'storage')
ORDER BY schemaname, tablename, policyname;

-- 3) Check whether the two image buckets referenced by the website are public.
SELECT
    id,
    name,
    public
FROM storage.buckets
WHERE id IN ('chat-images', 'profile-images')
ORDER BY id;

-- IMPORTANT:
-- RLS being enabled does not prove that a table is secure.
-- Review each policy's roles, command, USING, and WITH CHECK expressions.
-- Do not blindly enable/force RLS or replace policies before reviewing
-- the real query results and the app's required access patterns.

-- 4) APP-SPECIFIC STORAGE POLICY REVIEW GUIDE (comments only; no policy changes).
-- These expectations are derived from the current index.html implementation.
--
-- profile-images:
--   * The app stores avatar URLs using getPublicUrl(), so this bucket must be
--     public if avatars are intended to display on public dreamer profiles.
--   * Object paths are: <auth.uid()>/<timestamp>.<extension>.
--   * INSERT (and any UPDATE/DELETE policy) should restrict the first folder
--     segment to auth.uid(). Do not allow arbitrary users to upload into
--     another user's folder.
--   * A public bucket makes object retrieval public by design. Do not store
--     sensitive/private images in this bucket.
--
-- chat-images:
--   * The app creates signed URLs for 3600 seconds (1 hour), so this bucket
--     should remain private.
--   * Object paths are: <conversation_id>/<user_id>/<timestamp>.<extension>.
--   * SELECT should require the current authenticated user to be a member of
--     the conversation identified by the first folder segment.
--   * INSERT should require that same conversation membership AND that the
--     second folder segment equals auth.uid()::text.
--   * Avoid broad anon/public SELECT policies on chat-images.
--   * A signed URL can remain usable until it expires, even if membership is
--     revoked after the URL was issued. Reduce the 3600-second TTL if quicker
--     revocation is a product requirement.
--
-- These are review requirements, not ready-to-run CREATE POLICY statements.
-- Confirm the live schema and existing policies before changing anything.

-- 5) Inspect the website's RPC functions and every SECURITY DEFINER function.
-- SECURITY DEFINER is not automatically unsafe, but its body, EXECUTE grants,
-- and fixed search_path must be reviewed carefully.
-- This includes the RPC names currently called by index.html.
SELECT
    n.nspname AS schema_name,
    p.proname AS function_name,
    pg_get_function_identity_arguments(p.oid) AS arguments,
    pg_get_function_result(p.oid) AS return_type,
    p.prosecdef AS security_definer,
    p.proconfig AS function_settings,
    has_function_privilege('anon', p.oid, 'EXECUTE') AS anon_can_execute,
    has_function_privilege('authenticated', p.oid, 'EXECUTE') AS authenticated_can_execute,
    pg_get_functiondef(p.oid) AS definition
FROM pg_proc AS p
JOIN pg_namespace AS n
    ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND p.prokind = 'f'
  AND (
      p.prosecdef
      OR p.proname = ANY (ARRAY[
          'can_message_user',
          'create_direct_conversation',
          'can_comment_on_dream',
          'get_my_dream_statistics',
          'is_platform_admin'
      ])
  )
ORDER BY p.proname, pg_get_function_identity_arguments(p.oid);

-- Review every SECURITY DEFINER function for:
--   * An explicit, safe search_path in function_settings.
--   * Authentication and ownership/membership checks in the definition.
--   * Least-privilege EXECUTE grants (especially for anon).
--   * No unsafe dynamic SQL or caller-controlled object names.
-- Do not change grants or function bodies until the live definitions are reviewed.

-- 6) Inspect effective table privileges for anon and authenticated.
-- This includes tables, partitioned tables, views, materialized views,
-- foreign tables, and Supabase Storage objects.
-- RLS does not replace SQL GRANTs; both layers must be reviewed.
WITH audited_relations AS (
    SELECT
        n.nspname AS schema_name,
        c.relname AS relation_name,
        c.relkind,
        c.oid AS relation_oid,
        c.relowner,
        c.reloptions AS relation_options
    FROM pg_class AS c
    JOIN pg_namespace AS n
        ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f')

    UNION ALL

    SELECT
        n.nspname AS schema_name,
        c.relname AS relation_name,
        c.relkind,
        c.oid AS relation_oid,
        c.relowner,
        c.reloptions AS relation_options
    FROM pg_class AS c
    JOIN pg_namespace AS n
        ON n.oid = c.relnamespace
    WHERE n.nspname = 'storage'
      AND c.relname = 'objects'
      AND c.relkind IN ('r', 'p')
)
SELECT
    schema_name,
    relation_name,
    CASE relkind
        WHEN 'r' THEN 'table'
        WHEN 'p' THEN 'partitioned table'
        WHEN 'v' THEN 'view'
        WHEN 'm' THEN 'materialized view'
        WHEN 'f' THEN 'foreign table'
        ELSE relkind::text
    END AS relation_type,
    pg_get_userbyid(relowner) AS relation_owner,
    relation_options,
    has_schema_privilege('anon', schema_name, 'USAGE') AS anon_schema_usage,
    has_table_privilege('anon', relation_oid, 'SELECT') AS anon_select,
    has_table_privilege('anon', relation_oid, 'INSERT') AS anon_insert,
    has_table_privilege('anon', relation_oid, 'UPDATE') AS anon_update,
    has_table_privilege('anon', relation_oid, 'DELETE') AS anon_delete,
    has_table_privilege('authenticated', relation_oid, 'SELECT') AS authenticated_select,
    has_table_privilege('authenticated', relation_oid, 'INSERT') AS authenticated_insert,
    has_table_privilege('authenticated', relation_oid, 'UPDATE') AS authenticated_update,
    has_table_privilege('authenticated', relation_oid, 'DELETE') AS authenticated_delete,
    has_table_privilege('authenticated', relation_oid, 'TRUNCATE') AS authenticated_truncate
FROM audited_relations
ORDER BY schema_name, relation_name;

-- Review unexpected grants alongside RLS policies. A TRUE privilege is not
-- automatically a vulnerability: the table's policies, view security mode,
-- data sensitivity, and intended public access determine whether it is safe.
-- Do not revoke grants until the app's required access patterns are confirmed.
