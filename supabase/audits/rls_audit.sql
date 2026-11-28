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
