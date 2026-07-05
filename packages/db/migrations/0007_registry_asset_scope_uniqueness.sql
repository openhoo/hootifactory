WITH ranked_assets AS (
  SELECT
    id,
    row_number() OVER (
      PARTITION BY repository_id, role, scope
      ORDER BY updated_at DESC, id DESC
    ) AS rn
  FROM registry_assets
)
DELETE FROM registry_assets
WHERE id IN (SELECT id FROM ranked_assets WHERE rn > 1);
--> statement-breakpoint
DROP INDEX IF EXISTS "registry_assets_repo_role_scope_digest_uq";
--> statement-breakpoint
CREATE UNIQUE INDEX IF NOT EXISTS "registry_assets_repo_role_scope_uq" ON "registry_assets" USING btree ("repository_id","role","scope");
