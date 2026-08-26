-- Hootifactory single-baseline schema (Rust rewrite).
--
-- Reproduces the ENTIRE final TypeScript schema as ONE migration:
--   - packages/db/src/schema/*.ts (authoritative column/index/constraint source)
--   - end state of drizzle migrations 0000..0007:
--       * email_deliveries.sent_at is NULLABLE without default (0003)
--       * user_deactivation_snapshots table (0004)
--       * scan_outbox.telemetry jsonb (0005)
--       * upload_sessions_reaper_idx + upload_sessions_reaper_phase2_idx (0002/0006)
--       * registry_assets unique reduced to (repository_id, role, scope) (0007)
--   - blob_refs refcount trigger ported verbatim from 0001_restore_blob_refs_trigger.sql.
--     NOTE: it is DELETE-only BY DESIGN (see trigger comment); the increment on
--     blob_ref insert stays in application code so inserts are never double-counted.
--
-- DECISION (ARCHITECTURE-RUST.md §5): package_versions.metadata is SINGLE-encoded
-- jsonb in this baseline. The DDL is identical either way; the convention applies
-- to application writes/reads only.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- ---------------------------------------------------------------------------
-- Enums (13), values copied verbatim from packages/types/src/index.ts and
-- packages/scan-core/src/index.ts.
-- ---------------------------------------------------------------------------

CREATE TYPE public.repo_kind AS ENUM ('hosted', 'proxy', 'virtual');

CREATE TYPE public.visibility AS ENUM ('private', 'public');

CREATE TYPE public.token_type AS ENUM ('personal', 'robot');

CREATE TYPE public.auth_email_token_purpose AS ENUM ('password_reset', 'oidc_link');

CREATE TYPE public.blob_state AS ENUM ('active', 'pending_delete');

CREATE TYPE public.upload_state AS ENUM ('open', 'closed', 'committed', 'aborted');

CREATE TYPE public.scan_status AS ENUM ('pending', 'running', 'succeeded', 'failed', 'skipped_dedup');

CREATE TYPE public.scan_type AS ENUM ('sbom', 'vuln', 'malware', 'license', 'secret');

CREATE TYPE public.finding_type AS ENUM ('vuln', 'license', 'secret', 'malware');

CREATE TYPE public.severity AS ENUM ('critical', 'high', 'medium', 'low', 'negligible', 'unknown');

CREATE TYPE public.artifact_state AS ENUM ('pending', 'clean', 'quarantined', 'blocked');

CREATE TYPE public.policy_mode AS ENUM ('audit', 'enforce');

CREATE TYPE public.audit_result AS ENUM ('allow', 'deny', 'success', 'failure');

-- ---------------------------------------------------------------------------
-- Tables (final schema; FKs are added afterwards so order is free)
-- ---------------------------------------------------------------------------

-- Tenant root. Everything tenant-scoped carries org_id.
CREATE TABLE "organizations" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"slug" varchar(128) NOT NULL,
	"display_name" text NOT NULL,
	"description" text,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL,
	CONSTRAINT "organizations_slug_unique" UNIQUE ("slug")
);

CREATE TABLE "users" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"email" varchar(320) NOT NULL,
	"username" varchar(128) NOT NULL,
	"display_name" text,
	-- Null for SSO-only or system identities. argon2id PHC string.
	"password_hash" text,
	-- Robot / scan-worker identities that authenticate as a service.
	"is_system" boolean DEFAULT false NOT NULL,
	"is_active" boolean DEFAULT true NOT NULL,
	"external_idp" jsonb,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL,
	CONSTRAINT "users_email_unique" UNIQUE ("email"),
	CONSTRAINT "users_username_unique" UNIQUE ("username")
);

-- A user's organization membership. Fine-grained permissions live in permission_grants.
CREATE TABLE "memberships" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

CREATE TABLE "groups" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"slug" varchar(128) NOT NULL,
	"display_name" text NOT NULL,
	"description" text,
	-- Groups owned by an external provider are membership-synced at login.
	"managed_by" varchar(32),
	"external_key" text,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL,
	CONSTRAINT "groups_org_id_uq" UNIQUE ("org_id", "id")
);

CREATE TABLE "group_memberships" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"group_id" uuid NOT NULL,
	"user_id" uuid NOT NULL,
	"source" varchar(32) DEFAULT 'local' NOT NULL,
	"provider" varchar(32),
	"external_key" text,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Opaque API tokens for CLI/registry clients. Only the SHA-256 hash is stored;
-- token_prefix is indexed for fast candidate lookup before constant-time compare.
CREATE TABLE "api_tokens" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"owner_user_id" uuid,
	"type" token_type DEFAULT 'personal' NOT NULL,
	"name" text NOT NULL,
	"token_hash" varchar(64) NOT NULL,
	"token_prefix" varchar(16) NOT NULL,
	"expires_at" timestamptz,
	"revoked_at" timestamptz,
	"revoked_by_user_id" uuid,
	"revoked_by_token_id" uuid,
	"revocation_reason" text,
	"rotated_at" timestamptz,
	"rotated_by_user_id" uuid,
	"rotated_by_token_id" uuid,
	"last_used_at" timestamptz,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL,
	CONSTRAINT "api_tokens_tokenHash_unique" UNIQUE ("token_hash")
);

CREATE TABLE "permission_grants" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid,
	"user_id" uuid,
	"group_id" uuid,
	"token_id" uuid,
	"permission" text NOT NULL,
	"repository_id" uuid,
	"repository_pattern" text,
	"package_pattern" text,
	"artifact_pattern" text,
	"policy" text,
	"token_target" text,
	"target_token_id" uuid,
	"granted_by_user_id" uuid,
	"source" varchar(32),
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL,
	CONSTRAINT "permission_grants_one_subject_ck" CHECK (
		num_nonnulls("user_id", "group_id", "token_id") = 1
	),
	CONSTRAINT "permission_grants_scoped_ck" CHECK (
		(
			(
				"permission" = 'system.admin'
				AND "org_id" IS NULL
				AND "user_id" IS NOT NULL
				AND "group_id" IS NULL
				AND "token_id" IS NULL
				AND "repository_id" IS NULL
				AND "repository_pattern" IS NULL
				AND "package_pattern" IS NULL
				AND "artifact_pattern" IS NULL
				AND "policy" IS NULL
				AND "token_target" IS NULL
				AND "target_token_id" IS NULL
			)
			OR
			("permission" <> 'system.admin' AND "org_id" IS NOT NULL)
		)
	)
);

-- Server-side UI sessions (revocable).
CREATE TABLE "sessions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"user_id" uuid NOT NULL,
	"token_hash" varchar(64) NOT NULL,
	"expires_at" timestamptz NOT NULL,
	"revoked_at" timestamptz,
	"ip" varchar(64),
	"user_agent" text,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL,
	CONSTRAINT "sessions_tokenHash_unique" UNIQUE ("token_hash")
);

-- One-time, email-delivered auth tokens. Only SHA-256 hashes are stored.
CREATE TABLE "auth_email_tokens" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"purpose" auth_email_token_purpose NOT NULL,
	"user_id" uuid NOT NULL,
	"email" varchar(320) NOT NULL,
	"token_hash" varchar(64) NOT NULL,
	"expires_at" timestamptz NOT NULL,
	"consumed_at" timestamptz,
	"metadata" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL,
	CONSTRAINT "auth_email_tokens_tokenHash_unique" UNIQUE ("token_hash")
);

CREATE TABLE "auth_throttle_buckets" (
	"bucket_hash" varchar(64) PRIMARY KEY,
	"scope" varchar(64) NOT NULL,
	"count" integer DEFAULT 0 NOT NULL,
	"reset_at" timestamptz NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Durable idempotency ledger for at-least-once queued email delivery. sentAt
-- stays NULL while a send is in flight; updatedAt doubles as the claim stamp.
CREATE TABLE "email_deliveries" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"delivery_key" varchar(256) NOT NULL,
	"template" varchar(64) NOT NULL,
	"recipient" varchar(320) NOT NULL,
	"sent_at" timestamptz,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- External identity links for SSO providers.
CREATE TABLE "external_identities" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"provider" varchar(32) NOT NULL,
	"issuer" text NOT NULL,
	"subject" text NOT NULL,
	"user_id" uuid NOT NULL,
	"email" varchar(320),
	"last_login_at" timestamptz,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- What deactivating a user removed, kept so reactivation can restore it.
CREATE TABLE "user_deactivation_snapshots" (
	"user_id" uuid PRIMARY KEY,
	"memberships" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"group_memberships" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"permission_grants" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"deactivated_at" timestamptz DEFAULT now() NOT NULL
);

-- Append-only audit trail.
CREATE TABLE "audit_log" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid,
	"actor_user_id" uuid,
	"actor_token_id" uuid,
	"actor_label" text,
	"action" text NOT NULL,
	"resource_type" text,
	"resource_id" text,
	"result" audit_result NOT NULL,
	"ip" varchar(64),
	"detail" jsonb,
	"created_at" timestamptz DEFAULT now() NOT NULL
);

-- A repository binds an org + registry module + kind. mount_path is the
-- globally-unique URL prefix resolving incoming registry requests.
CREATE TABLE "repositories" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"name" varchar(256) NOT NULL,
	"module_id" text NOT NULL,
	"kind" repo_kind DEFAULT 'hosted' NOT NULL,
	"visibility" visibility DEFAULT 'private' NOT NULL,
	-- URL path prefix, e.g. "npm/acme-internal" or "acme/containers". Globally unique.
	"mount_path" varchar(512) NOT NULL,
	-- Storage key prefix namespace (defense-in-depth; CAS itself is global).
	"storage_prefix" varchar(256) NOT NULL,
	"description" text,
	"config" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Upstreams for proxy/remote repos (pull-through cache sources).
CREATE TABLE "repository_upstreams" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"url" text NOT NULL,
	"priority" integer DEFAULT 0 NOT NULL,
	"cache_ttl_seconds" integer DEFAULT 3600 NOT NULL,
	"credentials" jsonb,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Members of a virtual/group repo, in resolution order.
CREATE TABLE "virtual_repo_members" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"virtual_repo_id" uuid NOT NULL,
	"member_repo_id" uuid NOT NULL,
	"position" integer DEFAULT 0 NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Module-agnostic package identity.
CREATE TABLE "packages" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"repository_id" uuid NOT NULL,
	-- Normalized package name as defined by the registry module.
	"name" text NOT NULL,
	"namespace" text,
	"metadata" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"latest_version" text,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

CREATE TABLE "package_versions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"package_id" uuid NOT NULL,
	"version" text NOT NULL,
	-- SINGLE-encoded jsonb in this baseline (ARCHITECTURE §5 decision).
	"metadata" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"size_bytes" bigint DEFAULT 0 NOT NULL,
	"published_by_user_id" uuid,
	"published_by_token_id" uuid,
	"deleted_at" timestamptz,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Mutable named pointers to versions: npm dist-tags, release channels, etc.
CREATE TABLE "version_tags" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"package_id" uuid NOT NULL,
	"tag" text NOT NULL,
	"version_id" uuid NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Global content-addressable blob registry (cross-tenant dedup). ref_count
-- drives GC; possessing a digest grants NO access — authorization happens at
-- the blob_refs/repo layer.
CREATE TABLE "blobs" (
	-- "sha256:<hex>"
	"digest" varchar(80) PRIMARY KEY,
	"size_bytes" bigint NOT NULL,
	"storage_key" text NOT NULL,
	"media_type" text,
	"ref_count" integer DEFAULT 0 NOT NULL,
	"state" blob_state DEFAULT 'active' NOT NULL,
	"pending_since" timestamptz,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- A logical reference to a blob from a repo (a "mount" is one insert). The
-- (kind, repo, scope, digest) tuple is unique; blobs.ref_count is maintained
-- transactionally against these rows via the trigger below (+ app-side increment).
CREATE TABLE "blob_refs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"digest" varchar(80) NOT NULL,
	"kind" text NOT NULL,
	"repository_id" uuid NOT NULL,
	-- Logical owner of the reference: "name@version", manifest digest, file path.
	"scope" text DEFAULT '' NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Content-addressable manifests. raw holds the EXACT manifest bytes so the
-- content digest stays byte-exact. Parsed fields are denormalized.
CREATE TABLE "content_manifests" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"digest" varchar(80) NOT NULL,
	"media_type" text NOT NULL,
	"artifact_type" text,
	"subject_digest" varchar(80),
	-- Exact manifest bytes as stored/served.
	"raw" text NOT NULL,
	"size_bytes" bigint NOT NULL,
	"config_digest" varchar(80),
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Mutable tag -> content-manifest pointers.
CREATE TABLE "content_tags" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"package_id" uuid NOT NULL,
	"tag" text NOT NULL,
	"manifest_id" uuid NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Manifest-to-layer references used for content-addressable blob policy checks.
CREATE TABLE "content_blob_refs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	"package_id" uuid NOT NULL,
	"manifest_id" uuid NOT NULL,
	"blob_digest" varchar(80) NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Normalized registry asset catalog: module-agnostic ownership row for payloads
-- exposed by packages/versions/manifests.
CREATE TABLE "registry_assets" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"repository_id" uuid NOT NULL,
	"package_id" uuid,
	"package_version_id" uuid,
	"blob_ref_id" uuid,
	"digest" varchar(80) NOT NULL,
	-- Stable role from the registry data contract, defined by the owning module.
	"role" text NOT NULL,
	-- Logical protocol owner: name@version, filename, image path, manifest digest.
	"scope" text DEFAULT '' NOT NULL,
	"path" text,
	"media_type" text,
	"size_bytes" bigint DEFAULT 0 NOT NULL,
	"metadata" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"deleted_at" timestamptz,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Resumable upload sessions. The id IS the Docker-Upload-UUID.
CREATE TABLE "upload_sessions" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"repository_id" uuid NOT NULL,
	-- Image/repository path that owns this upload session.
	"scope" text DEFAULT '' NOT NULL,
	"storage_key" text NOT NULL,
	"offset_bytes" bigint DEFAULT 0 NOT NULL,
	"state" upload_state DEFAULT 'open' NOT NULL,
	-- S3 multipart upload id + collected parts, when streaming large layers.
	"multipart" text,
	"expires_at" timestamptz NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- A scannable registry artifact keyed by digest.
CREATE TABLE "artifacts" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"repository_id" uuid NOT NULL,
	"digest" varchar(80) NOT NULL,
	"media_type" text,
	"name" text,
	"version" text,
	"state" artifact_state DEFAULT 'pending' NOT NULL,
	"policy_decision" jsonb,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Durable scan intent written in the same database path as artifact publication.
CREATE TABLE "scan_outbox" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"artifact_id" uuid NOT NULL,
	"status" text DEFAULT 'pending' NOT NULL,
	"attempts" integer DEFAULT 0 NOT NULL,
	"next_attempt_at" timestamptz DEFAULT now() NOT NULL,
	"locked_at" timestamptz,
	"last_error" text,
	-- Telemetry context carrier stamped at enqueue and restored by the scan worker
	-- (trace/requestId/correlationId). Nullable: untracked publishes carry none.
	"telemetry" jsonb,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- A single scan run by one scanner at a specific scanner+DB version. Deduped per
-- artifact; raw output offloaded to object storage when large.
CREATE TABLE "scans" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"artifact_id" uuid NOT NULL,
	"blob_digest" varchar(80) NOT NULL,
	"scan_type" scan_type NOT NULL,
	"scanner" text NOT NULL,
	"scanner_version" text DEFAULT '' NOT NULL,
	"db_version" text DEFAULT '' NOT NULL,
	"status" scan_status DEFAULT 'pending' NOT NULL,
	"sbom_json" jsonb,
	"sbom_native_json" jsonb,
	"raw_result_ref" text,
	"error" text,
	"started_at" timestamptz,
	"finished_at" timestamptz,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

CREATE TABLE "findings" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"scan_id" uuid NOT NULL,
	"artifact_id" uuid NOT NULL,
	"type" finding_type NOT NULL,
	"vuln_id" text,
	"aliases" text[],
	"purl" text,
	"package_name" text,
	"package_version" text,
	"severity" severity DEFAULT 'unknown' NOT NULL,
	"cvss_score" double precision,
	"fixed_version" text,
	"title" text,
	"description" text,
	"data" jsonb,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Per-org/repo scan gating policy. mode=audit serves now; mode=enforce blocks until clean.
CREATE TABLE "scan_policies" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"repository_pattern" text DEFAULT '*' NOT NULL,
	"mode" policy_mode DEFAULT 'audit' NOT NULL,
	"block_on_severity" severity,
	"block_on_malware" text DEFAULT 'true' NOT NULL,
	"deny_licenses" text[],
	"max_cvss" double precision,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- Storage/artifact quotas, per org (repository null) or per repository.
CREATE TABLE "quotas" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"repository_id" uuid,
	"max_storage_bytes" bigint,
	"used_storage_bytes" bigint DEFAULT 0 NOT NULL,
	"max_artifacts" bigint,
	"used_artifacts" bigint DEFAULT 0 NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

CREATE TABLE "retention_policies" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"org_id" uuid NOT NULL,
	"repository_id" uuid,
	"rules" jsonb DEFAULT '{}'::jsonb NOT NULL,
	"action" text DEFAULT 'delete' NOT NULL,
	"created_at" timestamptz DEFAULT now() NOT NULL,
	"updated_at" timestamptz DEFAULT now() NOT NULL
);

-- ---------------------------------------------------------------------------
-- Foreign keys (ON DELETE semantics copied from the TS references())
-- ---------------------------------------------------------------------------

-- Backing unique indexes for composite FKs below (must exist before the
-- ALTER TABLE ... ADD FOREIGN KEY statements that reference them).
CREATE UNIQUE INDEX "memberships_org_user_uq" ON "memberships" USING btree ("org_id", "user_id");
ALTER TABLE "memberships" ADD CONSTRAINT "memberships_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "memberships" ADD CONSTRAINT "memberships_user_id_users_id_fk"
	FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "groups" ADD CONSTRAINT "groups_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_group_id_groups_id_fk"
	FOREIGN KEY ("group_id") REFERENCES "public"."groups"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_user_id_users_id_fk"
	FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_org_group_fk"
	FOREIGN KEY ("org_id", "group_id") REFERENCES "public"."groups"("org_id", "id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "group_memberships" ADD CONSTRAINT "group_memberships_org_user_fk"
	FOREIGN KEY ("org_id", "user_id") REFERENCES "public"."memberships"("org_id", "user_id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "api_tokens" ADD CONSTRAINT "api_tokens_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "api_tokens" ADD CONSTRAINT "api_tokens_owner_user_id_users_id_fk"
	FOREIGN KEY ("owner_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;

ALTER TABLE "permission_grants" ADD CONSTRAINT "permission_grants_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "permission_grants" ADD CONSTRAINT "permission_grants_user_id_users_id_fk"
	FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "permission_grants" ADD CONSTRAINT "permission_grants_group_id_groups_id_fk"
	FOREIGN KEY ("group_id") REFERENCES "public"."groups"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "permission_grants" ADD CONSTRAINT "permission_grants_token_id_api_tokens_id_fk"
	FOREIGN KEY ("token_id") REFERENCES "public"."api_tokens"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "permission_grants" ADD CONSTRAINT "permission_grants_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "permission_grants" ADD CONSTRAINT "permission_grants_target_token_id_api_tokens_id_fk"
	FOREIGN KEY ("target_token_id") REFERENCES "public"."api_tokens"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "permission_grants" ADD CONSTRAINT "permission_grants_granted_by_user_id_users_id_fk"
	FOREIGN KEY ("granted_by_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;

ALTER TABLE "sessions" ADD CONSTRAINT "sessions_user_id_users_id_fk"
	FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "auth_email_tokens" ADD CONSTRAINT "auth_email_tokens_user_id_users_id_fk"
	FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "external_identities" ADD CONSTRAINT "external_identities_user_id_users_id_fk"
	FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "user_deactivation_snapshots" ADD CONSTRAINT "user_deactivation_snapshots_user_id_users_id_fk"
	FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "audit_log" ADD CONSTRAINT "audit_log_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE set null ON UPDATE no action;

ALTER TABLE "repositories" ADD CONSTRAINT "repositories_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "repository_upstreams" ADD CONSTRAINT "repository_upstreams_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "virtual_repo_members" ADD CONSTRAINT "virtual_repo_members_virtual_repo_id_repositories_id_fk"
	FOREIGN KEY ("virtual_repo_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "virtual_repo_members" ADD CONSTRAINT "virtual_repo_members_member_repo_id_repositories_id_fk"
	FOREIGN KEY ("member_repo_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "packages" ADD CONSTRAINT "packages_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "packages" ADD CONSTRAINT "packages_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "package_versions" ADD CONSTRAINT "package_versions_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "package_versions" ADD CONSTRAINT "package_versions_package_id_packages_id_fk"
	FOREIGN KEY ("package_id") REFERENCES "public"."packages"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "package_versions" ADD CONSTRAINT "package_versions_published_by_user_id_users_id_fk"
	FOREIGN KEY ("published_by_user_id") REFERENCES "public"."users"("id") ON DELETE set null ON UPDATE no action;
ALTER TABLE "package_versions" ADD CONSTRAINT "package_versions_published_by_token_id_api_tokens_id_fk"
	FOREIGN KEY ("published_by_token_id") REFERENCES "public"."api_tokens"("id") ON DELETE set null ON UPDATE no action;

ALTER TABLE "version_tags" ADD CONSTRAINT "version_tags_package_id_packages_id_fk"
	FOREIGN KEY ("package_id") REFERENCES "public"."packages"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "version_tags" ADD CONSTRAINT "version_tags_version_id_package_versions_id_fk"
	FOREIGN KEY ("version_id") REFERENCES "public"."package_versions"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "blob_refs" ADD CONSTRAINT "blob_refs_digest_blobs_digest_fk"
	FOREIGN KEY ("digest") REFERENCES "public"."blobs"("digest") ON DELETE restrict ON UPDATE no action;
ALTER TABLE "blob_refs" ADD CONSTRAINT "blob_refs_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "content_manifests" ADD CONSTRAINT "content_manifests_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "content_tags" ADD CONSTRAINT "content_tags_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "content_tags" ADD CONSTRAINT "content_tags_package_id_packages_id_fk"
	FOREIGN KEY ("package_id") REFERENCES "public"."packages"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "content_tags" ADD CONSTRAINT "content_tags_manifest_id_content_manifests_id_fk"
	FOREIGN KEY ("manifest_id") REFERENCES "public"."content_manifests"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "content_blob_refs" ADD CONSTRAINT "content_blob_refs_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "content_blob_refs" ADD CONSTRAINT "content_blob_refs_package_id_packages_id_fk"
	FOREIGN KEY ("package_id") REFERENCES "public"."packages"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "content_blob_refs" ADD CONSTRAINT "content_blob_refs_manifest_id_content_manifests_id_fk"
	FOREIGN KEY ("manifest_id") REFERENCES "public"."content_manifests"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "registry_assets" ADD CONSTRAINT "registry_assets_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "registry_assets" ADD CONSTRAINT "registry_assets_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "registry_assets" ADD CONSTRAINT "registry_assets_package_id_packages_id_fk"
	FOREIGN KEY ("package_id") REFERENCES "public"."packages"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "registry_assets" ADD CONSTRAINT "registry_assets_package_version_id_package_versions_id_fk"
	FOREIGN KEY ("package_version_id") REFERENCES "public"."package_versions"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "registry_assets" ADD CONSTRAINT "registry_assets_blob_ref_id_blob_refs_id_fk"
	FOREIGN KEY ("blob_ref_id") REFERENCES "public"."blob_refs"("id") ON DELETE set null ON UPDATE no action;

ALTER TABLE "upload_sessions" ADD CONSTRAINT "upload_sessions_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "artifacts" ADD CONSTRAINT "artifacts_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "artifacts" ADD CONSTRAINT "artifacts_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "scan_outbox" ADD CONSTRAINT "scan_outbox_artifact_id_artifacts_id_fk"
	FOREIGN KEY ("artifact_id") REFERENCES "public"."artifacts"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "scans" ADD CONSTRAINT "scans_artifact_id_artifacts_id_fk"
	FOREIGN KEY ("artifact_id") REFERENCES "public"."artifacts"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "findings" ADD CONSTRAINT "findings_scan_id_scans_id_fk"
	FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "findings" ADD CONSTRAINT "findings_artifact_id_artifacts_id_fk"
	FOREIGN KEY ("artifact_id") REFERENCES "public"."artifacts"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "scan_policies" ADD CONSTRAINT "scan_policies_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "quotas" ADD CONSTRAINT "quotas_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "quotas" ADD CONSTRAINT "quotas_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

ALTER TABLE "retention_policies" ADD CONSTRAINT "retention_policies_org_id_organizations_id_fk"
	FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE cascade ON UPDATE no action;
ALTER TABLE "retention_policies" ADD CONSTRAINT "retention_policies_repository_id_repositories_id_fk"
	FOREIGN KEY ("repository_id") REFERENCES "public"."repositories"("id") ON DELETE cascade ON UPDATE no action;

-- ---------------------------------------------------------------------------
-- Indexes (names copied from the TS definitions; partial WHERE clauses verbatim)
-- ---------------------------------------------------------------------------

CREATE INDEX "groups_org_idx" ON "groups" USING btree ("org_id");
CREATE UNIQUE INDEX "groups_external_uq" ON "groups" USING btree ("org_id", "managed_by", "external_key")
	WHERE "managed_by" IS NOT NULL AND "external_key" IS NOT NULL;
CREATE UNIQUE INDEX "group_memberships_group_user_uq" ON "group_memberships" USING btree ("group_id", "user_id");
CREATE INDEX "group_memberships_org_user_idx" ON "group_memberships" USING btree ("org_id", "user_id");
CREATE INDEX "group_memberships_group_idx" ON "group_memberships" USING btree ("group_id");
CREATE UNIQUE INDEX "groups_org_slug_uq" ON "groups" USING btree ("org_id", "slug");
CREATE INDEX "memberships_user_idx" ON "memberships" USING btree ("user_id");

-- auth
CREATE INDEX "api_tokens_prefix_idx" ON "api_tokens" USING btree ("token_prefix");
CREATE INDEX "api_tokens_org_idx" ON "api_tokens" USING btree ("org_id");
CREATE INDEX "api_tokens_owner_idx" ON "api_tokens" USING btree ("owner_user_id");
CREATE INDEX "permission_grants_org_idx" ON "permission_grants" USING btree ("org_id");
CREATE INDEX "permission_grants_user_idx" ON "permission_grants" USING btree ("user_id");
CREATE INDEX "permission_grants_group_idx" ON "permission_grants" USING btree ("group_id");
CREATE INDEX "permission_grants_token_idx" ON "permission_grants" USING btree ("token_id");
CREATE INDEX "permission_grants_repository_idx" ON "permission_grants" USING btree ("repository_id");

-- COALESCE-10-column partial unique scope indexes (one per subject kind): NULLs
-- collapse to sentinel values so two rows with different NULL patterns collide.
CREATE UNIQUE INDEX "permission_grants_user_scope_uq" ON "permission_grants" USING btree (
	"user_id",
	COALESCE("org_id", '00000000-0000-0000-0000-000000000000'::uuid),
	"permission",
	COALESCE("repository_id", '00000000-0000-0000-0000-000000000000'::uuid),
	COALESCE("repository_pattern", ''),
	COALESCE("package_pattern", ''),
	COALESCE("artifact_pattern", ''),
	COALESCE("policy", ''),
	COALESCE("token_target", ''),
	COALESCE("target_token_id", '00000000-0000-0000-0000-000000000000'::uuid)
) WHERE "user_id" IS NOT NULL;
CREATE UNIQUE INDEX "permission_grants_group_scope_uq" ON "permission_grants" USING btree (
	"group_id",
	COALESCE("org_id", '00000000-0000-0000-0000-000000000000'::uuid),
	"permission",
	COALESCE("repository_id", '00000000-0000-0000-0000-000000000000'::uuid),
	COALESCE("repository_pattern", ''),
	COALESCE("package_pattern", ''),
	COALESCE("artifact_pattern", ''),
	COALESCE("policy", ''),
	COALESCE("token_target", ''),
	COALESCE("target_token_id", '00000000-0000-0000-0000-000000000000'::uuid)
) WHERE "group_id" IS NOT NULL;
CREATE UNIQUE INDEX "permission_grants_token_scope_uq" ON "permission_grants" USING btree (
	"token_id",
	COALESCE("org_id", '00000000-0000-0000-0000-000000000000'::uuid),
	"permission",
	COALESCE("repository_id", '00000000-0000-0000-0000-000000000000'::uuid),
	COALESCE("repository_pattern", ''),
	COALESCE("package_pattern", ''),
	COALESCE("artifact_pattern", ''),
	COALESCE("policy", ''),
	COALESCE("token_target", ''),
	COALESCE("target_token_id", '00000000-0000-0000-0000-000000000000'::uuid)
) WHERE "token_id" IS NOT NULL;

CREATE INDEX "sessions_user_idx" ON "sessions" USING btree ("user_id");
CREATE INDEX "auth_email_tokens_user_purpose_idx" ON "auth_email_tokens" USING btree ("user_id", "purpose");
CREATE INDEX "auth_email_tokens_expires_idx" ON "auth_email_tokens" USING btree ("expires_at");
CREATE INDEX "auth_throttle_buckets_reset_at_idx" ON "auth_throttle_buckets" USING btree ("reset_at");
CREATE UNIQUE INDEX "email_deliveries_delivery_key_uq" ON "email_deliveries" USING btree ("delivery_key");
CREATE UNIQUE INDEX "external_identities_provider_subject_uq" ON "external_identities" USING btree ("provider", "issuer", "subject");
CREATE INDEX "external_identities_user_idx" ON "external_identities" USING btree ("user_id");

-- governance
CREATE INDEX "audit_log_org_created_idx" ON "audit_log" USING btree ("org_id", "created_at");
CREATE INDEX "audit_log_action_idx" ON "audit_log" USING btree ("action");
CREATE INDEX "audit_log_actor_user_idx" ON "audit_log" USING btree ("actor_user_id");
CREATE INDEX "audit_log_actor_token_idx" ON "audit_log" USING btree ("actor_token_id");
CREATE UNIQUE INDEX "quotas_org_repo_uq" ON "quotas" USING btree ("org_id", "repository_id");
-- Partial unique enforces a single org-level row (plain unique treats NULLs as distinct).
CREATE UNIQUE INDEX "quotas_org_uq" ON "quotas" USING btree ("org_id") WHERE "repository_id" IS NULL;
CREATE INDEX "quotas_repository_idx" ON "quotas" USING btree ("repository_id");
CREATE INDEX "retention_policies_org_idx" ON "retention_policies" USING btree ("org_id");
CREATE INDEX "retention_policies_repository_idx" ON "retention_policies" USING btree ("repository_id");

-- repositories
CREATE UNIQUE INDEX "repositories_org_name_uq" ON "repositories" USING btree ("org_id", "name");
CREATE UNIQUE INDEX "repositories_mount_path_uq" ON "repositories" USING btree ("mount_path");
CREATE INDEX "repositories_org_idx" ON "repositories" USING btree ("org_id");
CREATE INDEX "repositories_module_id_idx" ON "repositories" USING btree ("module_id");
CREATE INDEX "repository_upstreams_repo_idx" ON "repository_upstreams" USING btree ("repository_id");
CREATE UNIQUE INDEX "virtual_repo_members_uq" ON "virtual_repo_members" USING btree ("virtual_repo_id", "member_repo_id");
CREATE INDEX "virtual_repo_members_virtual_idx" ON "virtual_repo_members" USING btree ("virtual_repo_id");
CREATE INDEX "virtual_repo_members_member_idx" ON "virtual_repo_members" USING btree ("member_repo_id");

-- packages
CREATE UNIQUE INDEX "packages_repo_name_uq" ON "packages" USING btree ("repository_id", "name");
CREATE INDEX "packages_org_idx" ON "packages" USING btree ("org_id");
CREATE INDEX "packages_name_idx" ON "packages" USING btree ("name");
CREATE INDEX "packages_name_trgm_idx" ON "packages" USING gin ("name" gin_trgm_ops);
CREATE UNIQUE INDEX "package_versions_pkg_version_uq" ON "package_versions" USING btree ("package_id", "version");
CREATE INDEX "package_versions_live_idx" ON "package_versions" USING btree ("package_id")
	WHERE "deleted_at" IS NULL;
CREATE INDEX "package_versions_live_created_idx" ON "package_versions" USING btree ("package_id", "created_at", "id")
	WHERE "deleted_at" IS NULL;
CREATE INDEX "package_versions_org_idx" ON "package_versions" USING btree ("org_id");
CREATE INDEX "package_versions_published_by_user_idx" ON "package_versions" USING btree ("published_by_user_id");
CREATE INDEX "package_versions_published_by_token_idx" ON "package_versions" USING btree ("published_by_token_id");
CREATE UNIQUE INDEX "version_tags_pkg_tag_uq" ON "version_tags" USING btree ("package_id", "tag");
CREATE INDEX "version_tags_version_idx" ON "version_tags" USING btree ("version_id");

-- storage
CREATE INDEX "blobs_gc_idx" ON "blobs" USING btree ("digest") WHERE "ref_count" = 0;
CREATE UNIQUE INDEX "blob_refs_uq" ON "blob_refs" USING btree ("kind", "repository_id", "scope", "digest");
CREATE INDEX "blob_refs_digest_idx" ON "blob_refs" USING btree ("digest");
CREATE INDEX "blob_refs_repo_idx" ON "blob_refs" USING btree ("repository_id");
CREATE UNIQUE INDEX "content_manifests_repo_digest_uq" ON "content_manifests" USING btree ("repository_id", "digest");
CREATE INDEX "content_manifests_subject_idx" ON "content_manifests" USING btree ("repository_id", "subject_digest");
CREATE UNIQUE INDEX "content_tags_pkg_tag_uq" ON "content_tags" USING btree ("package_id", "tag");
CREATE INDEX "content_tags_repo_idx" ON "content_tags" USING btree ("repository_id");
CREATE INDEX "content_tags_manifest_idx" ON "content_tags" USING btree ("manifest_id");
CREATE UNIQUE INDEX "content_blob_refs_pkg_manifest_blob_uq" ON "content_blob_refs" USING btree ("package_id", "manifest_id", "blob_digest");
CREATE INDEX "content_blob_refs_pkg_blob_idx" ON "content_blob_refs" USING btree ("package_id", "blob_digest");
CREATE INDEX "content_blob_refs_repo_blob_idx" ON "content_blob_refs" USING btree ("repository_id", "blob_digest");
CREATE INDEX "content_blob_refs_manifest_idx" ON "content_blob_refs" USING btree ("manifest_id");
CREATE UNIQUE INDEX "registry_assets_repo_role_scope_uq" ON "registry_assets" USING btree ("repository_id", "role", "scope");
CREATE INDEX "registry_assets_org_idx" ON "registry_assets" USING btree ("org_id");
CREATE INDEX "registry_assets_repo_idx" ON "registry_assets" USING btree ("repository_id");
CREATE INDEX "registry_assets_package_idx" ON "registry_assets" USING btree ("package_id");
CREATE INDEX "registry_assets_version_idx" ON "registry_assets" USING btree ("package_version_id");
CREATE INDEX "registry_assets_digest_idx" ON "registry_assets" USING btree ("digest");
CREATE INDEX "upload_sessions_repo_idx" ON "upload_sessions" USING btree ("repository_id");
-- Reaper scans: state = 'open' AND expires_at <= now().
CREATE INDEX "upload_sessions_reaper_idx" ON "upload_sessions" USING btree ("expires_at")
	WHERE "state" = 'open';
-- Phase-2 reaper sweep over terminal-state sessions.
CREATE INDEX "upload_sessions_reaper_phase2_idx" ON "upload_sessions" USING btree ("updated_at")
	WHERE "state" IN ('aborted', 'committed', 'closed');

-- scanning
CREATE UNIQUE INDEX "artifacts_org_repo_digest_uq" ON "artifacts" USING btree ("org_id", "repository_id", "digest");
CREATE INDEX "artifacts_digest_idx" ON "artifacts" USING btree ("digest");
CREATE INDEX "artifacts_repo_idx" ON "artifacts" USING btree ("repository_id");
CREATE INDEX "artifacts_state_idx" ON "artifacts" USING btree ("state");
CREATE UNIQUE INDEX "scan_outbox_artifact_uq" ON "scan_outbox" USING btree ("artifact_id");
CREATE INDEX "scan_outbox_ready_idx" ON "scan_outbox" USING btree ("status", "next_attempt_at");
CREATE UNIQUE INDEX "scans_dedup_uq" ON "scans" USING btree ("artifact_id", "blob_digest", "scan_type", "scanner", "scanner_version", "db_version");
CREATE INDEX "scans_artifact_idx" ON "scans" USING btree ("artifact_id");
CREATE INDEX "findings_scan_idx" ON "findings" USING btree ("scan_id");
CREATE INDEX "findings_artifact_idx" ON "findings" USING btree ("artifact_id");
CREATE INDEX "findings_severity_idx" ON "findings" USING btree ("severity");
CREATE INDEX "findings_vuln_idx" ON "findings" USING btree ("vuln_id");
CREATE UNIQUE INDEX "scan_policies_org_pattern_uq" ON "scan_policies" USING btree ("org_id", "repository_pattern");
CREATE INDEX "scan_policies_org_idx" ON "scan_policies" USING btree ("org_id");

-- ---------------------------------------------------------------------------
-- blob_refs refcount trigger (ported verbatim from 0001_restore_blob_refs_trigger.sql)
--
-- Single authority for blobs.ref_count decrement. Fires for both application-driven
-- blob_ref deletes and FK-cascade deletes (repo/org removal), so the count can never
-- desync. Increment stays in application code on blob_ref insert; only the decrement
-- is centralized here (no AFTER INSERT trigger, so there is no double-counting).
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION "blob_refs_after_delete"() RETURNS trigger AS $$
BEGIN
  UPDATE "blobs"
     SET "ref_count" = "ref_count" - 1,
         "state" = CASE WHEN "ref_count" - 1 <= 0 THEN 'pending_delete'::"public"."blob_state" ELSE "state" END,
         "pending_since" = CASE WHEN "ref_count" - 1 <= 0 THEN now() ELSE "pending_since" END
   WHERE "digest" = OLD."digest";
  RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS "blob_refs_after_delete_trg" ON "blob_refs";

CREATE TRIGGER "blob_refs_after_delete_trg"
	AFTER DELETE ON "blob_refs"
	FOR EACH ROW
	EXECUTE FUNCTION "blob_refs_after_delete"();
