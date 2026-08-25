import { execFileSync, execSync } from "node:child_process";

const DB_NAME = "hootifactory_test";
const TEST_DATABASE_URL =
  process.env.E2E_DATABASE_URL ?? `postgres://hootifactory:hootifactory@localhost:5432/${DB_NAME}`;

/**
 * Ensure the isolated e2e database exists and is migrated, before the API
 * webServer starts serving tests. Runs under Node; shells out to Bun for the
 * migration so the Bun-only Drizzle driver is used.
 */
export default async function globalSetup(): Promise<void> {
  // Provision against exactly the server TEST_DATABASE_URL targets so an
  // E2E_DATABASE_URL override (different host, port, credentials, or database
  // name) is honored end to end instead of always touching local defaults.
  const url = new URL(TEST_DATABASE_URL);
  const dbName = decodeURIComponent(url.pathname.slice(1));
  const psqlArgs = [
    "-h",
    url.hostname,
    "-p",
    url.port || "5432",
    ...(url.username ? ["-U", decodeURIComponent(url.username)] : []),
    "-d",
    "postgres",
    "-c",
    `CREATE DATABASE "${dbName}"`,
  ];
  try {
    execFileSync("psql", psqlArgs, {
      stdio: "ignore",
      env: { ...process.env, PGPASSWORD: decodeURIComponent(url.password) },
    });
    console.log(`[e2e] created database ${dbName}`);
  } catch {
    // already exists — fine
  }

  execSync("bun run db:migrate", {
    stdio: "inherit",
    env: { ...process.env, DATABASE_URL: TEST_DATABASE_URL },
  });
  console.log("[e2e] test database migrated");
}
