import type { AuditEntry } from "@hootifactory/auth";
import type { Context } from "hono";
import { AUDIT_RESULT, audit } from "../routes/http";
import type { AppEnv } from "../types";

/**
 * Success-path audit shorthand for v1 route handlers: fills result=success
 * and the request principal before delegating to audit() (which still derives
 * the client IP unless the entry sets one).
 */
export function auditSuccess(
  c: Context<AppEnv>,
  entry: Omit<AuditEntry, "principal" | "result">,
): void {
  audit(c, { ...entry, principal: c.get("principal"), result: AUDIT_RESULT.success });
}
