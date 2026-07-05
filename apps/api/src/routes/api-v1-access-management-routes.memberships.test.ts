import { afterEach, describe, expect, mock, test } from "bun:test";
import { Hono } from "hono";
import type { AppEnv } from "../types";

const ORG_ID = "11111111-1111-4111-8111-111111111111";
const USER_ID = "22222222-2222-4222-8222-222222222222";

describe("api v1 organization membership routes", () => {
  afterEach(() => mock.restore());

  test("POST /orgs/:orgId/memberships returns 404 when the target user is unknown", async () => {
    const realAuth = await import("@hootifactory/auth");
    let addOrgMemberCalled = false;
    await mock.module("@hootifactory/auth", () => ({
      ...realAuth,
      authorizePermission: async () => ({ allowed: true }),
      getUserById: async () => null,
      addOrgMember: async () => {
        addOrgMemberCalled = true;
      },
    }));

    const { registerApiV1AccessManagementRoutes } = await import(
      "./api-v1-access-management-routes"
    );
    const app = new Hono<AppEnv>();
    app.use("*", async (c, next) => {
      c.set("principal", { kind: "user", userId: "admin", username: "admin" });
      await next();
    });
    registerApiV1AccessManagementRoutes(app);

    const res = await app.request(`/orgs/${ORG_ID}/memberships`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ userId: USER_ID }),
    });

    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({
      error: { code: "NOT_FOUND", message: "user not found" },
    });
    expect(addOrgMemberCalled).toBe(false);
  }, 10_000);
});

describe("api v1 user activation routes", () => {
  afterEach(() => mock.restore());

  test("reactivation requires grant authority before restoring snapshotted access", async () => {
    const realAuth = await import("@hootifactory/auth");
    const checkedPermissions: string[] = [];
    let setUserActiveCalled = false;
    await mock.module("@hootifactory/auth", () => ({
      ...realAuth,
      authorizePermission: async (_principal: unknown, permission: string) => {
        checkedPermissions.push(permission);
        return permission === "permission.grant"
          ? {
              allowed: false,
              code: "insufficient_scope",
              reason: "permission 'permission.grant' is required",
            }
          : { allowed: true };
      },
      setUserActive: async () => {
        setUserActiveCalled = true;
        return { id: USER_ID, isActive: true };
      },
    }));

    const { registerApiV1AccessManagementRoutes } = await import(
      "./api-v1-access-management-routes"
    );
    const app = new Hono<AppEnv>();
    app.use("*", async (c, next) => {
      c.set("principal", { kind: "user", userId: "admin", username: "admin" });
      await next();
    });
    registerApiV1AccessManagementRoutes(app);

    const res = await app.request(`/users/${USER_ID}/active`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ active: true }),
    });

    expect(res.status).toBe(403);
    expect(checkedPermissions).toEqual(["user.deactivate", "permission.grant"]);
    expect(setUserActiveCalled).toBe(false);
  }, 10_000);

  test("deactivation still requires only user deactivation authority", async () => {
    const realAuth = await import("@hootifactory/auth");
    const checkedPermissions: string[] = [];
    let setUserActiveInput: boolean | undefined;
    await mock.module("@hootifactory/auth", () => ({
      ...realAuth,
      authorizePermission: async (_principal: unknown, permission: string) => {
        checkedPermissions.push(permission);
        return { allowed: true };
      },
      setUserActive: async (_userId: string, active: boolean) => {
        setUserActiveInput = active;
        return {
          id: USER_ID,
          username: "alice",
          email: "alice@example.com",
          displayName: null,
          isSystem: false,
          isActive: active,
          createdAt: new Date("2026-06-01T00:00:00.000Z"),
          updatedAt: new Date("2026-06-01T00:00:00.000Z"),
        };
      },
    }));

    const { registerApiV1AccessManagementRoutes } = await import(
      "./api-v1-access-management-routes"
    );
    const app = new Hono<AppEnv>();
    app.use("*", async (c, next) => {
      c.set("principal", { kind: "user", userId: "admin", username: "admin" });
      await next();
    });
    registerApiV1AccessManagementRoutes(app);

    const res = await app.request(`/users/${USER_ID}/active`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ active: false }),
    });

    expect(res.status).toBe(200);
    expect(checkedPermissions).toEqual(["user.deactivate"]);
    expect(setUserActiveInput).toBe(false);
  }, 10_000);
});

describe("api v1 user update routes", () => {
  afterEach(() => mock.restore());

  test("rejects email changes before updating a user profile", async () => {
    const realAuth = await import("@hootifactory/auth");
    let updateUserProfileCalled = false;
    await mock.module("@hootifactory/auth", () => ({
      ...realAuth,
      authorizePermission: async () => ({ allowed: true }),
      updateUserProfile: async () => {
        updateUserProfileCalled = true;
        return null;
      },
    }));

    const { registerApiV1AccessManagementRoutes } = await import(
      "./api-v1-access-management-routes"
    );
    const app = new Hono<AppEnv>();
    app.use("*", async (c, next) => {
      c.set("principal", { kind: "user", userId: "admin", username: "admin" });
      await next();
    });
    registerApiV1AccessManagementRoutes(app);

    const res = await app.request(`/users/${USER_ID}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "attacker@example.test" }),
    });

    expect(res.status).toBe(400);
    expect(updateUserProfileCalled).toBe(false);
  }, 10_000);
});
