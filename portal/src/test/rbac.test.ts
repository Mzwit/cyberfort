import { describe, expect, it } from "vitest";
import { assignableRoles, hasPerm } from "../auth/rbac";

describe("rbac mirrors the backend", () => {
  it("grants by role", () => {
    expect(hasPerm("viewer", "devices:read")).toBe(true);
    expect(hasPerm("viewer", "threats:manage")).toBe(false);
    expect(hasPerm("analyst", "threats:manage")).toBe(true);
    expect(hasPerm("analyst", "audit:read")).toBe(false);
    expect(hasPerm("admin", "audit:read")).toBe(true);
    expect(hasPerm("admin", "org:manage")).toBe(false);
    expect(hasPerm("owner", "org:manage")).toBe(true);
    expect(hasPerm(undefined, "devices:read")).toBe(false);
    expect(hasPerm("intruder", "devices:read")).toBe(false);
  });
  it("limits role assignment", () => {
    expect(assignableRoles("owner")).toEqual(["viewer", "analyst", "admin", "owner"]);
    expect(assignableRoles("admin")).toEqual(["viewer", "analyst", "admin"]);
  });
});
