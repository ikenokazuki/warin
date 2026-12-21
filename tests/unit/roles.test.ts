import { describe, expect, test } from "bun:test";
import { assignableRoles, navItemsFor, ROLE_LABEL } from "../../web/src/lib/roles.ts";

describe("roles", () => {
  test("hides the audit log and admin from operators", () => {
    const items = navItemsFor("operator");
    expect(items).not.toContain("audit");
    expect(items).not.toContain("admin");
    expect(items).toContain("new");
  });
  test("hides contract creation from auditors", () => {
    const items = navItemsFor("auditor");
    expect(items).not.toContain("new");
    expect(items).toContain("audit");
  });
  test("owners and admins see everything", () => {
    for (const r of ["owner", "admin"] as const) expect(navItemsFor(r)).toEqual(["dashboard", "new", "search", "audit", "admin", "verify"]);
  });
  test("admins cannot assign the owner role", () => {
    expect(assignableRoles("admin")).toEqual(["admin", "operator", "auditor"]);
    expect(assignableRoles("owner")).toEqual(["owner", "admin", "operator", "auditor"]);
    expect(assignableRoles("operator")).toEqual([]);
  });
  test("role labels", () => {
    expect(Object.values(ROLE_LABEL)).toEqual(["所有者", "管理者", "担当者", "監査"]);
  });
});
