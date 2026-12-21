export type Role = "owner" | "admin" | "operator" | "auditor";
export type NavItem = "dashboard" | "new" | "search" | "audit" | "admin" | "verify";

export const ROLE_LABEL: Record<Role, string> = { owner: "所有者", admin: "管理者", operator: "担当者", auditor: "監査" };

const ALL_ROLES: Role[] = ["owner", "admin", "operator", "auditor"];

/** Top-bar entries for a role; the server enforces the same limits, this only hides what would be refused. */
export function navItemsFor(role: Role): NavItem[] {
  const all: NavItem[] = ["dashboard", "new", "search", "audit", "admin", "verify"];
  if (role === "operator") return all.filter((i) => i !== "audit" && i !== "admin");
  if (role === "auditor") return all.filter((i) => i !== "new");
  return all;
}

/** Roles an actor may give: owners any, admins all but owner, others none. */
export function assignableRoles(actor: Role): Role[] {
  if (actor === "owner") return ALL_ROLES;
  if (actor === "admin") return ALL_ROLES.filter((r) => r !== "owner");
  return [];
}
