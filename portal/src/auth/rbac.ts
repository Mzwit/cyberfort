// Mirrors backend/app/core/rbac.py. The portal hides what a role cannot do; the API enforces it.
export type Perm =
  | "org:manage"
  | "users:manage"
  | "users:read"
  | "devices:enroll"
  | "devices:manage"
  | "devices:read"
  | "policies:manage"
  | "events:read"
  | "threats:manage"
  | "audit:read"
  | "notifications:read"
  | "licences:manage";

const VIEWER: Perm[] = ["devices:read", "events:read", "notifications:read"];
const ANALYST: Perm[] = [...VIEWER, "threats:manage", "users:read"];
const ADMIN: Perm[] = [...ANALYST, "users:manage", "devices:enroll", "devices:manage", "policies:manage", "audit:read", "licences:manage"];
const OWNER: Perm[] = [...ADMIN, "org:manage"];

const ROLE_PERMS: Record<string, ReadonlySet<Perm>> = {
  viewer: new Set(VIEWER),
  analyst: new Set(ANALYST),
  admin: new Set(ADMIN),
  owner: new Set(OWNER),
};

export function hasPerm(role: string | undefined, perm: Perm): boolean {
  return !!role && (ROLE_PERMS[role]?.has(perm) ?? false);
}

export const ROLES = ["viewer", "analyst", "admin", "owner"] as const;

/** Roles an actor may assign (backend: can_assign_role). */
export function assignableRoles(actor: string): string[] {
  if (actor === "owner") return [...ROLES];
  const rank = ROLES.indexOf(actor as (typeof ROLES)[number]);
  return ROLES.filter((r, i) => i <= rank && r !== "owner");
}
