import { NavLink, Outlet } from "react-router";
import { useAuth } from "../auth/AuthContext";
import type { Perm } from "../auth/rbac";

const NAV: { to: string; label: string; perm: Perm; section?: string }[] = [
  { to: "/", label: "Overview", perm: "devices:read" },
  { to: "/devices", label: "Devices", perm: "devices:read" },
  { to: "/threats", label: "Threats", perm: "events:read" },
  { to: "/vulnerabilities", label: "Vulnerabilities", perm: "devices:read" },
  { to: "/events", label: "Events", perm: "events:read" },
  { to: "/notifications", label: "Notifications", perm: "notifications:read" },
  { to: "/admin/users", label: "Users", perm: "users:read", section: "Administration" },
  { to: "/admin/enrollment", label: "Enrolment", perm: "devices:enroll", section: "Administration" },
  { to: "/admin/policies", label: "Groups & policies", perm: "policies:manage", section: "Administration" },
  { to: "/admin/content", label: "Content & intel", perm: "audit:read", section: "Administration" },
  { to: "/admin/audit", label: "Audit log", perm: "audit:read", section: "Administration" },
];

export function Layout() {
  const { user, logout, can } = useAuth();
  const items = NAV.filter((n) => can(n.perm));
  let lastSection: string | undefined;
  return (
    <div className="shell">
      <nav className="sidebar" aria-label="Main">
        <div className="brand">CYBERFORT</div>
        {items.map((n) => {
          const heading = n.section && n.section !== lastSection ? <div className="nav-section">{n.section}</div> : null;
          lastSection = n.section;
          return (
            <div key={n.to}>
              {heading}
              <NavLink to={n.to} end={n.to === "/"} className="nav-link">
                {n.label}
              </NavLink>
            </div>
          );
        })}
        <div className="sidebar-foot">
          <NavLink to="/account" className="nav-link">
            {user?.email}
            <span className="muted"> · {user?.role}</span>
          </NavLink>
          <button className="link" onClick={() => void logout()}>
            Sign out
          </button>
        </div>
      </nav>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
