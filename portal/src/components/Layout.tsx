import { NavLink, Outlet } from "react-router";
import { useAuth } from "../auth/AuthContext";
import type { Perm } from "../auth/rbac";
import {
  Activity,
  BadgeCheck,
  Bell,
  Bug,
  KeyRound,
  LayoutDashboard,
  LogOut,
  MonitorSmartphone,
  Package,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  type LucideIcon,
} from "./icons";

const NAV: { to: string; label: string; perm: Perm; icon: LucideIcon; section?: string }[] = [
  { to: "/", label: "Overview", perm: "devices:read", icon: LayoutDashboard },
  { to: "/devices", label: "Devices", perm: "devices:read", icon: MonitorSmartphone },
  { to: "/threats", label: "Threats", perm: "events:read", icon: Bug },
  { to: "/vulnerabilities", label: "Vulnerabilities", perm: "devices:read", icon: ShieldAlert },
  { to: "/events", label: "Events", perm: "events:read", icon: Activity },
  { to: "/notifications", label: "Notifications", perm: "notifications:read", icon: Bell },
  { to: "/admin/users", label: "Users", perm: "users:read", icon: Users, section: "Administration" },
  { to: "/admin/enrollment", label: "Enrolment", perm: "devices:enroll", icon: KeyRound, section: "Administration" },
  { to: "/admin/licences", label: "Licences", perm: "licences:manage", icon: BadgeCheck, section: "Administration" },
  { to: "/admin/policies", label: "Groups & policies", perm: "policies:manage", icon: SlidersHorizontal, section: "Administration" },
  { to: "/admin/content", label: "Content & intel", perm: "audit:read", icon: Package, section: "Administration" },
  { to: "/admin/audit", label: "Audit log", perm: "audit:read", icon: ScrollText, section: "Administration" },
];

export function Brand({ subtitle = "Security console" }: { subtitle?: string }) {
  return (
    <div className="brand">
      <span className="brand-mark">
        <ShieldCheck size={20} strokeWidth={2.25} aria-hidden />
      </span>
      <span>
        <span className="brand-name">CYBERFORT</span>
        <span className="brand-sub">{subtitle}</span>
      </span>
    </div>
  );
}

export function Layout() {
  const { user, logout, can } = useAuth();
  const items = NAV.filter((n) => can(n.perm));
  const initials = (user?.email ?? "?").slice(0, 2).toUpperCase();
  let lastSection: string | undefined;
  return (
    <div className="shell">
      <nav className="sidebar" aria-label="Main">
        <Brand />
        <div className="nav-list">
          {items.map((n) => {
            const heading = n.section && n.section !== lastSection ? <div className="nav-section">{n.section}</div> : null;
            lastSection = n.section;
            const Icon = n.icon;
            return (
              <div key={n.to}>
                {heading}
                <NavLink to={n.to} end={n.to === "/"} className="nav-link">
                  <Icon size={18} aria-hidden />
                  <span>{n.label}</span>
                </NavLink>
              </div>
            );
          })}
        </div>
        <div className="sidebar-foot">
          <NavLink to="/account" className="account-link">
            <span className="avatar" aria-hidden>
              {initials}
            </span>
            <span className="account-text">
              <span className="account-email">{user?.email}</span>
              <span className="muted">{user?.role}</span>
            </span>
          </NavLink>
          <button className="ghost icon-btn" onClick={() => void logout()}>
            <LogOut size={16} aria-hidden />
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
