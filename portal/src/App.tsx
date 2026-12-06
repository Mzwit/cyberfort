import type { ReactNode } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router";
import { useAuth } from "./auth/AuthContext";
import type { Perm } from "./auth/rbac";
import { Layout } from "./components/Layout";
import { Account } from "./pages/Account";
import { Audit } from "./pages/Audit";
import { Content } from "./pages/Content";
import { DeviceDetail } from "./pages/DeviceDetail";
import { Devices } from "./pages/Devices";
import { Enrollment } from "./pages/Enrollment";
import { Events } from "./pages/Events";
import { Licences } from "./pages/Licences";
import { Login } from "./pages/Login";
import { Notifications } from "./pages/Notifications";
import { Overview } from "./pages/Overview";
import { Policies } from "./pages/Policies";
import { Threats } from "./pages/Threats";
import { Users } from "./pages/Users";
import { Vulnerabilities } from "./pages/Vulnerabilities";

function Guard({ perm, children }: { perm?: Perm; children: ReactNode }) {
  const { user, loading, can } = useAuth();
  const loc = useLocation();
  if (loading) return <div className="muted center">Restoring session…</div>;
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  if (perm && !can(perm)) return <div className="page"><h1>Not permitted</h1><p>Your role ({user.role}) cannot open this page.</p></div>;
  return <>{children}</>;
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<Guard><Layout /></Guard>}>
        <Route index element={<Guard perm="devices:read"><Overview /></Guard>} />
        <Route path="devices" element={<Guard perm="devices:read"><Devices /></Guard>} />
        <Route path="devices/:id" element={<Guard perm="devices:read"><DeviceDetail /></Guard>} />
        <Route path="threats" element={<Guard perm="events:read"><Threats /></Guard>} />
        <Route path="vulnerabilities" element={<Guard perm="devices:read"><Vulnerabilities /></Guard>} />
        <Route path="events" element={<Guard perm="events:read"><Events /></Guard>} />
        <Route path="notifications" element={<Guard perm="notifications:read"><Notifications /></Guard>} />
        <Route path="account" element={<Account />} />
        <Route path="admin/users" element={<Guard perm="users:read"><Users /></Guard>} />
        <Route path="admin/enrollment" element={<Guard perm="devices:enroll"><Enrollment /></Guard>} />
        <Route path="admin/licences" element={<Guard perm="licences:manage"><Licences /></Guard>} />
        <Route path="admin/policies" element={<Guard perm="policies:manage"><Policies /></Guard>} />
        <Route path="admin/content" element={<Guard perm="audit:read"><Content /></Guard>} />
        <Route path="admin/audit" element={<Guard perm="audit:read"><Audit /></Guard>} />
        <Route path="*" element={<div className="page"><h1>Not found</h1></div>} />
      </Route>
    </Routes>
  );
}
