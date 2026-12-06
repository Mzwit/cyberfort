import type { ReactNode } from "react";
import { AlertTriangle, type LucideIcon } from "./icons";

export function fmtDate(s: string | null | undefined): string {
  if (!s) return "—";
  const d = new Date(s);
  return isNaN(d.getTime()) ? s : d.toLocaleString();
}

export function ago(s: string | null | undefined): string {
  if (!s) return "never";
  const sec = (Date.now() - new Date(s).getTime()) / 1000;
  if (sec < 90) return "just now";
  if (sec < 5400) return `${Math.round(sec / 60)} min ago`;
  if (sec < 129600) return `${Math.round(sec / 3600)} h ago`;
  return `${Math.round(sec / 86400)} d ago`;
}

const TONE: Record<string, string> = {
  critical: "red",
  high: "red",
  compromised: "red",
  malicious: "red",
  active: "amber",
  affected: "amber",
  medium: "amber",
  warning: "amber",
  suspicious: "amber",
  needs_review: "blue",
  low: "blue",
  info: "grey",
  quarantined: "green",
  removed: "green",
  patched: "green",
  mitigated: "green",
  ok: "green",
  completed: "green",
  released: "green",
  approved: "green",
  validated: "blue",
  candidate: "grey",
  revoked: "grey",
  allowed: "grey",
  failed: "red",
};

export function Badge({ value, tone }: { value: string | null | undefined; tone?: string }) {
  if (value === null || value === undefined) return <span className="muted">—</span>;
  return (
    <span className={`badge ${tone ?? TONE[value.toLowerCase()] ?? "grey"}`}>
      <span className="dot" aria-hidden />
      {value.replace(/_/g, " ")}
    </span>
  );
}

/** Device-state flag: on / off / not reported. Never assumes a value the agent did not send. */
export function Flag({ value }: { value: unknown }) {
  if (value === true) return <Badge value="on" tone="green" />;
  if (value === false) return <Badge value="off" tone="red" />;
  return <span className="muted">not reported</span>;
}

export function Card({
  title,
  children,
  actions,
  icon: Icon,
}: {
  title?: string;
  children: ReactNode;
  actions?: ReactNode;
  icon?: LucideIcon;
}) {
  return (
    <section className="card">
      {(title || actions) && (
        <header className="card-head">
          {title && (
            <h2>
              {Icon && <Icon size={16} aria-hidden />}
              {title}
            </h2>
          )}
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({
  label,
  value,
  tone,
  hint,
  icon: Icon,
}: {
  label: string;
  value: ReactNode;
  tone?: string;
  hint?: string;
  icon?: LucideIcon;
}) {
  return (
    <div className={`stat ${tone ?? ""}`} title={hint}>
      {Icon && (
        <span className="stat-icon" aria-hidden>
          <Icon size={20} />
        </span>
      )}
      <div>
        <div className="stat-value">{value}</div>
        <div className="stat-label">{label}</div>
      </div>
    </div>
  );
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? (
    <div className="error" role="alert">
      <AlertTriangle size={16} aria-hidden />
      <span>{error}</span>
    </div>
  ) : null;
}

export function Loading({ when }: { when: boolean }) {
  return when ? (
    <div className="loading muted">
      <span className="spinner" aria-hidden />
      Loading…
    </div>
  ) : null;
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Page({
  title,
  children,
  actions,
  icon: Icon,
  subtitle,
}: {
  title: string;
  children: ReactNode;
  actions?: ReactNode;
  icon?: LucideIcon;
  subtitle?: ReactNode;
}) {
  return (
    <div className="page">
      <div className="page-head">
        <div className="page-title">
          {Icon && (
            <span className="page-icon" aria-hidden>
              <Icon size={22} />
            </span>
          )}
          <div>
            <h1>{title}</h1>
            {subtitle && <p className="page-sub">{subtitle}</p>}
          </div>
        </div>
        {actions && <div className="page-actions">{actions}</div>}
      </div>
      {children}
    </div>
  );
}
