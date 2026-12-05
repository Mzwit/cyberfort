import type { TokenPair } from "./types";

/** Error carrying the HTTP status and the backend's `detail` message. */
export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

const BASE = "/api/v1";
const HINT_KEY = "cyberfort.session"; // non-secret hint that a session cookie may exist
const SESSION = { "X-Cyberfort-Session": "cookie" };

/**
 * Token handling: the access token lives only in memory. The refresh token is an httpOnly,
 * SameSite=Strict cookie scoped to /api/v1/auth that page scripts cannot read; the backend only
 * honours it on requests carrying the X-Cyberfort-Session header.
 */
let accessToken: string | null = null;
let refreshing: Promise<boolean> | null = null;
let onSessionLost: (() => void) | null = null;

export function setSessionLostHandler(fn: (() => void) | null) {
  onSessionLost = fn;
}

export function storeTokens(t: TokenPair | null) {
  accessToken = t?.access_token ?? null;
  if (t) localStorage.setItem(HINT_KEY, "1");
  else localStorage.removeItem(HINT_KEY);
}

export function hasStoredSession(): boolean {
  return localStorage.getItem(HINT_KEY) !== null;
}

async function detail(res: Response): Promise<string> {
  try {
    const body = await res.json();
    if (typeof body.detail === "string") return body.detail;
    if (Array.isArray(body.detail))
      return body.detail.map((d: { loc?: unknown[]; msg?: string }) => `${(d.loc ?? []).slice(1).join(".")}: ${d.msg}`).join("; ");
  } catch {
    /* not JSON */
  }
  return `${res.status} ${res.statusText}`;
}

export async function refreshSession(): Promise<boolean> {
  if (!hasStoredSession()) return false;
  refreshing ??= (async () => {
    try {
      const res = await fetch(`${BASE}/auth/refresh`, { method: "POST", headers: SESSION, credentials: "same-origin" });
      if (!res.ok) {
        storeTokens(null);
        return false;
      }
      storeTokens(await res.json());
      return true;
    } finally {
      refreshing = null;
    }
  })();
  return refreshing;
}

export async function api<T>(path: string, init: { method?: string; body?: unknown; auth?: boolean } = {}): Promise<T> {
  const doFetch = () =>
    fetch(`${BASE}${path}`, {
      method: init.method ?? "GET",
      credentials: "same-origin",
      headers: {
        ...SESSION,
        ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...(init.auth !== false && accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    });
  let res = await doFetch();
  if (res.status === 401 && init.auth !== false) {
    if (await refreshSession()) res = await doFetch();
    else onSessionLost?.();
  }
  if (!res.ok) throw new ApiError(res.status, await detail(res));
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
}
