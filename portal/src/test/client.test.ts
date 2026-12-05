import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, qs, storeTokens } from "../api/client";

function json(status: number, body: unknown) {
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  vi.unstubAllGlobals();
  storeTokens(null);
});

describe("api client", () => {
  it("refreshes once on 401 and retries with the new token", async () => {
    storeTokens({ access_token: "old", refresh_token: null, expires_in: 1, token_type: "bearer" });
    const calls: { url: string; auth: string | null }[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
      const h = init.headers as Record<string, string>;
      expect(h["X-Cyberfort-Session"]).toBe("cookie");
      expect(init.body ?? null).toBeNull();
      const auth = h.Authorization ?? null;
      calls.push({ url, auth });
      if (url.endsWith("/auth/refresh")) return json(200, { access_token: "new", refresh_token: null, expires_in: 1800 });
      return auth === "Bearer new" ? json(200, { ok: true }) : json(401, { detail: "expired" });
    }));
    expect(await api("/devices")).toEqual({ ok: true });
    expect(calls.map((c) => [c.url, c.auth])).toEqual([
      ["/api/v1/devices", "Bearer old"],
      ["/api/v1/auth/refresh", null],
      ["/api/v1/devices", "Bearer new"],
    ]);
    expect(localStorage.getItem("cyberfort.session")).toBe("1");
  });

  it("drops the session when refresh fails and surfaces the API's message", async () => {
    storeTokens({ access_token: "old", refresh_token: null, expires_in: 1, token_type: "bearer" });
    vi.stubGlobal("fetch", vi.fn(async (url: string) => (url.endsWith("/auth/refresh") ? json(401, { detail: "revoked" }) : json(401, { detail: "Not authenticated" }))));
    await expect(api("/devices")).rejects.toMatchObject({ status: 401, message: "Not authenticated" });
    expect(localStorage.getItem("cyberfort.session")).toBeNull();
  });

  it("formats validation errors", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json(422, { detail: [{ loc: ["body", "email"], msg: "invalid email" }] })));
    const err = (await api("/users", { method: "POST", body: {} }).catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toBe("email: invalid email");
  });

  it("builds query strings without empty values", () => {
    expect(qs({ a: 1, b: "", c: null, d: undefined, e: true })).toBe("?a=1&e=true");
    expect(qs({})).toBe("");
  });
});
