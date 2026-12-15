// The signer's CSRF token lives only here; it must never reach the admin token in api.ts.
let signerCsrf = "";

export function setSignerCsrf(token: string): void {
  signerCsrf = token;
}

export class SignerApiError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(code);
  }
}

/** Like signerApiFetch, but `path` is relative to /api/v1 (the invite-URL entry lives under /sign/:token). */
export async function signerFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json");
  if (method !== "GET" && method !== "HEAD" && signerCsrf) headers.set("X-CSRF-Token", signerCsrf);
  const res = await fetch(`/api/v1${path}`, { ...init, headers, credentials: "include" });
  if (!res.ok) {
    let code = `HTTP ${res.status}`;
    try {
      code = ((await res.json()) as { error?: string }).error ?? code;
    } catch {
      // non-JSON error body
    }
    throw new SignerApiError(code, res.status);
  }
  const data = (await res.json()) as T & { csrfToken?: unknown };
  if (data && typeof data === "object" && typeof data.csrfToken === "string") signerCsrf = data.csrfToken;
  return data;
}

export function signerApiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  return signerFetch<T>(`/signer-portal${path}`, init);
}
