let cachedCsrfToken = "";

export function setCsrfToken(token: string): void {
  cachedCsrfToken = token;
}

export function getCsrfToken(): string {
  return cachedCsrfToken;
}

/** The thrown error keeps the server's message as its message; `code` is the API's error code. */
export class ApiError extends Error {
  constructor(message: string, readonly code: string | undefined, readonly status: number) {
    super(message);
  }
}

export async function apiFetch<T>(
  path: string,
  init: RequestInit = {}
): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && cachedCsrfToken) {
    headers.set("X-CSRF-Token", cachedCsrfToken);
  }

  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
    credentials: "include",
  });

  if (!res.ok) {
    let errBody: { error?: string; message?: string } = {};
    try {
      errBody = (await res.json()) as { error?: string; message?: string };
    } catch {
      // ignore non-json error
    }
    throw new ApiError(errBody.message ?? errBody.error ?? `HTTP ${res.status}`, errBody.error, res.status);
  }

  const ct = res.headers.get("content-type") ?? "";
  if (ct.includes("application/json")) {
    const data = (await res.json()) as T & { csrfToken?: string };
    if (data && typeof data === "object" && "csrfToken" in data && typeof data.csrfToken === "string") {
      cachedCsrfToken = data.csrfToken;
    }
    return data;
  }
  return (await res.text()) as unknown as T;
}

export interface AuthenticatedUserInfo {
  id: string;
  tenantId: string;
  tenantName?: string;
  role: string;
  displayName: string;
  emailNormalized?: string | null;
}

export async function refreshAuthCsrf(): Promise<{
  authenticated: boolean;
  user?: AuthenticatedUserInfo;
}> {
  const res = await apiFetch<{
    authenticated: boolean;
    csrfToken?: string;
    user?: AuthenticatedUserInfo;
  }>("/auth/me");
  if (res.csrfToken) cachedCsrfToken = res.csrfToken;
  return res;
}
