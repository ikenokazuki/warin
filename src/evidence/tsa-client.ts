import type { TimestampProvider } from "./tsa.ts";
import type { TsaSecrets, TsaSettings } from "./tsa-settings.ts";

const TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const MIN_GAP_MS = 500;

// One TSA per server: every request to it, from any instance, keeps the gap.
let lastRequestAtMs = 0;

/**
 * RFC 3161 over HTTP(S) to the configured TSA. Error messages are bare codes: they are stored and shown,
 * so they never carry a secret.
 */
export class HttpTsaProvider implements TimestampProvider {
  public readonly providerId: string;

  constructor(
    private readonly settings: Pick<TsaSettings, "kind" | "endpoint" | "authMethod" | "accreditedServiceId">,
    private readonly secrets: TsaSecrets,
    private readonly fetchImpl: typeof fetch = fetch
  ) {
    this.providerId = settings.kind === "accredited" ? `accredited:${settings.accreditedServiceId}` : settings.kind;
  }

  public async submit(tsqDer: Uint8Array): Promise<Uint8Array> {
    const headers: Record<string, string> = { "Content-Type": "application/timestamp-query" };
    let tls: { cert: string; key: string } | undefined;
    if (this.settings.authMethod === "basic") {
      const basic = this.secrets.basicAuth;
      if (!basic) throw new Error("TSA_SECRET_MISSING");
      headers["Authorization"] = `Basic ${Buffer.from(`${basic.user}:${basic.password}`).toString("base64")}`;
    } else if (this.settings.authMethod === "client_cert") {
      if (!this.secrets.clientCertPem || !this.secrets.clientKeyPem) throw new Error("TSA_SECRET_MISSING");
      tls = { cert: this.secrets.clientCertPem, key: this.secrets.clientKeyPem };
    }

    const wait = lastRequestAtMs + MIN_GAP_MS - Date.now();
    if (wait > 0) await Bun.sleep(wait);
    lastRequestAtMs = Date.now();

    let resp: Response;
    try {
      resp = await this.fetchImpl(this.settings.endpoint, {
        method: "POST",
        headers,
        body: tsqDer.slice().buffer,
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        ...(tls ? { tls } : {}),
      });
    } catch (err) {
      throw new Error(transportCode(err));
    }

    if (resp.type === "opaqueredirect" || (resp.status >= 300 && resp.status < 400)) {
      await resp.body?.cancel();
      throw new Error("TSA_REDIRECT_REFUSED");
    }
    if (!resp.ok) {
      await resp.body?.cancel();
      throw new Error(`TSA_HTTP_${resp.status}`);
    }
    if (Number(resp.headers.get("content-length") ?? 0) > MAX_RESPONSE_BYTES) {
      await resp.body?.cancel();
      throw new Error("TSA_RESPONSE_TOO_LARGE");
    }

    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      const reader = resp.body?.getReader();
      while (reader) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_RESPONSE_BYTES) {
          await reader.cancel();
          throw new Error("TSA_RESPONSE_TOO_LARGE");
        }
        chunks.push(value);
      }
    } catch (err) {
      if (err instanceof Error && err.message === "TSA_RESPONSE_TOO_LARGE") throw err;
      throw new Error(transportCode(err));
    }
    return new Uint8Array(Buffer.concat(chunks));
  }
}

function transportCode(err: unknown): string {
  const e = err as { name?: unknown; code?: unknown } | null;
  if (e?.name === "TimeoutError") return "TSA_TIMEOUT";
  return typeof e?.code === "string" && /^[A-Za-z0-9_]{1,64}$/.test(e.code) ? `TSA_NETWORK_ERROR_${e.code}` : "TSA_NETWORK_ERROR";
}
