type Security = "starttls" | "tls";
export interface RelayForm { host: string; port: string; security: Security; username: string; password: string; spf: string }
export interface SavedRelay { relay: { host: string; port: number; security: Security; username: string | null } | null; spfInclude: string | null }

const USUAL_PORT: Record<Security, string> = { starttls: "587", tls: "465" };

/** The port to show after choosing a connection type: the usual one, unless a port of its own was typed. */
export function portForSecurity(security: Security, port: string): string {
  return port === "" || Object.values(USUAL_PORT).includes(port) ? USUAL_PORT[security] : port;
}

/** True while the form differs from what the server holds; a test mail would use the saved values, not these. */
export function relayUnsaved(f: RelayForm, saved: SavedRelay): boolean {
  const r = saved.relay;
  return (
    r === null || f.password !== "" || f.host.trim() !== r.host || Number(f.port) !== r.port || f.security !== r.security ||
    f.username.trim() !== (r.username ?? "") || f.spf.trim() !== (saved.spfInclude ?? "")
  );
}
