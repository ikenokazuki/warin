export type PasskeyState = "none" | "needs_pq_enroll" | "ready";

/**
 * What the signer page offers before signing. A passkey without a PQ key can be enrolled, or replaced
 * (the server revokes it at the new registration), e.g. one made on a device without PRF.
 */
export function passkeySetupActions(state: PasskeyState): Array<"register" | "enroll_pq"> {
  if (state === "none") return ["register"];
  if (state === "needs_pq_enroll") return ["enroll_pq", "register"];
  return [];
}

/** True only when the authenticator reports prf.enabled === false at creation; not reporting it is not a refusal. */
export function prfReportedUnavailable(clientExtensionResults: unknown): boolean {
  return (clientExtensionResults as { prf?: { enabled?: unknown } } | undefined)?.prf?.enabled === false;
}
