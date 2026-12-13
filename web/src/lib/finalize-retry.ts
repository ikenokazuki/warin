/** Every consent is in but the final PDF or the evidence package was not made (e.g. a disk error): the issuer may retry. */
export function needsFinalizeRetry(contractStatus: string, signerStatuses: string[], hasEvidence: boolean): boolean {
  if (contractStatus === "CANCELLED") return false;
  if (signerStatuses.length === 0 || signerStatuses.some((s) => s !== "SIGNED")) return false;
  return contractStatus !== "SIGNED" || !hasEvidence;
}
