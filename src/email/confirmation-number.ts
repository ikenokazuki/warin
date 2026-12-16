/** First 128 bits of a 64-hex fingerprint, lowercase, in groups of four. */
export function confirmationNumberOf(fingerprintHex: string): string {
  if (!/^[0-9a-fA-F]{64}$/.test(fingerprintHex)) throw new Error("fingerprint must be 64 hex characters");
  return fingerprintHex.slice(0, 32).toLowerCase().match(/.{4}/g)!.join("-");
}
