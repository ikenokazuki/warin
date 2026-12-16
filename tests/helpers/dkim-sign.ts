import { canonicalizeBody, canonicalizeHeader } from "../../src/email/dkim.ts";
import { parseMail } from "../../src/email/mime.ts";

type Alg = "rsa-sha256" | "ed25519-sha256";
type Canon = "simple" | "relaxed";

const b64 = (b: ArrayBuffer | Uint8Array) => Buffer.from(b instanceof Uint8Array ? b : new Uint8Array(b)).toString("base64");
const sha256 = async (b: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(b)));

/** Returns the mail with a DKIM-Signature header prepended. h defaults to every header in the mail. */
export async function signMailForTest(
  raw: string,
  opts: { d: string; s: string; key: CryptoKey; alg: Alg; c?: string; h?: string[]; l?: number },
): Promise<string> {
  const c = opts.c ?? "relaxed/relaxed";
  const [hc, bc = "simple"] = c.split("/") as [Canon, Canon?];
  const mail = parseMail(Buffer.from(raw, "latin1"));
  const h = opts.h ?? mail.headers.map((x) => x.lowerName);
  const body = canonicalizeBody(mail.body, bc);
  const bh = b64(await sha256(opts.l === undefined ? body : body.subarray(0, opts.l)));
  const l = opts.l === undefined ? "" : ` l=${opts.l};`;
  const sigHeader = `DKIM-Signature: v=1; a=${opts.alg}; c=${c}; d=${opts.d}; s=${opts.s};${l} h=${h.join(":")}; bh=${bh}; b=`;
  // RFC 6376 5.4.2: each listed name takes the next instance from the bottom; a missing one adds nothing.
  const used = new Map<string, number>();
  let data = "";
  for (const name of h) {
    const all = mail.headers.filter((x) => x.lowerName === name);
    const n = used.get(name) ?? 0;
    used.set(name, n + 1);
    const picked = all[all.length - 1 - n];
    if (picked) data += `${canonicalizeHeader(picked.raw, hc)}\r\n`;
  }
  data += canonicalizeHeader(sigHeader, hc);
  const bytes = Buffer.from(data, "latin1");
  const sig =
    opts.alg === "ed25519-sha256"
      ? await crypto.subtle.sign("Ed25519", opts.key, await sha256(bytes))
      : await crypto.subtle.sign("RSASSA-PKCS1-v1_5", opts.key, bytes);
  return `${sigHeader}${b64(sig)}\r\n${raw}`;
}

export async function dkimTxtForTest(publicKey: CryptoKey, alg: Alg): Promise<string> {
  return alg === "ed25519-sha256"
    ? `v=DKIM1; k=ed25519; p=${b64(await crypto.subtle.exportKey("raw", publicKey))}`
    : `v=DKIM1; k=rsa; p=${b64(await crypto.subtle.exportKey("spki", publicKey))}`;
}
