/**
 * Stands in for node:crypto, node:fs, node:path and node:util when the verifier is built for the browser
 * (src/build-verify-worker.ts): only what the verifier uses, with Node's behaviour.
 */
import { ripemd160, sha1 } from "@noble/hashes/legacy.js";
import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";

const HASHES = { sha256, sha384, sha512, sha1, ripemd160 };

export function createHash(name: string) {
  const algorithm = HASHES[name.toLowerCase().replace("-", "") as keyof typeof HASHES];
  if (!algorithm) throw new Error(`Unsupported hash: ${name}`);
  const state = algorithm.create();
  const hash = {
    update(data: string | Uint8Array) {
      state.update(typeof data === "string" ? new TextEncoder().encode(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
      return hash;
    },
    digest(encoding?: BufferEncoding) {
      const digest = Buffer.from(state.digest());
      return encoding ? digest.toString(encoding) : digest;
    },
  };
  return hash;
}

export const randomBytes = (size: number) => Buffer.from(globalThis.crypto.getRandomValues(new Uint8Array(size)));

export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) throw new RangeError("Input buffers must have the same byte length");
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** For JSON values, which is all the verifier compares. */
export function isDeepStrictEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== "object" || typeof b !== "object" || !a || !b || Array.isArray(a) !== Array.isArray(b)) return false;
  const keys = Object.keys(a);
  return (
    keys.length === Object.keys(b).length &&
    keys.every((k) => Object.hasOwn(b, k) && isDeepStrictEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]))
  );
}

// import.meta.dir is undefined here; the paths made from it are never read.
export const join = (...parts: Array<string | undefined>) => parts.filter(Boolean).join("/");

// The bundled TSA roots: GET /verify/settings gives them, so the folder is empty here.
export const readdirSync = (): string[] => [];
const noFiles = (): never => {
  throw new Error("There are no files in the browser");
};
export { noFiles as readFileSync, noFiles as relative, noFiles as statSync };

export default { createHash, randomBytes, timingSafeEqual };
