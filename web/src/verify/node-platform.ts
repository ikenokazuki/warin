/**
 * What the verifier expects of its runtime and a browser's worker lacks. Imported first by worker.ts, before anything
 * that reads these globals.
 */
import { Buffer } from "node:buffer"; // Bun's browser build of it

const from = Buffer.from as (value: unknown, encodingOrOffset?: unknown, length?: number) => Buffer;
const toString = Buffer.prototype.toString;
const equals = Buffer.prototype.equals;

// The browser Buffer does not know base64url, and its equals() takes no plain Uint8Array.
Buffer.from = ((value: unknown, encodingOrOffset?: unknown, length?: number) =>
  typeof value === "string" && encodingOrOffset === "base64url"
    ? from.call(Buffer, value.replaceAll("-", "+").replaceAll("_", "/"), "base64")
    : from.call(Buffer, value, encodingOrOffset, length)) as typeof Buffer.from;
Buffer.prototype.toString = function (this: Buffer, encoding?: BufferEncoding, start?: number, end?: number) {
  if (encoding !== "base64url") return toString.call(this, encoding, start, end);
  return toString.call(this, "base64", start, end).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
};
Buffer.prototype.equals = function (this: Buffer, other: Uint8Array) {
  return equals.call(this, Buffer.isBuffer(other) ? other : from.call(Buffer, other.buffer, other.byteOffset, other.byteLength));
};
globalThis.Buffer = Buffer;

// Only for `instanceof` (@peculiar/utils): pages without cross-origin isolation do not have it.
(globalThis as { SharedArrayBuffer?: unknown }).SharedArrayBuffer ??= class SharedArrayBuffer {};
