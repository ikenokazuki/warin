/**
 * What the verifier expects of its runtime and a browser's worker lacks. Imported first by worker.ts, before anything
 * that reads these globals.
 */
import { Buffer } from "node:buffer"; // Bun's browser build of it

const from = Buffer.from as (value: unknown, encodingOrOffset?: unknown, length?: number) => Buffer;
const toString = Buffer.prototype.toString;
const equals = Buffer.prototype.equals;

// The browser Buffer does not know base64url, reads "1g" as the byte 01 where Node stops, and its equals() takes no plain
// Uint8Array.
Buffer.from = ((value: unknown, encodingOrOffset?: unknown, length?: number) => {
  if (typeof value === "string" && encodingOrOffset === "base64url") {
    return from.call(Buffer, value.replaceAll("-", "+").replaceAll("_", "/"), "base64");
  }
  if (typeof value === "string" && encodingOrOffset === "hex") {
    const digits = value.split(/[^0-9a-f]/i, 1)[0]!;
    return from.call(Buffer, digits.slice(0, digits.length - (digits.length % 2)), "hex");
  }
  return from.call(Buffer, value, encodingOrOffset, length);
}) as typeof Buffer.from;
Buffer.prototype.toString = function (this: Buffer, encoding?: BufferEncoding, start?: number, end?: number) {
  if (encoding === "base64url") return toString.call(this, "base64", start, end).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  if (encoding !== "latin1") return toString.call(this, encoding, start, end);
  // Its own latin1 adds one character at a time: seconds for each pass over a 20 MB PDF.
  const bytes = new Uint8Array(this.buffer, this.byteOffset, this.length).subarray(start, end);
  let text = "";
  // apply, not a spread, which walks the bytes one by one.
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192) as unknown as number[]);
  return text;
};
Buffer.prototype.equals = function (this: Buffer, other: Uint8Array) {
  return equals.call(this, Buffer.isBuffer(other) ? other : from.call(Buffer, other.buffer, other.byteOffset, other.byteLength));
};
globalThis.Buffer = Buffer;

// Only for `instanceof` (@peculiar/utils): pages without cross-origin isolation do not have it.
(globalThis as { SharedArrayBuffer?: unknown }).SharedArrayBuffer ??= class SharedArrayBuffer {};
