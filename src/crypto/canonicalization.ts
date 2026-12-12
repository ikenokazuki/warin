import * as cborg from "cborg";

/**
 * Encodes a value using RFC 8949 Core Deterministic CBOR (plain bytewise map key ordering).
 */
export function encodeCanonicalCbor(value: unknown): Uint8Array {
  return cborg.encode(value, cborg.rfc8949EncodeOptions);
}

/**
 * Decodes CBOR in strict mode (rejects indefinite lengths, duplicate map keys, invalid UTF-8, NaN/Infinity).
 */
export function decodeStrictCbor<T = unknown>(bytes: Uint8Array): T {
  return cborg.decode(bytes, {
    allowIndefinite: false,
    allowNaN: false,
    allowInfinity: false,
    allowUndefined: false,
    rejectDuplicateMapKeys: true,
    rejectInvalidUtf8: true,
    strict: true,
  }) as T;
}

export interface JcsOptions {
  rejectNonIntegerNumbers?: boolean;
}

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 * Sorts object keys by UTF-16 code units and formats primitives deterministically.
 */
export function canonicalizeJcs(value: unknown, opts: JcsOptions = { rejectNonIntegerNumbers: true }): string {
  if (value === null) return "null";

  const t = typeof value;
  if (t === "boolean" || t === "string") {
    return JSON.stringify(value);
  }
  if (t === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new Error("Non-finite numbers cannot be canonicalized");
    }
    if (opts.rejectNonIntegerNumbers && !Number.isInteger(num)) {
      throw new Error("Non-integer float rejected in deterministic contract payload");
    }
    // RFC 8785 / ES6 Number serialization (-0 -> "0")
    return Object.is(num, -0) ? "0" : JSON.stringify(num);
  }
  if (t !== "object") {
    throw new Error(`Unsupported type in JCS payload: ${t}`);
  }

  if (Array.isArray(value)) {
    return (
      "[" +
      value
        .map((item) => {
          if (item === undefined) {
            throw new Error("Array element cannot be undefined in canonical JSON");
          }
          return canonicalizeJcs(item, opts);
        })
        .join(",") +
      "]"
    );
  }

  const record = value as Record<string, unknown>;
  // UTF-16 code unit lexicographical comparison (default JS code unit order, NOT localeCompare)
  const keys = Object.keys(record)
    .filter((k) => record[k] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  return (
    "{" +
    keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(record[k], opts)}`).join(",") +
    "}"
  );
}
