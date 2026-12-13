import * as cborg from "cborg";
import * as crypto from "node:crypto";

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function rawEcdsaToDer(raw: Uint8Array): Uint8Array {
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    const trimmed = bytes.subarray(start);
    const needsPad = (trimmed[0]! & 0x80) !== 0;
    const out = new Uint8Array(2 + trimmed.length + (needsPad ? 1 : 0));
    out[0] = 0x02;
    out[1] = trimmed.length + (needsPad ? 1 : 0);
    if (needsPad) {
      out[2] = 0x00;
      out.set(trimmed, 3);
    } else {
      out.set(trimmed, 2);
    }
    return out;
  };
  const r = encodeInt(raw.subarray(0, 32));
  const s = encodeInt(raw.subarray(32, 64));
  const seq = new Uint8Array(2 + r.length + s.length);
  seq[0] = 0x30;
  seq[1] = r.length + s.length;
  seq.set(r, 2);
  seq.set(s, 2 + r.length);
  return seq;
}

export class TestVirtualAuthenticator {
  private privateKey!: CryptoKey;
  private x!: Uint8Array;
  private y!: Uint8Array;
  public readonly credentialId: Uint8Array;
  public counter = 0;
  private readonly prfSecret: Uint8Array;

  constructor() {
    this.credentialId = new Uint8Array(crypto.randomBytes(32));
    this.prfSecret = new Uint8Array(crypto.randomBytes(32));
  }

  /** WebAuthn PRF (hmac-secret) as an authenticator computes it for one credential. */
  prf(salt: Uint8Array): Uint8Array {
    const evalSalt = crypto
      .createHash("sha256")
      .update(Buffer.concat([Buffer.from("WebAuthn PRF", "utf8"), Buffer.from([0]), Buffer.from(salt)]))
      .digest();
    return new Uint8Array(crypto.createHmac("sha256", this.prfSecret).update(evalSalt).digest());
  }

  async init(): Promise<void> {
    const kp = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )) as CryptoKeyPair;
    this.privateKey = kp.privateKey;
    const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    this.x = new Uint8Array(Buffer.from(jwk.x!, "base64url"));
    this.y = new Uint8Array(Buffer.from(jwk.y!, "base64url"));
  }

  /** COSE_Key (EC2, ES256) bytes, as stored by the server at registration. */
  publicKeyCose(): Uint8Array {
    return cborg.encode(
      new Map<number, unknown>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, this.x],
        [-3, this.y],
      ])
    );
  }

  async register(challenge: string, origin: string, rpId: string, uv = true) {
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: "webauthn.create", challenge, origin, crossOrigin: false }),
      "utf8"
    );
    const rpIdHash = crypto.createHash("sha256").update(rpId).digest();
    const flags = 0x01 | (uv ? 0x04 : 0x00) | 0x40;
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(this.counter, 0);
    const credLen = Buffer.alloc(2);
    credLen.writeUInt16BE(this.credentialId.length, 0);
    const coseKey = this.publicKeyCose();

    const authData = Buffer.concat([
      rpIdHash,
      Buffer.from([flags]),
      signCount,
      Buffer.alloc(16, 0),
      credLen,
      this.credentialId,
      coseKey,
    ]);

    const attestationObject = cborg.encode({
      fmt: "none",
      attStmt: {},
      authData: new Uint8Array(authData),
    });

    const id = toBase64Url(this.credentialId);
    return {
      id,
      rawId: id,
      type: "public-key" as const,
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        attestationObject: toBase64Url(attestationObject),
        transports: ["internal" as const],
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform" as const,
    };
  }

  async authenticate(challenge: string, origin: string, rpId: string, uv = true) {
    this.counter += 1;
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }),
      "utf8"
    );
    const clientDataHash = crypto.createHash("sha256").update(clientDataJSON).digest();
    const rpIdHash = crypto.createHash("sha256").update(rpId).digest();
    const flags = 0x01 | (uv ? 0x04 : 0x00);
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(this.counter, 0);
    const authenticatorData = Buffer.concat([rpIdHash, Buffer.from([flags]), signCount]);

    const signed = Buffer.concat([authenticatorData, clientDataHash]);
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.privateKey, signed)
    );
    const id = toBase64Url(this.credentialId);
    return {
      id,
      rawId: id,
      type: "public-key" as const,
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        authenticatorData: toBase64Url(authenticatorData),
        signature: toBase64Url(rawEcdsaToDer(rawSig)),
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform" as const,
    };
  }
}
