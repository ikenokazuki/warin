import { afterEach, describe, expect, test } from "bun:test";
import { createPrivateKey } from "node:crypto";
import * as net from "node:net";
import * as tls from "node:tls";
import { startSmtpReceiver, starttlsSupported, type SmtpReceiver, type SmtpReceiverOptions } from "../../src/email/smtp-receiver.ts";
import { createTestCa } from "../helpers/test-tsa.ts";

const tlsOk = starttlsSupported(Bun.version);
const LIVE = "t0ken@confirm.example.jp";
const receivers: SmtpReceiver[] = [];
const sockets: net.Socket[] = [];

afterEach(() => {
  for (const s of sockets.splice(0)) s.destroy();
  for (const r of receivers.splice(0)) r.stop();
});

function start(over: Partial<SmtpReceiverOptions> = {}) {
  const got: { to: string[]; raw: Uint8Array }[] = [];
  const r = startSmtpReceiver({
    hostname: "127.0.0.1",
    port: 0,
    serverName: "mx.example.jp",
    maxMessageBytes: 64 * 1024,
    isLiveRecipient: (a) => a === LIVE,
    onMessage: async (to, raw) => {
      got.push({ to, raw });
    },
    ...over,
  });
  receivers.push(r);
  return { r, got };
}

/** A tiny client: collects reply lines; `reply()` waits for the next complete reply (a line `NNN ` ends one). */
function client(port: number, existing?: net.Socket | tls.TLSSocket) {
  const s = existing ?? net.connect(port, "127.0.0.1");
  sockets.push(s as net.Socket);
  let buf = "";
  const replies: string[][] = [];
  let cur: string[] = [];
  const waiters: (() => void)[] = [];
  s.on("data", (d) => {
    buf += d.toString("latin1");
    let i;
    while ((i = buf.indexOf("\r\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 2);
      cur.push(line);
      if (/^\d{3} /.test(line) || /^\d{3}$/.test(line)) {
        replies.push(cur);
        cur = [];
        waiters.splice(0).forEach((w) => w());
      }
    }
  });
  const closed = new Promise<void>((res) => s.on("close", () => res()));
  let read = 0;
  const reply = async (): Promise<string[]> => {
    const deadline = Date.now() + 5000;
    while (replies.length <= read) {
      if (Date.now() > deadline) throw new Error("no reply");
      await new Promise<void>((res) => {
        waiters.push(res);
        setTimeout(res, 50);
      });
    }
    return replies[read++]!;
  };
  const codes = async (n: number) => {
    const out: string[] = [];
    for (let i = 0; i < n; i++) out.push((await reply()).at(-1)!.slice(0, 3));
    return out;
  };
  return { s, reply, codes, closed, send: (t: string) => s.write(t, "latin1") };
}

describe("smtp receiver", () => {
  test("delivers a message to a live recipient", async () => {
    const { r, got } = start();
    const c = client(r.port);
    c.send("EHLO c.example.com\r\n");
    c.send("MAIL FROM:<a@example.com>\r\n");
    c.send(`RCPT TO:<${LIVE}>\r\n`);
    c.send("DATA\r\n");
    expect(await c.codes(5)).toEqual(["220", "250", "250", "250", "354"]);
    c.send("Subject: hi\r\n\r\nbody\r\n.\r\n");
    c.send("QUIT\r\n");
    expect(await c.codes(2)).toEqual(["250", "221"]);
    expect(got.length).toBe(1);
    expect(got[0]!.to).toEqual([LIVE]);
    expect(new TextDecoder().decode(got[0]!.raw)).toBe("Subject: hi\r\n\r\nbody\r\n");
  });

  test("refuses an unknown recipient", async () => {
    const { r } = start();
    const c = client(r.port);
    c.send("EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<nobody@example.jp>\r\nDATA\r\n");
    expect(await c.codes(5)).toEqual(["220", "250", "250", "550", "503"]);
  });

  test("does not offer AUTH and refuses it", async () => {
    const { r } = start();
    const c = client(r.port);
    await c.reply();
    c.send("EHLO x\r\n");
    const ehlo = await c.reply();
    expect(ehlo.join("\n")).not.toContain("AUTH");
    expect(ehlo.join("\n")).toContain("SIZE 65536");
    c.send("AUTH PLAIN x\r\n");
    expect((await c.reply())[0]).toStartWith("502 5.5.1");
  });

  test("restores dot-stuffed lines", async () => {
    const { r, got } = start();
    const c = client(r.port);
    c.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\n..first\r\nA\r\n..line\r\n.\r\n`);
    await c.codes(6);
    expect(new TextDecoder().decode(got[0]!.raw)).toBe(".first\r\nA\r\n.line\r\n");
  });

  test("reads commands split byte by byte", async () => {
    const { r, got } = start();
    const c = client(r.port);
    await c.reply();
    const script = `EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nSubject: s\r\n\r\nb\r\n.\r\nQUIT\r\n`;
    for (const ch of script) {
      c.send(ch);
      await Bun.sleep(0);
    }
    expect(await c.codes(6)).toEqual(["250", "250", "250", "354", "250", "221"]);
    expect(got.length).toBe(1);
  });

  test("accepts pipelined commands", async () => {
    const { r } = start();
    const c = client(r.port);
    await c.reply();
    c.send("EHLO x\r\n");
    await c.reply();
    c.send(`MAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\n`);
    expect(await c.codes(3)).toEqual(["250", "250", "354"]);
  });

  test("refuses an oversized message and keeps the session usable", async () => {
    const { r, got } = start({ maxMessageBytes: 1024 });
    const c = client(r.port);
    c.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\n`);
    await c.codes(5);
    c.send(("x".repeat(98) + "\r\n").repeat(20) + ".\r\n");
    expect((await c.reply())[0]).toStartWith("552 5.3.4");
    c.send(`MAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nsmall\r\n.\r\n`);
    expect(await c.codes(4)).toEqual(["250", "250", "354", "250"]);
    expect(got.length).toBe(1);
  });

  test("refuses MAIL with a SIZE above the limit", async () => {
    const { r } = start({ maxMessageBytes: 1024 });
    const c = client(r.port);
    c.send("EHLO x\r\nMAIL FROM:<a@example.com> SIZE=2000\r\nmail from:<a@example.com> size=10\r\n");
    expect(await c.codes(4)).toEqual(["220", "250", "552", "250"]);
  });

  test("answers 451 when processing fails", async () => {
    const { r } = start({
      onMessage: async () => {
        throw new Error("boom");
      },
    });
    const c = client(r.port);
    c.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nb\r\n.\r\n`);
    expect(await c.codes(6)).toEqual(["220", "250", "250", "250", "354", "451"]);
  });

  test("limits recipients", async () => {
    const { r } = start({ maxRecipients: 2, isLiveRecipient: () => true });
    const c = client(r.port);
    c.send("EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<a@example.jp>\r\nRCPT TO:<b@example.jp>\r\nRCPT TO:<c@example.jp>\r\n");
    const out: string[][] = [];
    for (let i = 0; i < 6; i++) out.push(await c.reply());
    expect(out[5]![0]).toStartWith("452 4.5.3");
  });

  test("limits connections", async () => {
    const { r } = start({ maxConnections: 1 });
    const a = client(r.port);
    expect(await a.codes(1)).toEqual(["220"]);
    const b = client(r.port);
    expect((await b.reply())[0]).toStartWith("421");
    await b.closed;
  });

  test("closes an idle connection with 421", async () => {
    const { r } = start({ idleTimeoutMs: 150 });
    const c = client(r.port);
    await c.reply();
    expect((await c.reply())[0]).toStartWith("421");
    await c.closed;
  });

  test("drops an over-long command line", async () => {
    const { r } = start();
    const c = client(r.port);
    await c.reply();
    c.send("X".repeat(3000));
    expect((await c.reply())[0]).toStartWith("500");
    c.send("YYYY\r\nNOOP\r\n");
    expect(await c.codes(1)).toEqual(["250"]);
  });

  test("bounds input queued while a message is processed", async () => {
    let release!: () => void;
    const gate = new Promise<void>((res) => (release = res));
    let calls = 0;
    const { r } = start({
      maxMessageBytes: 1024,
      onMessage: async () => {
        calls++;
        await gate;
      },
    });
    const c = client(r.port);
    c.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nb\r\n.\r\n`);
    expect(await c.codes(5)).toEqual(["220", "250", "250", "250", "354"]);
    const line = "NOOP " + "x".repeat(90) + "\r\n";
    c.send(line.repeat(1100));
    expect((await c.reply())[0]).toStartWith("421 4.7.0");
    await c.closed;
    release();
    await Bun.sleep(50);
    expect(calls).toBe(1);
  });

  test("starttlsSupported follows the Bun version", () => {
    expect(starttlsSupported("1.3.3")).toBe(false);
    expect(starttlsSupported("1.4.0")).toBe(true);
    expect(starttlsSupported("1.4.5")).toBe(true);
  });

  test("does not offer STARTTLS on an unsupported Bun version", async () => {
    const { r } = start({ tls: { cert: "x", key: "y" }, bunVersion: "1.3.3" });
    const c = client(r.port);
    await c.reply();
    c.send("EHLO x\r\n");
    expect((await c.reply()).join("\n")).not.toContain("STARTTLS");
    c.send("STARTTLS\r\n");
    expect((await c.reply())[0]).toStartWith("502");
  });

  test("requires EHLO before MAIL", async () => {
    const { r } = start();
    const c = client(r.port);
    c.send("MAIL FROM:<a@example.com>\r\nEHLO x\r\nMAIL FROM:<a@example.com>\r\n");
    expect(await c.codes(4)).toEqual(["220", "503", "250", "250"]);
  });

  test("reads a body written in many tiny writes", async () => {
    const { r, got } = start();
    const c = client(r.port);
    c.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\n`);
    await c.codes(5);
    const body = "line one\r\n..dotted\r\n" + "abc\r\n".repeat(300);
    const all = body + ".\r\n";
    for (let i = 0; i < all.length; i += 3) {
      c.send(all.slice(i, i + 3));
      if (i % 90 === 0) await Bun.sleep(0);
    }
    expect((await c.reply())[0]).toStartWith("250");
    expect(new TextDecoder().decode(got[0]!.raw)).toBe(body.replace("..dotted", ".dotted"));
  });

  test("finds a terminator split across writes after the size limit", async () => {
    const { r, got } = start({ maxMessageBytes: 1024 });
    const c = client(r.port);
    c.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\n`);
    await c.codes(5);
    c.send(("x".repeat(98) + "\r\n").repeat(20));
    await Bun.sleep(20);
    c.send("more\r\n");
    await Bun.sleep(20);
    c.send("\r\n.");
    await Bun.sleep(20);
    c.send("\r\n");
    expect((await c.reply())[0]).toStartWith("552 5.3.4");
    c.send(`MAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nsmall\r\n.\r\n`);
    expect(await c.codes(4)).toEqual(["250", "250", "354", "250"]);
    expect(got.length).toBe(1);
  });

  test("answers STARTTLS with 502 when TLS is not configured", async () => {
    const { r } = start();
    const c = client(r.port);
    c.send("EHLO x\r\nSTARTTLS\r\n");
    expect(await c.codes(3)).toEqual(["220", "250", "502"]);
  });

  describe("with TLS", () => {
    async function tlsMaterial() {
      const ca = await createTestCa({ cn: "mx.example.jp", keyUsage: 0x86 });
      // The test CA's key is a WebCrypto key; export it as PKCS#8 PEM.
      const der = Buffer.from(await crypto.subtle.exportKey("pkcs8", ca.key));
      const key = `-----BEGIN PRIVATE KEY-----\n${der.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
      createPrivateKey(key);
      return { cert: ca.pem, key };
    }

    async function starttls(port: number) {
      const c = client(port);
      await c.reply();
      c.send("EHLO x\r\nSTARTTLS\r\n");
      await c.reply();
      expect((await c.reply())[0]).toStartWith("220");
      c.s.removeAllListeners("data");
      return client(port, tls.connect({ socket: c.s, rejectUnauthorized: false }));
    }

    test.skipIf(!tlsOk)("a second connection after STARTTLS still gets a greeting", async () => {
      const { r, got } = start({ tls: await tlsMaterial(), maxConnections: 1 });
      const c2 = await starttls(r.port);
      c2.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nm\r\n.\r\nQUIT\r\n`);
      expect(await c2.codes(6)).toEqual(["250", "250", "250", "354", "250", "221"]);
      await c2.closed;
      await Bun.sleep(50);
      const d = client(r.port);
      expect(await d.codes(1)).toEqual(["220"]);
      d.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nn\r\n.\r\n`);
      expect(await d.codes(5)).toEqual(["250", "250", "250", "354", "250"]);
      expect(got.length).toBe(2);
    });

    test.skipIf(!tlsOk)("requires EHLO again after STARTTLS", async () => {
      const { r } = start({ tls: await tlsMaterial() });
      const c2 = await starttls(r.port);
      c2.send("MAIL FROM:<a@example.com>\r\nEHLO x\r\nMAIL FROM:<a@example.com>\r\n");
      expect(await c2.codes(3)).toEqual(["503", "250", "250"]);
    });

    test.skipIf(!tlsOk)("drops input queued behind a pending message when STARTTLS is accepted", async () => {
      let release!: () => void;
      const gate = new Promise<void>((res) => (release = res));
      const { r } = start({ tls: await tlsMaterial(), onMessage: () => gate });
      const c = client(r.port);
      c.send(`EHLO x\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nb\r\n.\r\n`);
      expect(await c.codes(5)).toEqual(["220", "250", "250", "250", "354"]);
      c.send("STARTTLS\r\n");
      await Bun.sleep(20);
      c.send("EHLO x\r\nMAIL FROM:<x@example.jp>\r\n");
      await Bun.sleep(20);
      release();
      expect((await c.reply())[0]).toStartWith("250 2.0.0");
      expect((await c.reply())[0]).toStartWith("220");
      c.s.removeAllListeners("data");
      const c2 = client(r.port, tls.connect({ socket: c.s, rejectUnauthorized: false }));
      // The injected EHLO and MAIL were dropped, so there is no mail transaction.
      c2.send(`RCPT TO:<${LIVE}>\r\n`);
      expect(await c2.codes(1)).toEqual(["503"]);
    });

    test.skipIf(!tlsOk)("upgrades with STARTTLS", async () => {
      const { r, got } = start({ tls: await tlsMaterial() });
      const c = client(r.port);
      c.send("EHLO x\r\n");
      const [, ehlo] = [await c.reply(), await c.reply()];
      expect(ehlo.join("\n")).toContain("STARTTLS");
      c.send("STARTTLS\r\n");
      expect((await c.reply())[0]).toStartWith("220");
      c.s.removeAllListeners("data");
      const t = tls.connect({ socket: c.s, rejectUnauthorized: false });
      const c2 = client(r.port, t);
      c2.send("EHLO x\r\n");
      expect((await c2.reply()).join("\n")).not.toContain("STARTTLS");
      c2.send(`MAIL FROM:<a@example.com>\r\nRCPT TO:<${LIVE}>\r\nDATA\r\nover tls\r\n.\r\n`);
      expect(await c2.codes(4)).toEqual(["250", "250", "354", "250"]);
      expect(got.length).toBe(1);
      c2.send("STARTTLS\r\n");
      expect((await c2.reply())[0]).toStartWith("503");
    });

    test.skipIf(!tlsOk)("ignores commands injected before the TLS handshake", async () => {
      const { r } = start({ tls: await tlsMaterial() });
      const c = client(r.port);
      await c.reply();
      c.send("STARTTLS\r\nMAIL FROM:<x@example.jp>\r\n");
      expect((await c.reply())[0]).toStartWith("220");
      c.s.removeAllListeners("data");
      const t = tls.connect({ socket: c.s, rejectUnauthorized: false });
      const c2 = client(r.port, t);
      c2.send(`RCPT TO:<${LIVE}>\r\n`);
      expect((await c2.reply())[0]).toStartWith("503");
    });
  });
});
