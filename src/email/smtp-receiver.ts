import type { Socket, SocketHandler } from "bun";

export interface SmtpReceiverOptions {
  hostname: string;
  port: number;
  serverName: string;
  tls?: { cert: string; key: string };
  maxMessageBytes: number;
  isLiveRecipient(address: string): boolean;
  onMessage(envelopeTo: string[], raw: Uint8Array): Promise<void>;
  idleTimeoutMs?: number;
  maxConnections?: number;
  maxRecipients?: number;
  /** Overrides Bun.version (tests only): decides whether STARTTLS is offered. */
  bunVersion?: string;
}

/** Server-side upgradeTLS leaves the listener dead after one use on Bun before 1.4.0 (measured on 1.3.3). */
export function starttlsSupported(version: string): boolean {
  return Bun.semver.satisfies(version, ">=1.4.0");
}

export interface SmtpReceiver {
  port: number;
  stop(): void;
}

const MAX_LINE = 1000;
const QUEUE_SLACK = 64 * 1024;
const END_OF_DATA = Buffer.from("\r\n.\r\n");

interface Session {
  sock: Socket<unknown>;
  tlsUp: boolean;
  buf: Buffer;
  /** Skipping the rest of an over-long command line. */
  discarding: boolean;
  from: boolean;
  to: string[];
  /** Seen EHLO/HELO since the connection (or the TLS upgrade) began. */
  greeted: boolean;
  /**
   * DATA state. `tail` is the last (up to) 4 bytes already seen, started as a virtual CRLF so a bare ".\r\n" first line
   * also matches; only the tail plus each new chunk is searched. `over` means the limit was passed (chunks are no longer kept).
   */
  data: { chunks: Buffer[]; len: number; tail: Buffer } | null;
  over: boolean;
  chain: Promise<void>;
  /** Bytes received but not yet processed (waiting behind a pending onMessage). */
  queued: number;
  timer: ReturnType<typeof setTimeout> | undefined;
  counted: boolean;
  closed: boolean;
}

/** A receive-only SMTP server: no AUTH, no relay. Recipients are accepted only when isLiveRecipient says so. */
export function startSmtpReceiver(opts: SmtpReceiverOptions): SmtpReceiver {
  const idleMs = opts.idleTimeoutMs ?? 120_000;
  const maxConns = opts.maxConnections ?? 50;
  const maxRcpt = opts.maxRecipients ?? 5;
  const tlsOn = opts.tls !== undefined && starttlsSupported(opts.bunVersion ?? Bun.version);
  let connections = 0;

  const reply = (s: Session, text: string) => {
    if (!s.closed) s.sock.write(`${text}\r\n`);
  };
  const reset = (s: Session) => {
    s.from = false;
    s.to = [];
    s.data = null;
    s.over = false;
  };
  const arm = (s: Session) => {
    clearTimeout(s.timer);
    s.timer = setTimeout(() => {
      reply(s, "421 4.4.2 timeout, closing");
      s.sock.end();
    }, idleMs);
  };

  async function command(s: Session, line: string): Promise<void> {
    const verb = line.trimStart().split(/[ \t]/, 1)[0]!.toUpperCase();
    const rest = line.trimStart().slice(verb.length).trim();
    switch (verb) {
      case "EHLO":
      case "HELO": {
        reset(s);
        s.greeted = true;
        if (verb === "HELO") return reply(s, `250 ${opts.serverName}`);
        const lines = [opts.serverName, `SIZE ${opts.maxMessageBytes}`, "8BITMIME", "PIPELINING"];
        if (tlsOn && !s.tlsUp) lines.push("STARTTLS");
        return reply(s, lines.map((l, i) => `250${i === lines.length - 1 ? " " : "-"}${l}`).join("\r\n"));
      }
      case "STARTTLS": {
        if (!tlsOn || !opts.tls) return reply(s, "502 5.5.1 STARTTLS not available");
        if (s.tlsUp) return reply(s, "503 5.5.1 TLS already active");
        // Bytes buffered after this line were sent in plaintext; they must never run (CVE-2011-0411 class).
        s.buf = Buffer.alloc(0);
        reset(s);
        s.greeted = false;
        reply(s, "220 2.0.0 ready to start TLS");
        const [, tlsSock] = s.sock.upgradeTLS({ tls: { cert: opts.tls.cert, key: opts.tls.key }, socket: handlers(s) });
        s.sock = tlsSock;
        s.tlsUp = true;
        return;
      }
      case "AUTH":
        return reply(s, "502 5.5.1 AUTH not supported");
      case "MAIL": {
        const m = /^FROM:\s*<([^<>]*)>((?:\s+\S+)*)\s*$/i.exec(rest);
        if (!m) return reply(s, "501 5.5.4 syntax: MAIL FROM:<address>");
        if (!s.greeted) return reply(s, "503 5.5.1 send EHLO first");
        if (s.from) return reply(s, "503 5.5.1 nested MAIL command");
        const size = /\sSIZE=(\d+)/i.exec(m[2]!);
        if (size && Number(size[1]) > opts.maxMessageBytes) return reply(s, "552 5.3.4 message size exceeds the limit");
        s.from = true;
        return reply(s, "250 2.1.0 ok");
      }
      case "RCPT": {
        const m = /^TO:\s*<([^<>]*)>((?:\s+\S+)*)\s*$/i.exec(rest);
        if (!m) return reply(s, "501 5.5.4 syntax: RCPT TO:<address>");
        if (!s.from) return reply(s, "503 5.5.1 need MAIL first");
        if (!opts.isLiveRecipient(m[1]!)) return reply(s, "550 5.1.1 no such recipient here");
        if (s.to.length >= maxRcpt) return reply(s, "452 4.5.3 too many recipients");
        s.to.push(m[1]!);
        return reply(s, "250 2.1.5 ok");
      }
      case "DATA":
        if (!s.from || s.to.length === 0) return reply(s, "503 5.5.1 need MAIL and RCPT first");
        s.data = { chunks: [], len: 0, tail: Buffer.from("\r\n") };
        s.over = false;
        return reply(s, "354 end data with <CR><LF>.<CR><LF>");
      case "RSET":
        reset(s);
        return reply(s, "250 2.0.0 ok");
      case "NOOP":
        return reply(s, "250 2.0.0 ok");
      case "QUIT":
        reply(s, "221 2.0.0 bye");
        s.sock.end();
        return;
      default:
        return reply(s, "502 5.5.1 command not implemented");
    }
  }

  async function finishData(s: Session, body: Buffer): Promise<void> {
    const to = s.to;
    const tooBig = s.over || body.length > opts.maxMessageBytes;
    reset(s);
    if (tooBig) return reply(s, "552 5.3.4 message size exceeds the limit");
    try {
      await opts.onMessage(to, new Uint8Array(body));
      reply(s, "250 2.0.0 queued");
    } catch (err) {
      console.error("smtp receiver: onMessage failed:", err);
      reply(s, "451 4.3.0 processing failed, try again later");
    }
  }

  async function feed(s: Session, chunk: Buffer): Promise<void> {
    s.buf = s.buf.length ? Buffer.concat([s.buf, chunk]) : chunk;
    for (;;) {
      if (s.closed) return;
      if (s.data) {
        const d = s.data;
        const chunkIn = s.buf;
        s.buf = Buffer.alloc(0);
        const seen = Buffer.concat([d.tail, chunkIn]);
        const at = seen.indexOf(END_OF_DATA);
        if (at < 0) {
          d.tail = Buffer.from(seen.subarray(-4));
          d.len += chunkIn.length;
          // Past the limit keep nothing but the tail, which still finds a terminator split across writes.
          if (d.len > opts.maxMessageBytes) {
            s.over = true;
            d.chunks = [];
          } else d.chunks.push(chunkIn);
          return;
        }
        const used = at + END_OF_DATA.length - d.tail.length; // bytes of chunkIn up to and including the terminator
        d.chunks.push(chunkIn.subarray(0, used));
        // Drop the final ".\r\n"; undo dot-stuffing (the body starts at a line start).
        const full = Buffer.concat(d.chunks);
        const text = full.subarray(0, full.length - 3).toString("latin1").replace(/(^|\r\n)\.\./g, "$1.");
        s.buf = Buffer.from(chunkIn.subarray(used));
        s.data = null;
        await finishData(s, Buffer.from(text, "latin1"));
        if (!s.buf.length) return;
        continue;
      }
      const nl = s.buf.indexOf(10);
      if (nl < 0) {
        if (s.buf.length > MAX_LINE) {
          s.buf = Buffer.alloc(0);
          if (!s.discarding) reply(s, "500 5.5.2 line too long");
          s.discarding = true;
        }
        return;
      }
      const line = s.buf.subarray(0, nl);
      s.buf = Buffer.from(s.buf.subarray(nl + 1));
      if (s.discarding) {
        s.discarding = false;
        continue;
      }
      if (line.length > MAX_LINE) {
        reply(s, "500 5.5.2 line too long");
        continue;
      }
      const wasTls = s.tlsUp;
      await command(s, line.toString("latin1").replace(/\r$/, ""));
      if (!wasTls && s.tlsUp) return; // the buffer was dropped by STARTTLS
      if (!s.buf.length) return;
    }
  }

  function handlers(s: Session): SocketHandler<unknown> {
    return {
      open() {},
      data(sock, chunk) {
        if (sock !== s.sock) return; // ciphertext on the pre-upgrade socket
        arm(s);
        s.queued += chunk.length;
        if (s.queued > opts.maxMessageBytes + QUEUE_SLACK) {
          // Skip any reply still owed for the pending message; the connection is going away.
          reply(s, "421 4.7.0 too much pipelined input, closing");
          s.closed = true;
          sock.end();
          return;
        }
        s.chain = s.chain
          // A chunk queued before STARTTLS was accepted belongs to the plaintext phase: drop it.
          .then(() => (sock === s.sock ? feed(s, chunk) : undefined))
          .catch((err) => {
            console.error("smtp receiver: session error:", err);
            sock.end();
          })
          .finally(() => (s.queued -= chunk.length));
      },
      close(sock) {
        if (sock !== s.sock && s.tlsUp) return; // the pre-upgrade socket: the TLS socket's close ends the session
        s.closed = true;
        clearTimeout(s.timer);
        if (s.counted) connections--;
        s.counted = false;
      },
      handshake(_sock, ok, err) {
        if (!ok) console.error("smtp receiver: TLS handshake failed:", err);
      },
      error(_sock, err) {
        console.error("smtp receiver: socket error:", err);
      },
    };
  }

  const server = Bun.listen<unknown>({
    hostname: opts.hostname,
    port: opts.port,
    socket: {
      open(sock) {
        const s: Session = {
          sock, tlsUp: false, buf: Buffer.alloc(0), discarding: false, from: false, greeted: false, to: [], data: null, over: false,
          chain: Promise.resolve(), queued: 0, timer: undefined, counted: false, closed: false,
        };
        const h = handlers(s);
        // Bun gives each listener one handler set; route this socket's events to its own session.
        sessions.set(sock, { s, h });
        if (connections >= maxConns) {
          sock.write("421 4.3.2 too many connections\r\n");
          sock.end();
          return;
        }
        connections++;
        s.counted = true;
        arm(s);
        reply(s, `220 ${opts.serverName} ESMTP`);
      },
      data(sock, chunk) {
        const e = sessions.get(sock);
        if (e && e.s.counted) e.h.data!(sock, chunk);
      },
      close(sock) {
        const e = sessions.get(sock);
        if (!e) return;
        sessions.delete(sock);
        e.h.close!(sock);
      },
      error(_sock, err) {
        console.error("smtp receiver: socket error:", err);
      },
    },
  });
  const sessions = new Map<Socket<unknown>, { s: Session; h: SocketHandler<unknown> }>();

  return { port: server.port, stop: () => server.stop(true) };
}
