// Plain-text SMTP receiver on 127.0.0.1 for tests. Never offers STARTTLS; keeps each DATA body (dot-unstuffed).
export function startCaptureSmtp(opts: { rcptReply?: string } = {}): { port: number; messages: Uint8Array[]; stop(): void } {
  const messages: Uint8Array[] = [];
  type St = { buf: string; data: boolean };
  const server = Bun.listen<St>({
    hostname: "127.0.0.1",
    port: 0,
    socket: {
      open(s) {
        s.data = { buf: "", data: false };
        s.write("220 capture ESMTP\r\n");
      },
      data(s, chunk) {
        const st = s.data;
        st.buf += Buffer.from(chunk).toString("latin1");
        for (;;) {
          if (st.data) {
            const end = st.buf.indexOf("\r\n.\r\n");
            if (end < 0) return;
            messages.push(new Uint8Array(Buffer.from(st.buf.slice(0, end + 2).replace(/^\.\./gm, "."), "latin1")));
            st.buf = st.buf.slice(end + 5);
            st.data = false;
            s.write("250 2.0.0 queued as capture-1\r\n");
            continue;
          }
          const i = st.buf.indexOf("\r\n");
          if (i < 0) return;
          const cmd = st.buf.slice(0, i).slice(0, 4).toUpperCase();
          st.buf = st.buf.slice(i + 2);
          if (cmd === "EHLO") s.write("250-capture\r\n250 8BITMIME\r\n");
          else if (cmd === "RCPT") s.write((opts.rcptReply ?? "250 ok") + "\r\n");
          else if (cmd === "DATA") {
            st.data = true;
            s.write("354 go\r\n");
          } else if (cmd === "QUIT") {
            s.write("221 bye\r\n");
            s.end();
          } else s.write("250 ok\r\n");
        }
      },
    },
  });
  return { port: server.port, messages, stop: () => server.stop(true) };
}
