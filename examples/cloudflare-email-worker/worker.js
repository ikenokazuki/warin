// Cloudflare Email Worker: forwards each received mail to Warin's HTTPS entrance (POST /inbound/mail).
// Set the secret with `wrangler secret put WARIN_INBOUND_SECRET` (the same value as Warin's mail-inbound-secret file).
// setReject() answers the sender with a permanent error (no retry); throwing makes Email Routing answer a
// temporary error so the sender retries. Only final answers from Warin use setReject().
export default {
  async email(message, env) {
    let res;
    try {
      res = await fetch(env.WARIN_INBOUND_URL, {
        method: "POST",
        headers: {
          authorization: `Bearer ${env.WARIN_INBOUND_SECRET}`,
          "content-type": "message/rfc822",
          "x-envelope-to": message.to,
        },
        body: message.raw,
      });
    } catch {
      throw new Error("Warin is unreachable");
    }
    if (res.status === 404) message.setReject("Unknown address");
    else if (res.status === 413) message.setReject("Message too large");
    else if (!res.ok) throw new Error(`Warin answered ${res.status}`);
  },
};
