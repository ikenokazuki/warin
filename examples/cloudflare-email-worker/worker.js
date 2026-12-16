// Cloudflare Email Worker: forwards each received mail to Warin's HTTPS entrance (POST /inbound/mail).
// Set the secret with `wrangler secret put WARIN_INBOUND_SECRET` (the same value as Warin's mail-inbound-secret file).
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
      message.setReject("Temporary failure");
      return;
    }
    if (res.status === 404) message.setReject("Unknown address");
    else if (!res.ok) message.setReject("Temporary failure");
  },
};
