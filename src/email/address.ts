// DB-free: shared by the server and the offline verifier.

/**
 * Whether two addresses name the same mailbox: case aside, and for gmail.com only, dots in the local part aside
 * (Gmail delivers taro.yamada@ and taroyamada@ to one mailbox). googlemail.com, "+" tags and Workspace domains
 * compare exactly, since their owners decide what those mean.
 */
export function sameMailbox(a: string, b: string): boolean {
  return canonical(a) === canonical(b);
}

function canonical(address: string): string {
  const lower = address.toLowerCase();
  const at = lower.lastIndexOf("@");
  if (at < 0 || lower.slice(at + 1) !== "gmail.com") return lower;
  return `${lower.slice(0, at).replaceAll(".", "")}@gmail.com`;
}
