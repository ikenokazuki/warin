/** A classic-xref PDF whose object i + 1 is bodies[i], with extra trailer text. */
export function rawPdf(bodies: string[], trailerExtra = ""): Uint8Array {
  let s = "%PDF-1.7\n";
  const offsets = bodies.map((body, i) => {
    const at = s.length;
    s += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return at;
  });
  const xrefAt = s.length;
  s += `xref\n0 ${bodies.length + 1}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
  s += `trailer\n<< /Size ${bodies.length + 1} /Root 1 0 R${trailerExtra} >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(s, "latin1"));
}

/** Runs f and returns how long it took and what it threw, if anything. */
export async function timed(f: () => unknown): Promise<{ ms: number; error: unknown }> {
  const t = performance.now();
  let error: unknown = null;
  try {
    await f();
  } catch (err) {
    error = err;
  }
  return { ms: performance.now() - t, error };
}
