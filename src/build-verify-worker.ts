import { join } from "node:path";

const VERIFY_DIR = join(import.meta.dir, "../web/src/verify");

/** Bundles the verifier for the verify page: `verify-worker.js` in outDir, loaded only when a package is verified. */
export async function buildVerifyWorker(outDir: string): Promise<void> {
  await Bun.build({
    entrypoints: [join(VERIFY_DIR, "worker.ts")],
    outdir: outDir,
    target: "browser",
    minify: true,
    naming: "verify-worker.[ext]",
    plugins: [
      {
        name: "node-builtins",
        setup(build) {
          build.onResolve({ filter: /^(node:)?(crypto|fs|path|util)$/ }, () => ({ path: join(VERIFY_DIR, "node-builtins.ts") }));
        },
      },
    ],
  });
}
