import { copyFileSync, cpSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildVerifyWorker } from "./build-verify-worker.ts";

const ROOT = process.cwd();
const OUT_DIR = join(ROOT, "dist/public");
const ASSETS_DIR = join(OUT_DIR, "assets");

rmSync(OUT_DIR, { recursive: true, force: true });
mkdirSync(ASSETS_DIR, { recursive: true });

const buildResult = await Bun.build({
  entrypoints: [join(ROOT, "web/src/main.tsx")],
  outdir: ASSETS_DIR,
  target: "browser",
  minify: true,
  sourcemap: "external",
  naming: "app.[ext]",
});

if (!buildResult.success) {
  console.error("Web build failed:", buildResult.logs);
  process.exit(1);
}

await buildVerifyWorker(ASSETS_DIR);

// Copy local CSS & local pdf.js worker (zero external CDN dependencies)
copyFileSync(join(ROOT, "web/src/styles/app.css"), join(ASSETS_DIR, "app.css"));
copyFileSync(join(ROOT, "web/src/favicon.svg"), join(ASSETS_DIR, "favicon.svg"));
copyFileSync(
  join(ROOT, "node_modules/pdfjs-dist/build/pdf.worker.min.mjs"),
  join(ASSETS_DIR, "pdf.worker.min.mjs")
);
const pdfjsAssetsDir = join(ASSETS_DIR, "pdfjs");
cpSync(join(ROOT, "node_modules/pdfjs-dist/cmaps"), join(pdfjsAssetsDir, "cmaps"), { recursive: true });
cpSync(
  join(ROOT, "node_modules/pdfjs-dist/standard_fonts"),
  join(pdfjsAssetsDir, "standard_fonts"),
  { recursive: true }
);
cpSync(join(ROOT, "node_modules/pdfjs-dist/wasm"), join(pdfjsAssetsDir, "wasm"), { recursive: true });

writeFileSync(
  join(OUT_DIR, "index.html"),
  `<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>自己所有型電子契約インフラ | Japanese Self-Hosted Contract</title>
  <link rel="icon" href="/assets/favicon.svg" type="image/svg+xml" />
  <link rel="stylesheet" href="/assets/app.css" />
</head>
<body>
  <div id="root"></div>
  <script type="module" src="/assets/app.js"></script>
</body>
</html>
`,
  "utf8"
);

console.log(`Built SPA cleanly into ${OUT_DIR}`);
