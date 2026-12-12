import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

interface PkgInfo {
  name: string;
  version: string;
  license: string;
  path: string;
}

const INCOMPATIBLE_PATTERNS = [
  /\bAGPL\b/i,
  /\bGPL\b(?!-2\.0\))/i,
  /\bGPL-[23]\.0\b/i,
  /\bSSPL\b/i,
  /\bBUSL\b/i,
  /\bCPAL\b/i,
  /\bEUPL\b/i,
];

function isDualCompatible(licenseStr: string): boolean {
  // e.g. "(BSD-3-Clause OR GPL-2.0)" or "MIT OR GPL-2.0"
  const upper = licenseStr.toUpperCase();
  if (upper.includes(" OR ")) {
    const parts = upper.split(/\s+OR\s+/);
    return parts.some((p) => {
      const cleaned = p.replace(/[()]/g, "").trim();
      return (
        cleaned.includes("MIT") ||
        cleaned.includes("BSD") ||
        cleaned.includes("APACHE") ||
        cleaned.includes("ISC") ||
        cleaned.includes("0BSD") ||
        cleaned.includes("UNLICENSE") ||
        cleaned.includes("CC0")
      );
    });
  }
  return false;
}

function scanNodeModules(dir: string, results: PkgInfo[]): void {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry === ".bin" || entry.startsWith(".")) continue;
    const fullPath = join(dir, entry);
    let st;
    try {
      st = statSync(fullPath);
    } catch {
      continue;
    }
    if (!st.isDirectory()) continue;

    if (entry.startsWith("@")) {
      scanNodeModules(fullPath, results);
      continue;
    }

    const pkgJsonPath = join(fullPath, "package.json");
    try {
      const raw = readFileSync(pkgJsonPath, "utf8");
      const pkg = JSON.parse(raw) as {
        name?: string;
        version?: string;
        license?: string | { type?: string };
        licenses?: Array<{ type?: string }>;
      };
      let license = "UNKNOWN";
      if (typeof pkg.license === "string") {
        license = pkg.license;
      } else if (pkg.license && typeof pkg.license === "object" && pkg.license.type) {
        license = pkg.license.type;
      } else if (Array.isArray(pkg.licenses) && pkg.licenses.length > 0) {
        license = pkg.licenses.map((l) => l.type ?? "UNKNOWN").join(" OR ");
      }
      results.push({
        name: pkg.name ?? entry,
        version: pkg.version ?? "0.0.0",
        license,
        path: fullPath,
      });
    } catch {
      // ignore directories without package.json
    }

    const nestedNodeModules = join(fullPath, "node_modules");
    scanNodeModules(nestedNodeModules, results);
  }
}

const results: PkgInfo[] = [];
scanNodeModules(join(process.cwd(), "node_modules"), results);

const byLicense = new Map<string, number>();
const warnings: PkgInfo[] = [];
const incompatible: PkgInfo[] = [];

for (const item of results) {
  byLicense.set(item.license, (byLicense.get(item.license) ?? 0) + 1);
  if (item.license === "UNKNOWN") {
    warnings.push(item);
    continue;
  }
  const hasBad = INCOMPATIBLE_PATTERNS.some((re) => re.test(item.license));
  if (hasBad && !isDualCompatible(item.license)) {
    incompatible.push(item);
  }
}

console.log(`Scanned ${results.length} installed packages.`);
console.log("License summary:");
for (const [lic, count] of [...byLicense.entries()].sort((a, b) => b[1] - a[1])) {
  console.log(`  ${lic}: ${count}`);
}

if (warnings.length > 0) {
  console.log("\nPackages with UNKNOWN license field:");
  for (const w of warnings) {
    console.log(`  - ${w.name}@${w.version} (${w.path})`);
  }
}

if (incompatible.length > 0) {
  console.error("\nINCOMPATIBLE licenses detected:");
  for (const inc of incompatible) {
    console.error(`  - ${inc.name}@${inc.version}: ${inc.license}`);
  }
  process.exit(1);
}

console.log("\nNo Apache-2.0 incompatible licenses found.");
