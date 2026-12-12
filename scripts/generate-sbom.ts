import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

interface Component {
  type: "library";
  name: string;
  version: string;
  purl: string;
  licenses: Array<{ license: { id: string } }>;
}

function collectComponents(dir: string, map: Map<string, Component>): void {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry === ".bin" || entry.startsWith(".")) continue;
    const full = join(dir, entry);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (!st.isDirectory()) continue;

    if (entry.startsWith("@")) {
      collectComponents(full, map);
      continue;
    }

    try {
      const pkg = JSON.parse(readFileSync(join(full, "package.json"), "utf8")) as {
        name?: string;
        version?: string;
        license?: string | { type?: string };
      };
      const name = pkg.name ?? entry;
      const version = pkg.version ?? "0.0.0";
      const lic =
        typeof pkg.license === "string"
          ? pkg.license
          : pkg.license?.type ?? "NOASSERTION";
      const key = `${name}@${version}`;
      if (!map.has(key)) {
        map.set(key, {
          type: "library",
          name,
          version,
          purl: `pkg:npm/${name.replace("@", "%40")}@${version}`,
          licenses: [{ license: { id: lic } }],
        });
      }
    } catch {
      // skip dirs without package.json
    }

    collectComponents(join(full, "node_modules"), map);
  }
}

const map = new Map<string, Component>();
collectComponents(join(process.cwd(), "node_modules"), map);

const pkg = JSON.parse(readFileSync(join(process.cwd(), "package.json"), "utf8")) as {
  name?: string;
  version?: string;
  license?: string;
};

const components = [...map.values()].sort((a, b) => a.name.localeCompare(b.name));
const sbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    component: {
      type: "application",
      name: pkg.name ?? "warin",
      version: pkg.version ?? "0.1.0",
      licenses: [{ license: { id: pkg.license ?? "Apache-2.0" } }],
    },
  },
  components,
};

mkdirSync(join(process.cwd(), "docs"), { recursive: true });
writeFileSync(join(process.cwd(), "docs/sbom.cdx.json"), JSON.stringify(sbom, null, 2) + "\n");
console.log(`Generated docs/sbom.cdx.json with ${components.length} components.`);
