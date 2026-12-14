import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { containerLogs, stopAndRemoveContainer } from "./container.ts";

// Keeps the app's log next to the traces (CI uploads test-results/ when a run fails).
export default async function globalTeardown(): Promise<void> {
  const dir = fileURLToPath(new URL("../test-results/", import.meta.url));
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}container.log`, containerLogs());
  stopAndRemoveContainer();
}
