import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// The app under test runs in the image built from this repository, hardened like production.
export const CLI = process.env.E2E_CONTAINER_CLI ?? "docker";
export const IMAGE = process.env.E2E_IMAGE ?? "warin:e2e";
export const NAME = process.env.E2E_CONTAINER_NAME ?? "warin-e2e";
export const PORT = Number(process.env.E2E_PORT ?? 3093);
export const BASE_URL = `http://localhost:${PORT}`;
const VOLUME = `${NAME}-data`;
const KEY_DIR = join(tmpdir(), `${NAME}-key`);
const KEY_FILE = join(KEY_DIR, "data-mwk");
const BUN = "/usr/local/bin/bun";

function run(args: string[], allowFail = false): { status: number; stdout: string; stderr: string } {
  const r = spawnSync(CLI, args, { encoding: "utf8" });
  const out = { status: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
  if (!allowFail && out.status !== 0) {
    throw new Error(`${CLI} ${args[0]} failed (${out.status}): ${out.stderr.trim() || r.error?.message}`);
  }
  return out;
}

async function waitHealthy(timeoutMs = 30_000): Promise<void> {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    try {
      if ((await fetch(`http://127.0.0.1:${PORT}/api/v1/health`)).ok) return;
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`the app did not become healthy within ${timeoutMs} ms`);
}

export function stopAndRemoveContainer(): void {
  run(["rm", "-f", NAME], true);
  run(["volume", "rm", "-f", VOLUME], true);
  rmSync(KEY_DIR, { recursive: true, force: true });
}

export async function startContainer(): Promise<void> {
  stopAndRemoveContainer();
  run(["volume", "create", VOLUME]);
  // The image has no /data: let the app's UID own the fresh volume.
  run(["run", "--rm", "--user", "0:0", "-v", `${VOLUME}:/data`, "--entrypoint", BUN, IMAGE,
    "-e", 'require("node:fs").chownSync("/data", 10001, 10001)']);
  mkdirSync(KEY_DIR, { recursive: true, mode: 0o700 });
  writeFileSync(KEY_FILE, randomBytes(32).toString("hex"), { mode: 0o444 });
  run([
    "run", "-d", "--name", NAME,
    "-p", `127.0.0.1:${PORT}:3000`,
    "--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges",
    "--pids-limit=128", "--memory=512m",
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
    // No name resolution: nothing in the run may reach a calendar, an explorer or a TSA.
    "--dns", "127.0.0.1",
    "-v", `${VOLUME}:/data`,
    "-v", `${KEY_FILE}:/run/secrets/data-mwk:ro`,
    "-e", `EXPECTED_ORIGIN=${BASE_URL}`,
    "-e", "RP_ID=localhost",
    IMAGE,
  ]);
  await waitHealthy();
}

export function containerLogs(): string {
  const r = run(["logs", NAME], true);
  return r.stdout + r.stderr;
}

/** Stops the app (SIGTERM closes the DB), runs one SQL statement on its DB with the image's bun, and starts it again. */
export async function runSqlWhileStopped(sql: string, params: unknown[]): Promise<number> {
  run(["stop", NAME]);
  const r = run([
    "run", "--rm", "--user", "10001:10001", "-v", `${VOLUME}:/data`, "--entrypoint", BUN, IMAGE,
    "-e",
    'const { Database } = require("bun:sqlite"); const db = new Database(process.argv[1]); const r = db.query(process.argv[2]).run(...JSON.parse(process.argv[3])); console.log(r.changes); db.close();',
    "/data/db/app.sqlite", sql, JSON.stringify(params),
  ]);
  run(["start", NAME]);
  await waitHealthy();
  return Number(r.stdout.trim().split("\n").pop());
}

/** Runs a script with bun inside the running app container. */
export function execInApp(script: string): { status: number; stdout: string; stderr: string } {
  return run(["exec", NAME, BUN, "-e", script], true);
}
