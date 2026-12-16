import { deserialize, serialize } from "bun:jsc";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { buildFatalReport, CLI_POINTER, verifyEvidencePackageOffline, type EvidenceVerificationReport } from "./verifier.ts";

/**
 * Uploaded packages are verified in a fresh child process per request: what parsing a crafted package costs (pdf-lib
 * reading a frozen PDF has no bound, and keeps every name and ref it reads in global pools) ends with the child.
 */
export interface ChildLimits {
  /** Peak RSS of the child, polled every VERIFY_CHILD_POLL_MS; over it, the child is killed. */
  memoryBytes: number;
  /** Wall time from spawn; over it, the child is killed. */
  timeMs: number;
}

/** 1.6 times the largest genuine package's peak in the child (390 MiB); with the server's own peak (250 MiB), under 1 GiB. */
export const VERIFY_CHILD_MEMORY_BYTES = 640 * 1024 * 1024;
/** About twelve times the slowest genuine package (4.8 s for the whole request), for slower machines. */
export const VERIFY_CHILD_TIME_MS = 60_000;
/** A flate bomb grew the child by up to 37 MiB in 25 ms; past the limit it got 9 to 20 MiB before the kill. */
export const VERIFY_CHILD_POLL_MS = 25;
export const DEFAULT_VERIFY_CHILD_LIMITS: ChildLimits = { memoryBytes: VERIFY_CHILD_MEMORY_BYTES, timeMs: VERIFY_CHILD_TIME_MS };

// shortcut: without /proc (macOS development), only the time limit applies; the server runs on Linux.
const HAS_PROC = existsSync("/proc/self/status");

function rssBytes(pid: number): number {
  const kb = /^VmRSS:\s+(\d+) kB$/m.exec(readFileSync(`/proc/${pid}/status`, "utf8"));
  if (!kb) throw new Error("no VmRSS");
  return Number(kb[1]) * 1024;
}

/**
 * Runs `entry` in a fresh bun with no environment, `input` on its stdin. Resolves with what it wrote to stdout, or null
 * when it ended any other way than exit code 0 with a complete answer (killed for a limit, a signal, the OOM killer).
 */
export async function runInChild(entry: string, input: unknown, limits: ChildLimits): Promise<unknown> {
  const proc = Bun.spawn([process.execPath, "--no-env-file", entry], {
    // Not the server's environment: it names the data master key and the TSA secret files.
    env: {},
    stdin: serialize(input, { binaryType: "nodebuffer" }),
    stdout: "pipe",
    // Nothing from the package reaches the server's log.
    stderr: "ignore",
  });
  const kill = () => proc.kill("SIGKILL");
  const timer = setTimeout(kill, limits.timeMs);
  const poll = HAS_PROC
    ? setInterval(() => {
        let rss: number;
        try {
          rss = rssBytes(proc.pid);
        } catch {
          rss = Infinity; // fail closed: an RSS that cannot be read kills the child (after its exit, the kill does nothing)
        }
        if (rss > limits.memoryBytes) kill();
      }, VERIFY_CHILD_POLL_MS)
    : undefined;
  try {
    const out = await new Response(proc.stdout).arrayBuffer();
    await proc.exited;
    if (proc.exitCode !== 0 || proc.signalCode !== null) return null;
    return deserialize(out);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    clearInterval(poll);
  }
}

type ChildAnswer = { report: EvidenceVerificationReport } | { error: string };

/**
 * verifyEvidencePackageOffline in a child process under `limits`. Over a limit, or any other abnormal end, is unchecked
 * (indeterminate, VERIFY_RESOURCE_LIMIT); an error the verifier throws is thrown here, as in process.
 */
export async function verifyPackageInChild(
  args: Parameters<typeof verifyEvidencePackageOffline>,
  limits: ChildLimits = DEFAULT_VERIFY_CHILD_LIMITS
): Promise<EvidenceVerificationReport> {
  const answer = (await runInChild(import.meta.path, args, limits)) as ChildAnswer | null;
  if (!answer) {
    const reason = `VERIFY_RESOURCE_LIMIT: verifying this package needs more memory or time than this server gives one verification; ${CLI_POINTER}`;
    return buildFatalReport(new Date().toISOString(), reason, "indeterminate");
  }
  if ("error" in answer) throw new Error(answer.error);
  return answer.report;
}

if (import.meta.main) {
  try {
    writeFileSync("/proc/self/oom_score_adj", "1000"); // the cgroup OOM killer's first choice, should a poll come too late
  } catch {
    // Not Linux, or not allowed: the polls still apply.
  }
  const args = deserialize(await Bun.stdin.arrayBuffer()) as Parameters<typeof verifyEvidencePackageOffline>;
  let answer: ChildAnswer;
  try {
    answer = { report: await verifyEvidencePackageOffline(...args) };
  } catch (err) {
    // Out of memory is a limit, not the verifier's error: exit without an answer.
    if (err instanceof RangeError && /out of memory/i.test(err.message)) process.exit(1);
    answer = { error: err instanceof Error ? err.message : String(err) };
  }
  await Bun.write(Bun.stdout, serialize(answer, { binaryType: "nodebuffer" }));
}
