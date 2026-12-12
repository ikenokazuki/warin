import { createReadStream } from "node:fs";

/**
 * Monitors the launcher-inherited shutdown pipe FD (default FD 3 via LAUNCHER_SHUTDOWN_FD).
 * When the launcher closes its write end on shutdown, EOF fires and invokes onShutdown once.
 */
export function watchLauncherShutdownFd(onShutdown: () => void): (() => void) | null {
  const rawFd = process.env["LAUNCHER_SHUTDOWN_FD"];
  if (!rawFd) return null;
  const fd = Number(rawFd);
  if (!Number.isInteger(fd) || fd < 3) return null;

  let triggered = false;
  const triggerOnce = () => {
    if (triggered) return;
    triggered = true;
    onShutdown();
  };

  try {
    const stream = createReadStream("", { fd, autoClose: true });
    stream.on("end", triggerOnce);
    stream.on("close", triggerOnce);
    stream.on("error", triggerOnce);
    stream.resume();

    return () => {
      triggered = true;
      stream.off("end", triggerOnce);
      stream.off("close", triggerOnce);
      stream.off("error", triggerOnce);
      stream.destroy();
    };
  } catch {
    return null;
  }
}
