import { existsSync } from "node:fs";
import { udsConnect, udsWriteFrame, udsReadFrame, udsClose } from "./uds-ffi.ts";

const SOCKET_PATH = "/run/ipc/signer.sock";

for (let i = 0; i < 60; i++) {
  if (existsSync(SOCKET_PATH)) break;
  await Bun.sleep(50);
}

try {
  const fd = udsConnect(SOCKET_PATH);
  try {
    udsWriteFrame(fd, Buffer.from(JSON.stringify({ op: "health" }), "utf8"));
    const resp = udsReadFrame(fd);
    console.log("[intruder-unexpected-success]", Buffer.from(resp).toString("utf8"));
    process.exit(1);
  } catch (e) {
    console.log("[intruder-rejected-by-peercred]", String(e));
    process.exit(0);
  } finally {
    udsClose(fd);
  }
} catch (e) {
  console.log("[intruder-connect-blocked]", String(e));
  process.exit(1);
}
