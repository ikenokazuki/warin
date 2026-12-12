import { dlopen, FFIType, ptr } from "bun:ffi";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";

let cachedLib: ReturnType<typeof loadNativeLib> | null = null;

function loadNativeLib() {
  const libPath = process.env["UDS_LIB_PATH"] ?? "/usr/local/lib/libuds_peercred.so";
  return dlopen(libPath, {
    uds_listen: { args: [FFIType.ptr, FFIType.u32], returns: FFIType.i32 },
    uds_accept_verified: {
      args: [
        FFIType.i32,
        FFIType.i32,
        FFIType.u32,
        FFIType.ptr,
        FFIType.ptr,
        FFIType.ptr,
        FFIType.i32,
      ],
      returns: FFIType.i32,
    },
    uds_connect: { args: [FFIType.ptr], returns: FFIType.i32 },
    uds_write_all: { args: [FFIType.i32, FFIType.ptr, FFIType.u32], returns: FFIType.i32 },
    uds_read_exact: { args: [FFIType.i32, FFIType.ptr, FFIType.u32], returns: FFIType.i32 },
    uds_close: { args: [FFIType.i32], returns: FFIType.i32 },
  });
}

function getLib() {
  if (!cachedLib) cachedLib = loadNativeLib();
  return cachedLib;
}

const EAGAIN_NEG = -11;
const EACCES_NEG = -13;

function cstr(s: string): Uint8Array {
  return Buffer.from(s + "\0", "utf8");
}

export function udsListen(path: string, mode = 0o660): number {
  const pathBuf = cstr(path);
  const fd = getLib().symbols.uds_listen(ptr(pathBuf), mode);
  if (fd < 0) throw new Error(`uds_listen failed: errno=${-fd}`);
  return fd;
}

export function udsAcceptVerified(
  listenFd: number,
  enforceUid: boolean,
  expectedUid: number,
  timeoutMs = 20
):
  | { status: "ok"; fd: number; uid: number; gid: number; pid: number }
  | { status: "timeout" }
  | { status: "rejected"; uid: number; gid: number; pid: number } {
  const uidBuf = new Uint32Array(1);
  const gidBuf = new Uint32Array(1);
  const pidBuf = new Int32Array(1);
  const rc = getLib().symbols.uds_accept_verified(
    listenFd,
    enforceUid ? 1 : 0,
    expectedUid,
    ptr(uidBuf),
    ptr(gidBuf),
    ptr(pidBuf),
    timeoutMs
  );
  if (rc === EAGAIN_NEG) return { status: "timeout" };
  if (rc === EACCES_NEG) {
    return { status: "rejected", uid: uidBuf[0]!, gid: gidBuf[0]!, pid: pidBuf[0]! };
  }
  if (rc < 0) {
    throw new Error(`uds_accept_verified failed: errno=${-rc}`);
  }
  return { status: "ok", fd: rc, uid: uidBuf[0]!, gid: gidBuf[0]!, pid: pidBuf[0]! };
}

export function udsConnect(path: string): number {
  const pathBuf = cstr(path);
  const fd = getLib().symbols.uds_connect(ptr(pathBuf));
  if (fd < 0) throw new Error(`uds_connect failed: errno=${-fd}`);
  return fd;
}

export function udsWriteFrame(fd: number, data: Uint8Array): void {
  if (data.length > APP_PROTOCOL_CONSTANTS.MAX_UDS_FRAME_BYTES) {
    throw new Error(`UDS frame exceeds limit: ${data.length}`);
  }
  const hdr = new Uint8Array(4);
  new DataView(hdr.buffer).setUint32(0, data.length, false);
  const rc1 = getLib().symbols.uds_write_all(fd, ptr(hdr), 4);
  if (rc1 < 0) throw new Error(`uds_write_all header failed: errno=${-rc1}`);
  if (data.length > 0) {
    const rc2 = getLib().symbols.uds_write_all(fd, ptr(data), data.length);
    if (rc2 < 0) throw new Error(`uds_write_all body failed: errno=${-rc2}`);
  }
}

export function udsReadFrame(fd: number): Uint8Array {
  const hdr = new Uint8Array(4);
  const rc1 = getLib().symbols.uds_read_exact(fd, ptr(hdr), 4);
  if (rc1 < 0) throw new Error(`uds_read_exact header failed: errno=${-rc1}`);
  const len = new DataView(hdr.buffer).getUint32(0, false);
  if (len > APP_PROTOCOL_CONSTANTS.MAX_UDS_FRAME_BYTES) {
    throw new Error(`Incoming UDS frame exceeds limit: ${len}`);
  }
  const body = new Uint8Array(len);
  if (len > 0) {
    const rc2 = getLib().symbols.uds_read_exact(fd, ptr(body), len);
    if (rc2 < 0) throw new Error(`uds_read_exact body failed: errno=${-rc2}`);
  }
  return body;
}

export function udsClose(fd: number): void {
  getLib().symbols.uds_close(fd);
}
