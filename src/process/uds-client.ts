import { udsClose, udsConnect, udsReadFrame, udsWriteFrame } from "./uds-ffi.ts";
import type { UdsRequest, UdsResponse } from "./uds-protocol.ts";

export interface SignerClient {
  send(request: UdsRequest): Promise<UdsResponse>;
}

/**
 * Production Application Process UDS client.
 * Communicates with the UID-isolated Signer Worker over Unix Domain Socket only.
 */
export class UdsSignerClient implements SignerClient {
  private readonly socketPath: string;

  constructor(socketPath: string) {
    this.socketPath = socketPath;
  }

  public async send(request: UdsRequest): Promise<UdsResponse> {
    const fd = udsConnect(this.socketPath);
    try {
      const encoded = Buffer.from(JSON.stringify(request), "utf8");
      udsWriteFrame(fd, encoded);
      const respBytes = udsReadFrame(fd);
      return JSON.parse(Buffer.from(respBytes).toString("utf8")) as UdsResponse;
    } finally {
      udsClose(fd);
    }
  }
}
