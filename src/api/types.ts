import type { Database } from "bun:sqlite";
import type { SessionRecord } from "../auth/sessions.ts";
import type { AppRuntimeConfig } from "../config/env.ts";
import type { TimestampProvider } from "../evidence/tsa.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";

export interface ApiServices {
  config: AppRuntimeConfig;
  db: Database;
  blobStore: EncryptedBlobStore;
  dataMwk32: Uint8Array;
  tsaProvider?: TimestampProvider;
  tsaTrustedRootPem?: string;
  /** Initial-setup token issued at startup (issueSetupToken); without it, setup is refused. */
  setupToken?: string;
}

export interface HonoAppEnv {
  Bindings?: {
    peerIp?: string;
  };
  Variables: {
    requestId: string;
    session: SessionRecord | null;
    clientIp: string;
  };
}
