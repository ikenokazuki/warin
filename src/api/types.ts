import type { Database } from "bun:sqlite";
import type { SessionRecord } from "../auth/sessions.ts";
import type { AppRuntimeConfig } from "../config/env.ts";
import type { BitcoinNetworkConfig } from "../evidence/bitcoin/network.ts";
import type { TsaOverrides } from "../evidence/tsa-settings.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";

export interface ApiServices {
  config: AppRuntimeConfig;
  db: Database;
  blobStore: EncryptedBlobStore;
  dataMwk32: Uint8Array;
  /** Stand-ins for the configured TSA (tests); production resolves it from tsa_settings and the secret files. */
  tsa?: TsaOverrides;
  /** Initial-setup token issued at startup (issueSetupToken); without it, setup is refused. */
  setupToken?: string;
  /** Calendars and explorers for Bitcoin anchoring; tests point it at local stand-ins. Defaults to DEFAULT_BITCOIN_NETWORK. */
  bitcoinNetwork?: BitcoinNetworkConfig;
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
