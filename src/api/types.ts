import type { Database } from "bun:sqlite";
import type { SessionRecord } from "../auth/sessions.ts";
import type { AppRuntimeConfig } from "../config/env.ts";
import type { BitcoinNetworkConfig } from "../evidence/bitcoin/network.ts";
import type { ChildLimits } from "../evidence/verify-child.ts";
import type { TsaOverrides } from "../evidence/tsa-settings.ts";
import type { DkimKeyResolver } from "../email/confirmation-mail.ts";
import type { MxResolver } from "../email/dns.ts";
import type { MailNotifier } from "../mail/notifier.ts";
import type { MailSenderFactory } from "../mail/sender.ts";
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
  /** Limits of the child process that verifies an uploaded package; tests make them small. Defaults to DEFAULT_VERIFY_CHILD_LIMITS. */
  verifyLimits?: ChildLimits;
  /** DNS lookups for confirmation mail, and the HTTPS entrance secret (absent: that entrance answers 404). */
  /** Decides who gets which mail; built once by the server (and the test fixture). Absent: the mail routes answer 409. */
  mailNotifier?: MailNotifier;
  mail: { resolveTxt: DkimKeyResolver; resolveMx: MxResolver; inboundSecret?: string; /** Builds the outgoing-mail sender; tests replace it. Defaults to createSmtpSender. */ createSender?: MailSenderFactory };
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
