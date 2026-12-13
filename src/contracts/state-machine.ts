export type ContractStatus =
  | "DRAFT"
  | "READY_FOR_SIGNATURE"
  | "SIGNER_REVIEWED"
  | "SIGNED"
  | "CANCELLED"
  | "SUPERSEDED";

export type SignerStatus =
  | "PENDING"
  | "INVITED"
  | "REVIEWED"
  | "SIGNED"
  | "DECLINED"
  | "REVOKED";

const CONTRACT_TRANSITIONS: Record<ContractStatus, readonly ContractStatus[]> = {
  DRAFT: ["READY_FOR_SIGNATURE", "CANCELLED"],
  READY_FOR_SIGNATURE: ["SIGNER_REVIEWED", "SIGNED", "CANCELLED"],
  SIGNER_REVIEWED: ["SIGNED", "READY_FOR_SIGNATURE", "CANCELLED"],
  SIGNED: ["SUPERSEDED"], // Signed contracts cannot be edited or deleted; only superseded by a new contract
  CANCELLED: [],
  SUPERSEDED: [],
};

const SIGNER_TRANSITIONS: Record<SignerStatus, readonly SignerStatus[]> = {
  PENDING: ["INVITED", "REVOKED"],
  INVITED: ["REVIEWED", "SIGNED", "DECLINED", "REVOKED"],
  REVIEWED: ["SIGNED", "DECLINED", "REVOKED"],
  SIGNED: [],
  DECLINED: [],
  REVOKED: [],
};

export function assertContractTransition(from: ContractStatus, to: ContractStatus): void {
  if (!CONTRACT_TRANSITIONS[from].includes(to)) {
    throw new Error(`INVALID_CONTRACT_TRANSITION: ${from} -> ${to}`);
  }
}

export function assertSignerTransition(from: SignerStatus, to: SignerStatus): void {
  if (!SIGNER_TRANSITIONS[from].includes(to)) {
    throw new Error(`INVALID_SIGNER_TRANSITION: ${from} -> ${to}`);
  }
}

export function assertDraftMutable(status: ContractStatus): void {
  if (status !== "DRAFT") {
    throw new Error(`CONTRACT_IMMUTABLE_IN_STATUS: ${status}`);
  }
}
