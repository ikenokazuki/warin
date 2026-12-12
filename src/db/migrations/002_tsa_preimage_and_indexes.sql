ALTER TABLE timestamp_receipts ADD COLUMN commitment_preimage_blob BLOB;

CREATE UNIQUE INDEX IF NOT EXISTS idx_pdf_signatures_contract_ver_rev
  ON pdf_signatures(contract_id, document_version, pdf_revision);
