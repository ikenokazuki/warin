-- The renewal job writes final-PDF versions >= 1: one document timestamp per version.
CREATE UNIQUE INDEX pdf_timestamps_version ON pdf_timestamps (contract_id, document_version, version_no);
