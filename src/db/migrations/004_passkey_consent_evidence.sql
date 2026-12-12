-- Party contacts (email required at the API layer, chat optional) and raw passkey consent evidence

ALTER TABLE signer_identities ADD COLUMN chat_service TEXT;
ALTER TABLE signer_identities ADD COLUMN chat_id TEXT;
ALTER TABLE contracts ADD COLUMN sender_chat_service TEXT;
ALTER TABLE contracts ADD COLUMN sender_chat_id TEXT;
ALTER TABLE signature_intents ADD COLUMN stamps_config_canonical_json TEXT;
ALTER TABLE signature_intents ADD COLUMN webauthn_credential_id TEXT;
ALTER TABLE signature_intents ADD COLUMN webauthn_client_data_json BLOB;
ALTER TABLE signature_intents ADD COLUMN webauthn_authenticator_data BLOB;
ALTER TABLE signature_intents ADD COLUMN webauthn_signature BLOB;
ALTER TABLE signature_intents ADD COLUMN webauthn_user_handle TEXT;
CREATE INDEX IF NOT EXISTS idx_signer_identities_tenant_email ON signer_identities(tenant_id, email_normalized);
