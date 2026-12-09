// Additive migration for existing SQLite-backed objects. Keep v1 immutable.
export const schemaV2 = `
ALTER TABLE audit_events ADD COLUMN metadata TEXT;
ALTER TABLE audit_events ADD COLUMN bucket_key TEXT;
CREATE UNIQUE INDEX audit_empty_bucket ON audit_events(device_id, bucket_key);
CREATE TABLE ack_audit_context(message_id TEXT, device_id TEXT, channel_id TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(message_id,device_id));
CREATE INDEX ack_audit_context_expiry ON ack_audit_context(expires_at);
INSERT INTO migrations(version) VALUES(2);
`;
