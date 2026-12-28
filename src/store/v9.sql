-- Schema version 9: optional human-readable passkey labels and authenticator AAGUIDs.
ALTER TABLE owner_credentials ADD COLUMN label TEXT CHECK (label IS NULL OR length(label) BETWEEN 1 AND 64);
ALTER TABLE owner_credentials ADD COLUMN aaguid BLOB CHECK (aaguid IS NULL OR length(aaguid) = 16);
