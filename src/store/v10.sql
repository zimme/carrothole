-- Schema version 10: archive, permanent removal of archived terminal records,
-- and append-only ledger for revoked owner passkey credentials.
-- Revoked device keys remain permanently blocked in `revoked_keys`.
-- Revoked owner passkey IDs remain permanently blocked in `revoked_owner_credentials`.

ALTER TABLE enrollments ADD COLUMN archived_at INTEGER
    CHECK (archived_at IS NULL OR archived_at >= 0);

CREATE TRIGGER enrollments_archive_revoked_only
BEFORE UPDATE OF archived_at ON enrollments
WHEN NEW.archived_at IS NOT NULL AND NEW.status <> 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'only revoked enrollments may be archived');
END;

DROP TRIGGER enrollments_delete_pending_only;

CREATE TRIGGER enrollments_delete_pending_only BEFORE DELETE ON enrollments
WHEN NOT (
    OLD.status = 'pending'
    OR (
        OLD.status = 'revoked'
        AND OLD.archived_at IS NOT NULL
        AND EXISTS (SELECT 1 FROM revoked_keys WHERE public_key = OLD.public_key)
    )
)
BEGIN
    SELECT RAISE(ABORT, 'only pending or archived revoked enrollments may be deleted');
END;

ALTER TABLE grants ADD COLUMN archived_at INTEGER
    CHECK (archived_at IS NULL OR archived_at >= 0);

CREATE TRIGGER grants_archive_ended_only
BEFORE UPDATE OF archived_at ON grants
WHEN NEW.archived_at IS NOT NULL AND NEW.status = 'active'
BEGIN
    SELECT RAISE(ABORT, 'only ended grants may be archived');
END;

DROP TRIGGER grants_permanent;

CREATE TRIGGER grants_permanent BEFORE DELETE ON grants
WHEN NOT (
    OLD.status <> 'active'
    AND (
        OLD.archived_at IS NOT NULL
        OR EXISTS (
            SELECT 1 FROM enrollments e
            WHERE e.id = OLD.enrollment AND e.status = 'revoked' AND e.archived_at IS NOT NULL
        )
    )
)
BEGIN
    SELECT RAISE(ABORT, 'only archived ended grants may be deleted');
END;

ALTER TABLE route_requests ADD COLUMN archived_at INTEGER
    CHECK (archived_at IS NULL OR archived_at >= 0);

CREATE TRIGGER route_requests_archive_ended_only
BEFORE UPDATE OF archived_at ON route_requests
WHEN NEW.archived_at IS NOT NULL AND NEW.status IN ('awaiting', 'approved')
BEGIN
    SELECT RAISE(ABORT, 'only ended route requests may be archived');
END;

CREATE TABLE revoked_owner_credentials (
    id BLOB PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 1023)
) STRICT;

CREATE TRIGGER revoked_owner_credentials_immutable BEFORE UPDATE ON revoked_owner_credentials
BEGIN
    SELECT RAISE(ABORT, 'revoked credentials are append-only');
END;

CREATE TRIGGER revoked_owner_credentials_permanent BEFORE DELETE ON revoked_owner_credentials
BEGIN
    SELECT RAISE(ABORT, 'revoked credentials are append-only');
END;

INSERT OR IGNORE INTO revoked_owner_credentials (id)
SELECT id FROM owner_credentials WHERE status = 'revoked';

CREATE TRIGGER owner_credentials_record_revocation AFTER UPDATE OF status ON owner_credentials
WHEN NEW.status = 'revoked' AND OLD.status <> 'revoked'
BEGIN
    INSERT OR IGNORE INTO revoked_owner_credentials (id) VALUES (NEW.id);
END;

CREATE TRIGGER owner_credentials_revoked_blocked BEFORE INSERT ON owner_credentials
WHEN EXISTS (SELECT 1 FROM revoked_owner_credentials WHERE id = NEW.id)
BEGIN
    SELECT RAISE(ABORT, 'credential is revoked');
END;

ALTER TABLE owner_credentials ADD COLUMN archived_at INTEGER
    CHECK (archived_at IS NULL OR archived_at >= 0);

CREATE TRIGGER owner_credentials_archive_revoked_only
BEFORE UPDATE OF archived_at ON owner_credentials
WHEN NEW.archived_at IS NOT NULL AND NEW.status <> 'revoked'
BEGIN
    SELECT RAISE(ABORT, 'only revoked credentials may be archived');
END;

DROP TRIGGER owner_credentials_permanent;

CREATE TRIGGER owner_credentials_permanent BEFORE DELETE ON owner_credentials
WHEN NOT (
    OLD.status = 'revoked'
    AND OLD.archived_at IS NOT NULL
    AND EXISTS (SELECT 1 FROM revoked_owner_credentials WHERE id = OLD.id)
)
BEGIN
    SELECT RAISE(ABORT, 'only archived revoked credentials may be deleted');
END;
