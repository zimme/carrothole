-- Schema version 11: allow opt-in persistent zone-wide HTTP grants (`dynamic_http = 1`)
-- while keeping automatic consent, loopback-only (private_network = 0), immutability,
-- single active dynamic grant per enrollment, and archive/delete triggers intact.
-- Foreign keys are disabled around this rebuild by Store::open and verified with
-- PRAGMA foreign_key_check before committing user_version = 11.

CREATE TABLE grants_v11 (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    enrollment BLOB NOT NULL REFERENCES enrollments (id),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    status TEXT NOT NULL CHECK (status IN ('active', 'expired', 'revoked')),
    protocol TEXT NOT NULL CHECK (protocol IN ('http', 'tcp', 'udp')),
    hostname TEXT CHECK (hostname IS NULL OR length(hostname) BETWEEN 3 AND 253),
    port_low INTEGER CHECK (port_low IS NULL OR port_low BETWEEN 1 AND 65535),
    port_high INTEGER CHECK (port_high IS NULL OR port_high BETWEEN 1 AND 65535),
    consent TEXT NOT NULL CHECK (consent IN ('automatic', 'confirm')),
    private_network INTEGER NOT NULL CHECK (private_network IN (0, 1)),
    persistent INTEGER NOT NULL CHECK (persistent IN (0, 1)),
    max_lifetime INTEGER NOT NULL CHECK (max_lifetime BETWEEN 1 AND 2592000),
    quota INTEGER NOT NULL CHECK (quota BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL CHECK (created_at >= 0),
    expires_at INTEGER NOT NULL,
    ended_revision INTEGER,
    dynamic_http INTEGER NOT NULL DEFAULT 0
        CHECK (dynamic_http IN (0, 1)
            AND (dynamic_http = 0 OR (protocol = 'http' AND consent = 'automatic'
                 AND private_network = 0))),
    archived_at INTEGER CHECK (archived_at IS NULL OR archived_at >= 0),
    CHECK (expires_at > created_at),
    CHECK ((protocol = 'http') = (hostname IS NOT NULL)),
    CHECK ((protocol = 'http') = (port_low IS NULL)),
    CHECK ((port_low IS NULL) = (port_high IS NULL)),
    CHECK (port_low IS NULL OR port_low <= port_high),
    CHECK ((status = 'active') = (ended_revision IS NULL))
) STRICT;

INSERT INTO grants_v11 (
    id, enrollment, revision, status, protocol, hostname, port_low, port_high,
    consent, private_network, persistent, max_lifetime, quota, created_at,
    expires_at, ended_revision, dynamic_http, archived_at
)
SELECT
    id, enrollment, revision, status, protocol, hostname, port_low, port_high,
    consent, private_network, persistent, max_lifetime, quota, created_at,
    expires_at, ended_revision, dynamic_http, archived_at
FROM grants;

DROP TRIGGER route_requests_require_active_grant;
DROP TRIGGER route_requests_approval_requires_active_grant;
DROP TRIGGER enrollments_revoke_policy;
DROP TRIGGER route_reservations_transfer_checked;

DROP TABLE grants;
ALTER TABLE grants_v11 RENAME TO grants;

CREATE INDEX grants_enrollment ON grants (enrollment, status);
CREATE INDEX grants_active ON grants (protocol, status);
CREATE UNIQUE INDEX grants_one_active_dynamic_http_per_enrollment ON grants (enrollment)
WHERE dynamic_http = 1 AND status = 'active';

CREATE TRIGGER grants_require_active_enrollment BEFORE INSERT ON grants
WHEN NEW.status <> 'active' OR NOT EXISTS (
    SELECT 1 FROM enrollments WHERE id = NEW.enrollment AND status = 'active'
)
BEGIN
    SELECT RAISE(ABORT, 'grants require an active enrollment');
END;

CREATE TRIGGER grants_per_enrollment_limit BEFORE INSERT ON grants
WHEN (SELECT count(*) FROM grants WHERE enrollment = NEW.enrollment AND status = 'active') >= 64
BEGIN
    SELECT RAISE(ABORT, 'grant limit reached');
END;

CREATE TRIGGER grants_no_overlap BEFORE INSERT ON grants
WHEN NEW.dynamic_http = 0 AND EXISTS (
    SELECT 1 FROM grants
    WHERE status = 'active' AND dynamic_http = 0 AND protocol = NEW.protocol
      AND (hostname = NEW.hostname
           OR (port_low <= NEW.port_high AND NEW.port_low <= port_high))
)
BEGIN
    SELECT RAISE(ABORT, 'overlapping grant');
END;

CREATE TRIGGER grants_immutable BEFORE UPDATE OF
    id, enrollment, revision, protocol, hostname, port_low, port_high, consent,
    private_network, persistent, max_lifetime, quota, created_at, expires_at
ON grants
BEGIN
    SELECT RAISE(ABORT, 'grant terms are immutable');
END;

CREATE TRIGGER grants_dynamic_http_immutable BEFORE UPDATE OF dynamic_http ON grants
BEGIN
    SELECT RAISE(ABORT, 'grant terms are immutable');
END;

CREATE TRIGGER grants_terminal BEFORE UPDATE OF status ON grants
WHEN OLD.status <> 'active' OR NEW.status = 'active'
BEGIN
    SELECT RAISE(ABORT, 'grant state is terminal');
END;

CREATE TRIGGER grants_archive_ended_only
BEFORE UPDATE OF archived_at ON grants
WHEN NEW.archived_at IS NOT NULL AND NEW.status = 'active'
BEGIN
    SELECT RAISE(ABORT, 'only ended grants may be archived');
END;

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

CREATE TRIGGER grants_end_requests AFTER UPDATE OF status ON grants
WHEN NEW.status <> 'active'
BEGIN
    UPDATE route_requests
    SET status = CASE NEW.status WHEN 'revoked' THEN 'revoked' ELSE 'expired' END
    WHERE grant_id = NEW.id AND status IN ('awaiting', 'approved');
END;

CREATE TRIGGER route_requests_require_active_grant BEFORE INSERT ON route_requests
WHEN NEW.status NOT IN ('awaiting', 'approved') OR NOT EXISTS (
    SELECT 1 FROM grants g JOIN enrollments e ON e.id = g.enrollment
    WHERE g.id = NEW.grant_id AND g.enrollment = NEW.enrollment
      AND g.status = 'active' AND e.status = 'active'
      AND g.protocol = NEW.protocol
)
BEGIN
    SELECT RAISE(ABORT, 'route requests require an active grant');
END;

CREATE TRIGGER route_requests_approval_requires_active_grant
BEFORE UPDATE OF status ON route_requests
WHEN OLD.status = 'awaiting' AND NEW.status = 'approved' AND NOT EXISTS (
    SELECT 1 FROM grants g JOIN enrollments e ON e.id = g.enrollment
    WHERE g.id = NEW.grant_id AND g.status = 'active' AND e.status = 'active'
)
BEGIN
    SELECT RAISE(ABORT, 'approval requires an active grant');
END;

CREATE TRIGGER enrollments_revoke_policy AFTER UPDATE OF status ON enrollments
WHEN NEW.status = 'revoked' AND OLD.status <> 'revoked'
BEGIN
    UPDATE grants SET status = 'revoked', ended_revision = NEW.revision
    WHERE enrollment = NEW.id AND status = 'active';
    INSERT INTO policy_work (kind, enrollment, request, revision)
    SELECT 'disconnect', NEW.id, NULL, NEW.revision WHERE OLD.status = 'active';
END;

CREATE TRIGGER route_reservations_transfer_checked BEFORE UPDATE OF request ON route_reservations
WHEN NEW.request <> OLD.request AND NOT (
    OLD.protocol = 'http'
    AND OLD.persistent = 1
    AND OLD.state = 'ready'
    AND OLD.quarantine_until IS NULL
    AND NEW.state = 'ready'
    AND NEW.quarantine_until IS NULL
    AND NEW.local_bound = 1
    AND NEW.ingress_verified = 1
    AND NEW.session_generation IS NOT NULL
    AND NEW.session_generation = OLD.session_generation
    AND EXISTS (
        SELECT 1
        FROM route_requests old_r
        JOIN route_requests new_r ON new_r.id = NEW.request
        JOIN grants g ON g.id = old_r.grant_id
        JOIN enrollments e ON e.id = old_r.enrollment
        WHERE old_r.id = OLD.request
          AND old_r.status = 'released'
          AND old_r.protocol = 'http'
          AND old_r.persistent = 1
          AND old_r.hostname = OLD.hostname
          AND new_r.status = 'approved'
          AND new_r.protocol = 'http'
          AND new_r.persistent = 1
          AND new_r.hostname = OLD.hostname
          AND new_r.enrollment = old_r.enrollment
          AND new_r.grant_id = old_r.grant_id
          AND g.status = 'active'
          AND g.protocol = 'http'
          AND g.consent = 'automatic'
          AND g.persistent = 1
          AND (
              (g.dynamic_http = 0 AND g.hostname = OLD.hostname)
              OR (
                  g.dynamic_http = 1
                  AND length(OLD.hostname) > length(g.hostname) + 1
                  AND substr(OLD.hostname, length(OLD.hostname) - length(g.hostname)) = '.' || g.hostname
                  AND instr(substr(OLD.hostname, 1, length(OLD.hostname) - length(g.hostname) - 1), '.') = 0
              )
          )
          AND e.status = 'active'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'route reservation transfer requires matching active persistent HTTP replacement');
END;
