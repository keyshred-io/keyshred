-- KeyShred key store, schema version 1.
-- Keep this database separate from the data it protects, with its own,
-- short backup retention (see docs/threat-model.md).

CREATE SCHEMA IF NOT EXISTS keyshred;

-- One row per data subject. The DEK is stored only wrapped by the KMS key.
CREATE TABLE keyshred.subject_keys (
    subject_id    text        PRIMARY KEY,
    key_id        bytea       NOT NULL UNIQUE CHECK (octet_length(key_id) = 16),
    wrapped_dek   bytea       CHECK (wrapped_dek IS NULL OR octet_length(wrapped_dek) > 0),
    kek_ref       text        NOT NULL,          -- KMS key identifier
    kek_version   text,                          -- KMS key version, if the provider has one
    status        text        NOT NULL DEFAULT 'active'
                              CHECK (status IN ('active', 'destroyed')),
    legal_hold_until date,                       -- forget() is refused before this date
    created_at    timestamptz NOT NULL DEFAULT now(),
    destroyed_at  timestamptz,
    -- A destroyed key keeps its row (for the audit trail) but loses its key material.
    CHECK ((status = 'active'    AND wrapped_dek IS NOT NULL AND destroyed_at IS NULL)
        OR (status = 'destroyed' AND wrapped_dek IS NULL     AND destroyed_at IS NOT NULL))
);

-- Append-only, hash-chained audit log. Each entry stores the hash of the
-- previous entry, so edits and deletions are detectable.
CREATE TABLE keyshred.audit_log (
    id            bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ts            timestamptz NOT NULL DEFAULT now(),
    actor         text        NOT NULL,          -- who: user, service or role
    action        text        NOT NULL
                              CHECK (action IN ('create', 'unwrap', 'destroy', 'hold', 'release', 'rotate')),
    subject_hash  bytea       NOT NULL,          -- SHA-256 of subject_id: no personal data in the log
    purpose       text,                          -- stated reason for access
    details       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    prev_hash     bytea       NOT NULL,          -- hash of the previous entry (32 zero bytes for the first)
    entry_hash    bytea       NOT NULL           -- SHA-256 over this entry's fields and prev_hash
);

CREATE INDEX audit_log_subject_idx ON keyshred.audit_log (subject_hash, ts);

-- The audit log can only grow.
CREATE FUNCTION keyshred.audit_log_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'keyshred.audit_log is append-only';
END;
$$;

CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON keyshred.audit_log
    FOR EACH ROW EXECUTE FUNCTION keyshred.audit_log_append_only();

CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON keyshred.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION keyshred.audit_log_append_only();
