-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Change
-- SPDX-License-Identifier: Apache-2.0

-- Serv8:Change - change management and release. Six domain tables, all
-- env-scoped and FORCE-RLS (design `serv8-change/DESIGN.md` section 3).

CREATE SCHEMA IF NOT EXISTS change;

CREATE TABLE IF NOT EXISTS change.releases (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    version         TEXT NOT NULL,
    notes           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT releases_env_version_key UNIQUE (env_id, version)
);

CREATE TABLE IF NOT EXISTS change.changes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    change_type     TEXT NOT NULL CHECK (change_type IN ('standard', 'normal', 'emergency')),
    state           TEXT NOT NULL DEFAULT 'draft'
        CHECK (state IN ('draft','submitted','assessed','cab_review','approved',
                         'rejected','scheduled','implementing','verifying',
                         'completed','rolled_back')),
    title           TEXT NOT NULL,
    implementation_plan TEXT,
    rollback_plan   TEXT,
    item_id         UUID,
    target_cis      JSONB NOT NULL DEFAULT '[]',
    risk_level      TEXT CHECK (risk_level IN ('low', 'medium', 'high')),
    risk_brief      TEXT,
    requested_by    TEXT NOT NULL,
    window_start    TIMESTAMPTZ,
    window_end      TIMESTAMPTZ,
    approved_at     TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_change_state
    ON change.changes (env_id, state);

CREATE TABLE IF NOT EXISTS change.change_approvals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    change_id       UUID NOT NULL REFERENCES change.changes (id) ON DELETE RESTRICT,
    decision        TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
    decided_by      TEXT,
    decider_kind    TEXT NOT NULL CHECK (decider_kind IN ('human', 'agent_auto')),
    evidence_ref    TEXT,
    blast_radius_revision BIGINT,
    at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A human decision names the human. The narrow automatic path names itself
    -- and carries the revision its radius was computed against.
    CONSTRAINT change_approvals_attribution CHECK (
        (decider_kind = 'human' AND decided_by IS NOT NULL)
        OR (decider_kind = 'agent_auto' AND blast_radius_revision IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS idx_change_approvals_change
    ON change.change_approvals (env_id, change_id, at DESC);

-- Append-only: SELECT and INSERT only, so a decision cannot be rewritten.
ALTER TABLE change.change_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE change.change_approvals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS change_approvals_select ON change.change_approvals;
CREATE POLICY change_approvals_select ON change.change_approvals FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS change_approvals_insert ON change.change_approvals;
CREATE POLICY change_approvals_insert ON change.change_approvals FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- The narrow auto-approval conjunction, enforced in storage as well as in the
-- domain layer: only a standard change whose assessed risk is low may be
-- approved without a human decision.
CREATE OR REPLACE FUNCTION change.guard_auto_approval() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    IF NEW.decider_kind = 'agent_auto' THEN
        IF NOT EXISTS (
            SELECT 1 FROM change.changes c
            WHERE c.env_id = NEW.env_id AND c.id = NEW.change_id
              AND c.change_type = 'standard' AND c.risk_level = 'low'
        ) THEN
            RAISE EXCEPTION 'only a standard change assessed as low risk may be approved without a human'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$fn$;

DROP TRIGGER IF EXISTS change_approvals_auto ON change.change_approvals;
CREATE TRIGGER change_approvals_auto
    BEFORE INSERT ON change.change_approvals
    FOR EACH ROW EXECUTE FUNCTION change.guard_auto_approval();

CREATE TABLE IF NOT EXISTS change.blast_radius (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    change_id       UUID NOT NULL REFERENCES change.changes (id) ON DELETE CASCADE,
    cmdb_revision   BIGINT NOT NULL,
    affected_cis    JSONB NOT NULL DEFAULT '[]',
    max_depth       SMALLINT NOT NULL,
    truncated       BOOLEAN NOT NULL DEFAULT false,
    is_complete     BOOLEAN NOT NULL DEFAULT true,
    is_split        BOOLEAN NOT NULL DEFAULT false,
    stale           BOOLEAN NOT NULL DEFAULT false,
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT blast_radius_change_key UNIQUE (env_id, change_id)
);

CREATE TABLE IF NOT EXISTS change.deployments (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    release_id      UUID NOT NULL REFERENCES change.releases (id) ON DELETE RESTRICT,
    change_id       UUID NOT NULL REFERENCES change.changes (id) ON DELETE RESTRICT,
    state           TEXT NOT NULL DEFAULT 'deploying'
        CHECK (state IN ('deploying', 'verifying', 'completed', 'rolled_back', 'failed')),
    pipeline_ref    TEXT NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ,
    -- A redelivered pipeline callback dedupes rather than creating a second
    -- deployment.
    CONSTRAINT deployments_pipeline_key UNIQUE (env_id, release_id, pipeline_ref)
);

CREATE INDEX IF NOT EXISTS idx_change_deployments_change
    ON change.deployments (env_id, change_id);

CREATE TABLE IF NOT EXISTS change.health_checks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    deployment_id   UUID NOT NULL REFERENCES change.deployments (id) ON DELETE CASCADE,
    check_name      TEXT NOT NULL,
    verdict         TEXT NOT NULL CHECK (verdict IN ('pass', 'fail', 'unknown')),
    detail          TEXT,
    at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- RLS on the remaining tenant tables
-- ---------------------------------------------------------------------------
DO $$
DECLARE t TEXT;
BEGIN
    FOR t IN
        SELECT c.relname FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'change' AND c.relkind = 'r'
          AND c.relname NOT IN ('outbox', 'audit_journal', 'change_approvals')
    LOOP
        EXECUTE format('ALTER TABLE change.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE change.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS %I_dml ON change.%I', t, t);
        EXECUTE format(
            'CREATE POLICY %I_dml ON change.%I '
            'USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id()) '
            'WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())',
            t, t);
    END LOOP;
END $$;

-- ---------------------------------------------------------------------------
-- outbox - DBX producer (canonical sentin8_outbox DDL, schema "change")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS change.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_change_outbox_unrelayed
    ON change.outbox (created_at) WHERE relayed = false;
ALTER TABLE change.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE change.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON change.outbox;
CREATE POLICY outbox_select ON change.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON change.outbox;
CREATE POLICY outbox_insert ON change.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON change.outbox;
CREATE POLICY outbox_update ON change.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE OR REPLACE FUNCTION change.change_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('change_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON change.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON change.outbox
    FOR EACH ROW EXECUTE FUNCTION change.change_notify_outbox();

-- ---------------------------------------------------------------------------
-- audit journal (canonical sentin8_audit DDL, schema "change")
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS change.audit_journal (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_change_audit_journal_unpushed
    ON change.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE change.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE change.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON change.audit_journal;
CREATE POLICY audit_journal_dml ON change.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ---------------------------------------------------------------------------
-- Grants (last: a GRANT on a missing table aborts a fresh bootstrap run)
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA change TO serv8_change_service;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    change.changes, change.releases, change.blast_radius, change.deployments,
    change.health_checks, change.outbox
    TO serv8_change_service;
-- Append-only approvals carry no UPDATE or DELETE grant.
GRANT SELECT, INSERT ON change.change_approvals TO serv8_change_service;

-- The audit journal is append-only to the service and updatable only for
-- the relay watermark. No DELETE: an audit trail that can be deleted is
-- not an audit trail, and the pusher is what marks a row delivered.
GRANT SELECT, INSERT, UPDATE (pushed, pushed_at) ON change.audit_journal
    TO serv8_change_service;
