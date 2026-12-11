"""script store: kept script bodies, their occurrences, JSDecoder analyses and emulations,
expired-scan records, and ON DELETE CASCADE from scan_jobs

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-11

"""
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


# Drops every foreign key from scan_results to scan_jobs, whatever it is called, so the re-created
# constraint is the only one (a second, non-cascading one would still block deleting a job).
_DROP_RESULTS_JOB_FKS = """
    DO $$
    DECLARE fk record;
    BEGIN
        FOR fk IN
            SELECT conname FROM pg_constraint
            WHERE conrelid = 'scan_results'::regclass
              AND confrelid = 'scan_jobs'::regclass
              AND contype = 'f'
        LOOP
            EXECUTE format('ALTER TABLE scan_results DROP CONSTRAINT %I', fk.conname);
        END LOOP;
    END $$
"""


def upgrade() -> None:
    # IF NOT EXISTS keeps this compatible with Base.metadata.create_all (API startup), which
    # creates the same tables and indexes on a fresh database. src/database/models.py mirrors it.

    # Deleting a job deletes its result row in the database (the retention purge deletes jobs in
    # batches, without the ORM).
    op.execute(_DROP_RESULTS_JOB_FKS)
    op.execute(
        "ALTER TABLE scan_results ADD CONSTRAINT scan_results_job_id_fkey "
        "FOREIGN KEY (job_id) REFERENCES scan_jobs (id) ON DELETE CASCADE"
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_scan_jobs_created_at ON scan_jobs (created_at)")
    # Not-kept script entries past the 200 a load lists, summed over the job's loads by the sink.
    op.execute("ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS scripts_not_kept_more INTEGER")

    op.execute(
        """
        CREATE TABLE IF NOT EXISTS script_bodies (
            sha256 VARCHAR NOT NULL,
            body BYTEA NOT NULL,
            size INTEGER NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            PRIMARY KEY (sha256)
        )
        """
    )

    # One row per script occurrence in a job, or per script seen but not kept (sha256 NULL,
    # not_kept_reason set). The sha256 foreign key has no cascade: deleting a job never deletes
    # bodies, and the purge deletes a body only once no occurrence refers to it.
    # start_line / start_column: an inline block's start in its document, 0-based, column in
    # UTF-16 units (CDP Debugger.scriptParsed's startLine / startColumn).
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_scripts (
            id BIGSERIAL NOT NULL,
            job_id VARCHAR NOT NULL REFERENCES scan_jobs (id) ON DELETE CASCADE,
            sha256 VARCHAR REFERENCES script_bodies (sha256),
            kind VARCHAR NOT NULL,
            url VARCHAR,
            start_line INTEGER,
            start_column INTEGER,
            caller VARCHAR,
            page_url VARCHAR,
            profile VARCHAR,
            phase VARCHAR,
            final_url VARCHAR,
            site_domain VARCHAR,
            cut_from BIGINT,
            not_kept_reason VARCHAR,
            size BIGINT,
            scanner_marks JSONB,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            PRIMARY KEY (id)
        )
        """
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_scan_scripts_job_id ON scan_scripts (job_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_scan_scripts_sha256 ON scan_scripts (sha256)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_scan_scripts_site_domain ON scan_scripts (site_domain)")

    # Analyses and emulations hold decoded code, so they go with their body (ON DELETE CASCADE).
    # redispatched_at: when the API sweeper re-sent a pending analysis whose message may be lost.
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS script_analyses (
            sha256 VARCHAR NOT NULL REFERENCES script_bodies (sha256) ON DELETE CASCADE,
            build VARCHAR NOT NULL,
            state VARCHAR NOT NULL,
            report JSONB,
            error TEXT,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            redispatched_at TIMESTAMP WITH TIME ZONE,
            PRIMARY KEY (sha256, build)
        )
        """
    )
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS script_emulations (
            sha256 VARCHAR NOT NULL REFERENCES script_bodies (sha256) ON DELETE CASCADE,
            build VARCHAR NOT NULL,
            referrer VARCHAR NOT NULL,
            state VARCHAR NOT NULL,
            report JSONB,
            error TEXT,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            PRIMARY KEY (sha256, build, referrer)
        )
        """
    )

    # What is left of a purged scan. No foreign key: its job is gone by design.
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS expired_scans (
            id VARCHAR NOT NULL,
            kind VARCHAR NOT NULL,
            target_url VARCHAR,
            profile VARCHAR,
            site_host VARCHAR,
            compare BOOLEAN NOT NULL DEFAULT false,
            checkout BOOLEAN NOT NULL DEFAULT false,
            created_at TIMESTAMP WITH TIME ZONE,
            expired_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            PRIMARY KEY (id)
        )
        """
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_expired_scans_expired_at ON expired_scans (expired_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_expired_scans_expired_at")
    op.execute("DROP TABLE IF EXISTS expired_scans")
    op.execute("DROP TABLE IF EXISTS script_emulations")
    op.execute("DROP TABLE IF EXISTS script_analyses")
    op.execute("DROP INDEX IF EXISTS ix_scan_scripts_site_domain")
    op.execute("DROP INDEX IF EXISTS ix_scan_scripts_sha256")
    op.execute("DROP INDEX IF EXISTS ix_scan_scripts_job_id")
    op.execute("DROP TABLE IF EXISTS scan_scripts")
    op.execute("DROP TABLE IF EXISTS script_bodies")
    op.execute("ALTER TABLE scan_jobs DROP COLUMN IF EXISTS scripts_not_kept_more")
    op.execute("DROP INDEX IF EXISTS ix_scan_jobs_created_at")
    op.execute(_DROP_RESULTS_JOB_FKS)
    op.execute(
        "ALTER TABLE scan_results ADD CONSTRAINT scan_results_job_id_fkey "
        "FOREIGN KEY (job_id) REFERENCES scan_jobs (id)"
    )
