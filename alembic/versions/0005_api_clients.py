"""client API: api_clients (hashed keys and limit overrides), client_scans (which jobs a client may
read), scan_jobs.client_id and the result-reuse index

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-13

"""
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # IF NOT EXISTS keeps this compatible with Base.metadata.create_all (API startup), which
    # creates the same tables, column and indexes on a fresh database. src/database/models.py
    # mirrors it; constraints are left unnamed on both sides so Postgres names them the same.

    # Only the SHA-256 hex of each key is stored. The limit columns are per-client overrides;
    # NULL means the default.
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS api_clients (
            id VARCHAR NOT NULL,
            name VARCHAR NOT NULL UNIQUE,
            key_prefix VARCHAR NOT NULL UNIQUE,
            key_hash VARCHAR NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            revoked_at TIMESTAMP WITH TIME ZONE,
            max_in_flight INTEGER,
            probes_per_hour INTEGER,
            submits_per_minute INTEGER,
            reads_per_minute INTEGER,
            PRIMARY KEY (id)
        )
        """
    )

    # One row per job a client asked for; a client reads a job only through its own row. Both
    # foreign keys cascade: the retention purge deletes jobs in batches, without the ORM.
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS client_scans (
            id BIGSERIAL NOT NULL,
            client_id VARCHAR NOT NULL REFERENCES api_clients (id) ON DELETE CASCADE,
            job_id VARCHAR NOT NULL REFERENCES scan_jobs (id) ON DELETE CASCADE,
            requested_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
            reused BOOLEAN NOT NULL DEFAULT false,
            PRIMARY KEY (id),
            UNIQUE (client_id, job_id)
        )
        """
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_client_scans_client_id ON client_scans (client_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_client_scans_job_id ON client_scans (job_id)")

    # The client whose request started a probe; NULL for dashboard jobs and older rows. The
    # foreign key is inline so IF NOT EXISTS covers it too (a column create_all already made keeps
    # its own key, and no second one is added).
    op.execute(
        "ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS client_id VARCHAR "
        "REFERENCES api_clients (id) ON DELETE SET NULL"
    )
    op.execute("CREATE INDEX IF NOT EXISTS ix_scan_jobs_client_id ON scan_jobs (client_id)")
    # Finding a recent result for the same URL and profile to reuse.
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_scan_jobs_reuse ON scan_jobs (target_url, profile, created_at)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_scan_jobs_reuse")
    op.execute("DROP INDEX IF EXISTS ix_scan_jobs_client_id")
    op.execute("ALTER TABLE scan_jobs DROP COLUMN IF EXISTS client_id")
    op.execute("DROP INDEX IF EXISTS ix_client_scans_job_id")
    op.execute("DROP INDEX IF EXISTS ix_client_scans_client_id")
    op.execute("DROP TABLE IF EXISTS client_scans")
    op.execute("DROP TABLE IF EXISTS api_clients")
