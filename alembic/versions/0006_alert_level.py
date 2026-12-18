"""scan_jobs.alert_level: the level (compromised or suspicious) of a finished probe, so the dashboard
can list only those; existing completed jobs are backfilled

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-18

"""
from alembic import op

from mandacaru.src.database.alert_backfill import BACKFILL_SQL

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # IF NOT EXISTS keeps this compatible with Base.metadata.create_all (API startup), which
    # creates the column and its index on a fresh database.
    op.execute("ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS alert_level VARCHAR")
    op.execute("CREATE INDEX IF NOT EXISTS ix_scan_jobs_alert_level ON scan_jobs (alert_level)")
    # The same statement that can be re-run by hand (python -m mandacaru.src.database.alert_backfill).
    op.execute(BACKFILL_SQL)


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_scan_jobs_alert_level")
    op.execute("ALTER TABLE scan_jobs DROP COLUMN IF EXISTS alert_level")
