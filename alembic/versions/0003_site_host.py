"""scan_jobs.site_host: the site a survey is about, to find the previous checkout run of the same site

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-02

"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # IF NOT EXISTS keeps this compatible with Base.metadata.create_all (API startup), which
    # creates the column and its index on a fresh database. Existing rows stay NULL.
    op.execute("ALTER TABLE scan_jobs ADD COLUMN IF NOT EXISTS site_host VARCHAR")
    op.execute("CREATE INDEX IF NOT EXISTS ix_scan_jobs_site_host ON scan_jobs (site_host)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_scan_jobs_site_host")
    op.execute("ALTER TABLE scan_jobs DROP COLUMN IF EXISTS site_host")
