"""Retain the requested WordPress detection mode for expired surveys."""
from alembic import op

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TABLE expired_scans ADD COLUMN IF NOT EXISTS wordpress_mode VARCHAR NOT NULL DEFAULT 'passive'")


def downgrade():
    op.execute('ALTER TABLE expired_scans DROP COLUMN IF EXISTS wordpress_mode')
