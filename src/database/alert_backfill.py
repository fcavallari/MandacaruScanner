"""Backfill scan_jobs.alert_level for jobs that completed before the column existed.

Postgres only (JSONB operators). The statement sets a level only where it is NULL and only where
one applies, so running it again changes nothing already set. It mirrors verdict.alert_level_of
(site survey: its site verdict when compromised or suspicious; URL probe: score 0.75 / 0.4; paste
jobs none) and the dashboard's alertLevelOf; change all three together.

Run by Alembic 0006, and by hand with `python -m mandacaru.src.database.alert_backfill` from the
checkout's parent folder, which needs DATABASE_URL.
"""
from sqlalchemy import text

BACKFILL_SQL = """
UPDATE scan_jobs
SET alert_level = CASE
    WHEN scan_jobs.kind = 'site' THEN
        CASE WHEN r.metadata_json -> 'site' -> 'verdict' ->> 'verdict' IN ('compromised', 'suspicious')
             THEN r.metadata_json -> 'site' -> 'verdict' ->> 'verdict' END
    WHEN scan_jobs.kind = 'url' OR scan_jobs.kind IS NULL THEN
        CASE WHEN r.malicious_score >= 0.75 THEN 'compromised'
             WHEN r.malicious_score >= 0.4 THEN 'suspicious' END
END
FROM scan_results r
WHERE r.job_id = scan_jobs.id
  AND scan_jobs.status = 'completed'
  AND scan_jobs.alert_level IS NULL
  AND CASE
    WHEN scan_jobs.kind = 'site' THEN
        r.metadata_json -> 'site' -> 'verdict' ->> 'verdict' IN ('compromised', 'suspicious')
    WHEN scan_jobs.kind = 'url' OR scan_jobs.kind IS NULL THEN
        r.malicious_score >= 0.4
    ELSE FALSE
  END
"""


def run(connection) -> int:
    """Run the backfill on a SQLAlchemy connection; returns how many levels it set."""
    return connection.execute(text(BACKFILL_SQL)).rowcount


if __name__ == "__main__":
    from .session import engine

    with engine.begin() as connection:
        print("alert_level set on {} jobs".format(run(connection)))
