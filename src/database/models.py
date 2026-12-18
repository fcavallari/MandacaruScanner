import datetime

from sqlalchemy import (
    BigInteger, Boolean, Column, DateTime, Float, ForeignKey, Integer, LargeBinary, String, Text,
    UniqueConstraint, func, text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import deferred, relationship

from .session import Base


def utcnow() -> datetime.datetime:
    """Timezone-aware UTC now (datetime.utcnow is deprecated as of Python 3.12)."""
    return datetime.datetime.now(datetime.timezone.utc)


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(String, primary_key=True)  # UUID
    target_url = Column(String, nullable=False)
    profile = Column(String, default="default")
    # "url" (one URL, run_scan_worker), "site" (a site quick check, run_site_scan_worker) or
    # "paste" (pasted text, kept in script_bodies; never in target_url). A plain string, no check.
    # server_default so rows created before the column existed read as "url".
    kind = Column(String, nullable=False, default="url", server_default="url")
    # The host a site survey is about (the report's "site"), so the next checkout run can find the
    # previous one. NULL for URL probes and for surveys from before the column existed.
    site_host = Column(String, nullable=True, index=True)
    status = Column(String, index=True)  # queued, running, completed, failed
    # "compromised" | "suspicious" | NULL: written by the worker when the job completes, from
    # verdict.alert_level_of, and filtered by /tasks?alert= (Alembic 0006 adds it and backfills).
    alert_level = Column(String, nullable=True, index=True)
    error = Column(Text, nullable=True)  # populated when status == "failed"
    # Not-kept script entries past the 200 a load lists (LoadCaptures.not_kept_more), summed over
    # the job's loads by the script sink (Alembic 0004), so the Scripts tab can say some are missing.
    # NULL when none overflowed, and reset when a re-delivered run forgets the earlier run's scripts.
    scripts_not_kept_more = Column(Integer, nullable=True)
    # The API client whose request started this probe (Alembic 0005); NULL for dashboard jobs.
    # ON DELETE SET NULL: deleting a client keeps the scans it started.
    client_id = Column(String, ForeignKey("api_clients.id", ondelete="SET NULL"), nullable=True,
                       index=True)
    # Indexed for the 30-day retention purge, which deletes by age.
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    results = relationship("ScanResult", back_populates="job", uselist=False, cascade="all, delete-orphan")
    client = relationship("ApiClient")
    # No index on target_url: a btree entry over ~2.7 kB fails the insert in Postgres, and
    # /scan accepts longer URLs. The client API's reuse lookup reads only the last half hour,
    # which ix_scan_jobs_created_at narrows enough.


class ScanResult(Base):
    __tablename__ = "scan_results"

    id = Column(String, primary_key=True)
    # ON DELETE CASCADE (Alembic 0004): deleting a job row deletes its result in the database too.
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    target_url = Column(String, nullable=False)
    malicious_score = Column(Float, default=0.0)
    final_url = Column(String)
    is_redirect_chain_detected = Column(Boolean, default=False)
    # JSONB (queryable on Postgres); named metadata_json to avoid clashing with Base.metadata
    metadata_json = Column(JSONB)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    job = relationship("ScanJob", back_populates="results")


# The script store (Alembic 0004). Every column, index and ondelete here must match the migration,
# since create_all runs beside it.

class ScriptBody(Base):
    """One kept script body (or pasted text), shared by every occurrence with the same bytes."""

    __tablename__ = "script_bodies"

    sha256 = Column(String, primary_key=True)  # lowercase hex SHA-256 of the bytes as kept
    # bytea on Postgres; deferred, so a size or existence check doesn't fetch up to 2 MiB
    body = deferred(Column(LargeBinary, nullable=False))
    size = Column(Integer, nullable=False)  # len(body)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow,
                        server_default=func.now())
    # Touched by every scan that links this body; the purge keeps bodies seen in the last day.
    last_seen_at = Column(DateTime(timezone=True), nullable=False, default=utcnow,
                          server_default=func.now())


class ScanScript(Base):
    """One script a scan's load ran (an occurrence of a kept body), or one it saw but did not keep."""

    __tablename__ = "scan_scripts"

    # BIGSERIAL on Postgres; SQLite only autoincrements a column declared INTEGER.
    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False,
                    index=True)
    # NULL for a not-kept entry. A plain foreign key: deleting a job never deletes bodies, and the
    # purge deletes a body only once no occurrence refers to it.
    sha256 = Column(String, ForeignKey("script_bodies.sha256"), nullable=True, index=True)
    kind = Column(String, nullable=False)  # external, inline, runtime, document
    url = Column(String, nullable=True)  # the script's URL (external), else the document's
    # Where an inline block starts in its document: 0-based line and 0-based column in UTF-16
    # units, the basis of CDP Debugger.scriptParsed's startLine/startColumn. NULL otherwise.
    start_line = Column(Integer, nullable=True)
    start_column = Column(Integer, nullable=True)
    caller = Column(String, nullable=True)  # runtime code: the frame that built it, as reported
    page_url = Column(String, nullable=True)  # the page the load opened
    profile = Column(String, nullable=True)  # visitor profile of the load
    phase = Column(String, nullable=True)  # load or click
    final_url = Column(String, nullable=True)  # where the load landed
    # Registrable domain of the job's target; NULL for pastes and off-site landings.
    site_domain = Column(String, nullable=True, index=True)
    # Lengths of content that was not kept come from the scanned site, so they get 64 bits.
    cut_from = Column(BigInteger, nullable=True)  # original length when the kept body was cut
    not_kept_reason = Column(String, nullable=True)  # NULL when kept
    size = Column(BigInteger, nullable=True)  # original size, when known
    # What the scanner found on the body: "yara:<rule>", "runtime_code", "injection", "obfuscator:<marker>"
    scanner_marks = Column(JSONB, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow,
                        server_default=func.now())


class ScriptAnalysis(Base):
    """A JSDecoder static analysis of one body under one JSDecoder build."""

    __tablename__ = "script_analyses"

    # ON DELETE CASCADE: decoded code never outlives its body.
    sha256 = Column(String, ForeignKey("script_bodies.sha256", ondelete="CASCADE"), primary_key=True)
    build = Column(String, primary_key=True)  # the JSDecoder commit
    state = Column(String, nullable=False)
    report = Column(JSONB, nullable=True)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow,
                        server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow,
                        server_default=func.now())
    # When the API sweeper re-dispatched this pending row because its first message may have been
    # lost (runs.mark_stale_for_redispatch); at most once per pending spell, so a stopped analysis
    # worker doesn't fill Redis. A retry clears it. Never moves updated_at, the 15-minute clock.
    redispatched_at = Column(DateTime(timezone=True), nullable=True)


class ScriptEmulation(Base):
    """A JSDecoder emulation of one body under one build and one referrer."""

    __tablename__ = "script_emulations"

    sha256 = Column(String, ForeignKey("script_bodies.sha256", ondelete="CASCADE"), primary_key=True)
    build = Column(String, primary_key=True)
    referrer = Column(String, primary_key=True)
    state = Column(String, nullable=False)
    report = Column(JSONB, nullable=True)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow,
                        server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow,
                        server_default=func.now())


class ExpiredScan(Base):
    """What is left of a scan the retention purge deleted, so its link can say it expired and offer a
    rescan. Nothing the scan found is kept. No foreign key: its job is gone by design."""

    __tablename__ = "expired_scans"

    id = Column(String, primary_key=True)  # the deleted job's id
    kind = Column(String, nullable=False)
    target_url = Column(String, nullable=True)  # NULL for a pasted text
    profile = Column(String, nullable=True)
    site_host = Column(String, nullable=True)
    compare = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    checkout = Column(Boolean, nullable=False, default=False, server_default=text("false"))
    created_at = Column(DateTime(timezone=True), nullable=True)  # when the scan ran
    # Indexed for the cleanup that drops records after a year.
    expired_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True,
                        server_default=func.now())


# Client API keys and per-client scan visibility (Alembic 0005). Every column, index, constraint and
# ondelete here must match the migration, since create_all runs beside it.

class ApiClient(Base):
    """A program allowed to call the client API. Only the SHA-256 of its key is kept."""

    __tablename__ = "api_clients"

    id = Column(String, primary_key=True)  # UUID
    name = Column(String, unique=True, nullable=False)
    # The key's 8-character public part, to find the row (and to name the key in logs).
    key_prefix = Column(String, unique=True, nullable=False)
    key_hash = Column(String, nullable=False)  # lowercase hex SHA-256 of the whole key
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow,
                        server_default=func.now())
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    # Per-client limit overrides; NULL means the default.
    max_in_flight = Column(Integer, nullable=True)
    probes_per_hour = Column(Integer, nullable=True)
    submits_per_minute = Column(Integer, nullable=True)
    reads_per_minute = Column(Integer, nullable=True)


class ClientScan(Base):
    """A job a client asked for. A client can read a job only through a row of its own."""

    __tablename__ = "client_scans"

    id = Column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    client_id = Column(String, ForeignKey("api_clients.id", ondelete="CASCADE"), nullable=False,
                       index=True)
    # ON DELETE CASCADE: the retention purge deletes jobs without the ORM.
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False,
                    index=True)
    requested_at = Column(DateTime(timezone=True), nullable=False, default=utcnow,
                          server_default=func.now())
    # True when the request was answered with an existing job instead of a new probe.
    reused = Column(Boolean, nullable=False, default=False, server_default=text("false"))

    __table_args__ = (UniqueConstraint("client_id", "job_id"),)


# For Alembic
__all__ = ["Base", "ScanJob", "ScanResult", "ScriptBody", "ScanScript", "ScriptAnalysis",
           "ScriptEmulation", "ExpiredScan", "ApiClient", "ClientScan"]
