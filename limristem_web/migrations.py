"""Ordered, transactional, versioned SQLite schema migrations starting from baseline 0.0.1.

How multi-version jumps work (e.g. 0.0.1 -> 0.0.5):
  - Every release ships the full ordered ``SCHEMA_MIGRATIONS`` list from baseline up to
    the target release.
  - Applied migration IDs are recorded in the ``schema_migration`` table.
  - On startup after a GitHub update, ``run_migrations()`` compares the recorded IDs
    against ``SCHEMA_MIGRATIONS``:
      1. If any migrations are pending, creates a consistent online SQLite backup
         (``<db_path>.bak.<timestamp>``, mode ``0o600``) before modifying the DB.
      2. Executes every missed migration sequentially in exact definition order,
         each inside its own transaction, recording the ID immediately after commit.
      3. On failure, rolls back the failing migration and raises so an incomplete
         upgrade never leaves the database silently out of sync.

Adding a migration for a future release (example):
    def _m_0001_add_example(conn):
        conn.execute(text("ALTER TABLE settings ADD COLUMN example_flag BOOLEAN DEFAULT 0"))

    SCHEMA_MIGRATIONS = [
        ("0001_0_0_2_add_example", "0.0.2", "Add example_flag to settings", _m_0001_add_example),
    ]
"""

from datetime import datetime, timezone
import os
import sqlite3
from sqlalchemy import text

BASELINE_ID = "0000_0_0_1_baseline"
BASELINE_VERSION = "0.0.1"
BASELINE_DESCRIPTION = "Initial 0.0.1 baseline schema"

# Ordered list of (migration_id, target_version, description, callable(conn)).
# Baseline 0.0.1 is represented by models.py / db.create_all().
# Append future migrations here — never reorder or edit already-released entries.
SCHEMA_MIGRATIONS = []


def _utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sqlite_path_from_uri(uri):
    if not uri or not uri.startswith("sqlite:///"):
        return None
    path = uri[len("sqlite:///"):]
    if not path or path == ":memory:":
        return None
    return path


def _backup_sqlite(db_path):
    """Create a consistent online backup of the SQLite database before applying migrations."""
    if not db_path or not os.path.isfile(db_path):
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = f"{db_path}.bak.{stamp}"
    src = sqlite3.connect(db_path)
    try:
        dst = sqlite3.connect(backup_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    try:
        os.chmod(backup_path, 0o600)
    except OSError:
        pass
    return backup_path


def _ensure_tracking_table(conn):
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS schema_migration (
            id TEXT PRIMARY KEY,
            version TEXT NOT NULL,
            description TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
    """))


def _get_applied_ids(conn):
    rows = conn.execute(text("SELECT id FROM schema_migration")).fetchall()
    return {r[0] for r in rows}


def run_migrations(db, app, migrations=None):
    """Ensure baseline is recorded and execute all pending migrations sequentially.

    Returns a summary dict: ``{"baseline_recorded": bool, "applied": list[str], "backup_path": str|None}``.
    """
    mig_list = SCHEMA_MIGRATIONS if migrations is None else list(migrations)
    summary = {"baseline_recorded": False, "applied": [], "backup_path": None}

    with db.engine.begin() as conn:
        _ensure_tracking_table(conn)
        applied = _get_applied_ids(conn)
        if BASELINE_ID not in applied:
            conn.execute(
                text(
                    "INSERT INTO schema_migration (id, version, description, applied_at) "
                    "VALUES (:id, :ver, :desc, :ts)"
                ),
                {
                    "id": BASELINE_ID,
                    "ver": BASELINE_VERSION,
                    "desc": BASELINE_DESCRIPTION,
                    "ts": _utc_now_iso(),
                },
            )
            applied.add(BASELINE_ID)
            summary["baseline_recorded"] = True

    pending = [m for m in mig_list if m[0] not in applied]
    if not pending:
        return summary

    # Backup DB before executing any pending schema migration
    db_path = _sqlite_path_from_uri(app.config.get("SQLALCHEMY_DATABASE_URI", ""))
    if db_path:
        summary["backup_path"] = _backup_sqlite(db_path)

    def _run_sqlite_atomic(mig_id, mig_ver, mig_desc, mig_fn):
        class _Adapter:
            def __init__(self, raw_conn):
                self._c = raw_conn

            def execute(self, stmt, params=None):
                sql = str(stmt)
                if params is None:
                    return self._c.execute(sql)
                return self._c.execute(sql, params)

        raw = sqlite3.connect(db_path, isolation_level=None, timeout=30)
        try:
            raw.execute("PRAGMA busy_timeout=30000")
            raw.execute("BEGIN IMMEDIATE")
            try:
                mig_fn(_Adapter(raw))
                raw.execute(
                    "INSERT INTO schema_migration (id, version, description, applied_at) "
                    "VALUES (:id, :ver, :desc, :ts)",
                    {
                        "id": mig_id,
                        "ver": mig_ver,
                        "desc": mig_desc,
                        "ts": _utc_now_iso(),
                    },
                )
                raw.execute("COMMIT")
            except Exception:
                raw.execute("ROLLBACK")
                raise
        finally:
            raw.close()

    for mig_id, mig_ver, mig_desc, mig_fn in pending:
        if db_path:
            _run_sqlite_atomic(mig_id, mig_ver, mig_desc, mig_fn)
        else:
            with db.engine.begin() as conn:
                mig_fn(conn)
                conn.execute(
                    text(
                        "INSERT INTO schema_migration (id, version, description, applied_at) "
                        "VALUES (:id, :ver, :desc, :ts)"
                    ),
                    {
                        "id": mig_id,
                        "ver": mig_ver,
                        "desc": mig_desc,
                        "ts": _utc_now_iso(),
                    },
                )
        summary["applied"].append(mig_id)

    return summary
