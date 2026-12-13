"""A tiny forward-only migration runner.

Migrations are plain ``.sql`` files in ``app/db/migrations/`` named
``NNN_description.sql``. They are applied in filename order; each applied
version is recorded in ``schema_migrations`` so re-running is a no-op.

Adding a table in a later stage = drop a new ``00X_*.sql`` file in the folder.
No Python changes required.

Each migration file is executed statement-by-statement inside a single
transaction with ``PRAGMA foreign_keys`` temporarily disabled, so a migration
can rebuild a referenced table (needed in ``002`` to add ``NOT NULL``
constraints, which SQLite cannot do with ``ALTER``). Runs once at startup on
the main thread.

Statement splitting is deliberately simple (split on ``;``, strip ``--`` line
comments). It does not handle semicolons inside string literals or ``--``
inside strings -- fine for the controlled SQL in this repo; revisit if a
migration ever needs either.
"""

from __future__ import annotations

from pathlib import Path
from typing import List

from app.core.utils import utcnow_iso
from app.db.connection import Database
from app.paths import resource_path

__all__ = ["MIGRATIONS_DIR", "discover_migrations", "applied_versions", "migrate"]

# The .sql files are read-only bundled resources: at `app/db/migrations/` in the
# source tree, and inside the PyInstaller extraction dir in a frozen build (the
# spec `--add-data`s them to the same relative path).
MIGRATIONS_DIR = resource_path("app", "db", "migrations")


def _split_statements(sql: str) -> List[str]:
    without_comments = "\n".join(line.split("--", 1)[0] for line in sql.splitlines())
    return [stmt.strip() for stmt in without_comments.split(";") if stmt.strip()]


def _ensure_migrations_table(db: Database) -> None:
    db.connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version    TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
        """
    )


def discover_migrations(migrations_dir: Path = MIGRATIONS_DIR) -> List[Path]:
    """Return migration files sorted by name (i.e. by numeric prefix)."""
    return sorted(Path(migrations_dir).glob("*.sql"))


def applied_versions(db: Database) -> set[str]:
    _ensure_migrations_table(db)
    rows = db.connection.execute("SELECT version FROM schema_migrations").fetchall()
    return {row[0] for row in rows}


def migrate(db: Database, *, migrations_dir: Path = MIGRATIONS_DIR) -> List[str]:
    """Apply every pending migration. Returns the versions applied this call."""
    _ensure_migrations_table(db)
    done = applied_versions(db)
    conn = db.connection
    newly_applied: List[str] = []

    for path in discover_migrations(migrations_dir):
        version = path.stem  # e.g. "001_initial_schema"
        if version in done:
            continue

        statements = _split_statements(path.read_text(encoding="utf-8"))
        conn.execute("PRAGMA foreign_keys = OFF")
        try:
            conn.execute("BEGIN")
            for stmt in statements:
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (version, utcnow_iso()),
            )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.execute("PRAGMA foreign_keys = ON")

        newly_applied.append(version)

    return newly_applied
