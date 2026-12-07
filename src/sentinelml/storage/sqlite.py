"""SQLite snapshot storage for one investigation."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path


def save(path: Path, alerts: list[dict]) -> None:
    """Atomically replace the alert snapshot, including an empty result."""
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)"
        )
        conn.execute("DELETE FROM alerts")
        conn.executemany(
            "INSERT INTO alerts(payload) VALUES (?)",
            [(json.dumps(item),) for item in alerts],
        )


def load(path: Path) -> list[dict]:
    """Read the last completed detection snapshot in insertion order."""
    if not path.exists():
        return []
    with closing(sqlite3.connect(path)) as conn:
        return [
            json.loads(row[0])
            for row in conn.execute("SELECT payload FROM alerts ORDER BY id")
        ]
