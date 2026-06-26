import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    page TEXT NOT NULL,
    ip TEXT NOT NULL,
    list_name TEXT NOT NULL,
    list_item_id TEXT,
    requester_phone TEXT NOT NULL,
    requester_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE(page, ip)
);

CREATE INDEX IF NOT EXISTS idx_grants_expires_at ON grants(expires_at);
CREATE INDEX IF NOT EXISTS idx_grants_revoked_at ON grants(revoked_at);
"""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value)


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.init()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA)

    def upsert_grant(
        self,
        *,
        page: str,
        ip: str,
        list_name: str,
        list_item_id: str | None,
        requester_phone: str,
        requester_name: str,
        expires_at: datetime,
    ) -> None:
        now = iso(utcnow())
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO grants (
                    page, ip, list_name, list_item_id, requester_phone, requester_name,
                    created_at, expires_at, revoked_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT(page, ip) DO UPDATE SET
                    list_name = excluded.list_name,
                    list_item_id = excluded.list_item_id,
                    requester_phone = excluded.requester_phone,
                    requester_name = excluded.requester_name,
                    expires_at = excluded.expires_at,
                    revoked_at = NULL
                """,
                (
                    page,
                    ip,
                    list_name,
                    list_item_id,
                    requester_phone,
                    requester_name,
                    now,
                    iso(expires_at),
                ),
            )

    def expired_active_grants(self) -> list[sqlite3.Row]:
        now = iso(utcnow())
        with self.connect() as conn:
            return list(
                conn.execute(
                    """
                    SELECT * FROM grants
                    WHERE revoked_at IS NULL AND expires_at <= ?
                    ORDER BY expires_at ASC
                    """,
                    (now,),
                )
            )

    def mark_revoked(self, grant_id: int) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE grants SET revoked_at = ? WHERE id = ?", (iso(utcnow()), grant_id))
