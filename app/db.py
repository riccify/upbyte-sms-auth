import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    page TEXT NOT NULL,
    account_slug TEXT,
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

CREATE TABLE IF NOT EXISTS pending_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    page TEXT NOT NULL,
    ip TEXT NOT NULL,
    code_hash TEXT NOT NULL UNIQUE,
    requester_phone TEXT NOT NULL,
    requester_name TEXT NOT NULL,
    access_expires_at TEXT NOT NULL,
    code_expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_pending_codes_code_hash ON pending_codes(code_hash);
CREATE INDEX IF NOT EXISTS idx_pending_codes_expires_at ON pending_codes(code_expires_at);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cloudflare_accounts (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    account_id TEXT NOT NULL,
    api_token TEXT NOT NULL,
    list_name TEXT NOT NULL DEFAULT 'allow_upbyte',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protected_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_slug TEXT NOT NULL,
    hostname TEXT NOT NULL UNIQUE,
    zone_id TEXT,
    ruleset_id TEXT,
    rule_id TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    FOREIGN KEY(account_slug) REFERENCES cloudflare_accounts(slug)
);

CREATE TABLE IF NOT EXISTS senders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT NOT NULL UNIQUE,
    totp_secret TEXT NOT NULL,
    setup_token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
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
            self._ensure_column(conn, "grants", "account_slug", "TEXT")

    def _ensure_column(self, conn: sqlite3.Connection, table: str, column: str, kind: str) -> None:
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")

    def get_setting(self, key: str) -> str | None:
        with self.connect() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else None

    def set_setting(self, key: str, value: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO app_settings (key, value)
                VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )

    def admin_password_hash(self) -> str | None:
        return self.get_setting("admin_password_hash")

    def set_admin_password_hash(self, value: str) -> None:
        self.set_setting("admin_password_hash", value)

    def list_cloudflare_accounts(self) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return list(conn.execute("SELECT * FROM cloudflare_accounts ORDER BY slug"))

    def get_cloudflare_account(self, slug: str) -> sqlite3.Row | None:
        with self.connect() as conn:
            return conn.execute(
                "SELECT * FROM cloudflare_accounts WHERE slug = ?",
                (slug,),
            ).fetchone()

    def upsert_cloudflare_account(
        self,
        *,
        slug: str,
        name: str,
        account_id: str,
        api_token: str,
        list_name: str,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO cloudflare_accounts (slug, name, account_id, api_token, list_name, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(slug) DO UPDATE SET
                    name = excluded.name,
                    account_id = excluded.account_id,
                    api_token = excluded.api_token,
                    list_name = excluded.list_name
                """,
                (slug, name, account_id, api_token, list_name, iso(utcnow())),
            )

    def list_protected_hosts(self) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return list(
                conn.execute(
                    """
                    SELECT protected_hosts.*, cloudflare_accounts.name AS account_name
                    FROM protected_hosts
                    JOIN cloudflare_accounts ON cloudflare_accounts.slug = protected_hosts.account_slug
                    ORDER BY protected_hosts.hostname
                    """
                )
            )

    def upsert_protected_host(
        self,
        *,
        account_slug: str,
        hostname: str,
        zone_id: str | None = None,
        ruleset_id: str | None = None,
        rule_id: str | None = None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO protected_hosts (
                    account_slug, hostname, zone_id, ruleset_id, rule_id, enabled, created_at
                )
                VALUES (?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(hostname) DO UPDATE SET
                    account_slug = excluded.account_slug,
                    zone_id = COALESCE(excluded.zone_id, protected_hosts.zone_id),
                    ruleset_id = COALESCE(excluded.ruleset_id, protected_hosts.ruleset_id),
                    rule_id = COALESCE(excluded.rule_id, protected_hosts.rule_id),
                    enabled = 1
                """,
                (account_slug, hostname, zone_id, ruleset_id, rule_id, iso(utcnow())),
            )

    def update_protected_host_rule(
        self,
        *,
        hostname: str,
        zone_id: str,
        ruleset_id: str,
        rule_id: str | None,
    ) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE protected_hosts
                SET zone_id = ?, ruleset_id = ?, rule_id = ?
                WHERE hostname = ?
                """,
                (zone_id, ruleset_id, rule_id, hostname),
            )

    def list_senders(self) -> list[sqlite3.Row]:
        with self.connect() as conn:
            return list(conn.execute("SELECT * FROM senders ORDER BY name, phone"))

    def get_sender_by_phone(self, phone: str) -> sqlite3.Row | None:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM senders WHERE phone = ?", (phone,)).fetchone()

    def get_sender_by_setup_token(self, setup_token: str) -> sqlite3.Row | None:
        with self.connect() as conn:
            return conn.execute(
                "SELECT * FROM senders WHERE setup_token = ?",
                (setup_token,),
            ).fetchone()

    def add_sender(self, *, name: str, phone: str, totp_secret: str, setup_token: str) -> None:
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO senders (name, phone, totp_secret, setup_token, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(phone) DO UPDATE SET
                    name = excluded.name,
                    totp_secret = excluded.totp_secret,
                    setup_token = excluded.setup_token
                """,
                (name, phone, totp_secret, setup_token, iso(utcnow())),
            )

    def seed_sender_if_empty(
        self,
        *,
        name: str,
        phone: str,
        totp_secret: str,
        setup_token: str,
    ) -> None:
        with self.connect() as conn:
            has_sender = conn.execute("SELECT 1 FROM senders LIMIT 1").fetchone()
            if not has_sender:
                conn.execute(
                    """
                    INSERT INTO senders (name, phone, totp_secret, setup_token, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (name, phone, totp_secret, setup_token, iso(utcnow())),
                )

    def upsert_grant(
        self,
        *,
        page: str,
        account_slug: str | None = None,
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
                    page, account_slug, ip, list_name, list_item_id, requester_phone, requester_name,
                    created_at, expires_at, revoked_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT(page, ip) DO UPDATE SET
                    account_slug = excluded.account_slug,
                    list_name = excluded.list_name,
                    list_item_id = excluded.list_item_id,
                    requester_phone = excluded.requester_phone,
                    requester_name = excluded.requester_name,
                    expires_at = excluded.expires_at,
                    revoked_at = NULL
                """,
                (
                    page,
                    account_slug,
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

    def active_grants(self) -> list[sqlite3.Row]:
        now = iso(utcnow())
        with self.connect() as conn:
            return list(
                conn.execute(
                    """
                    SELECT grants.*, cloudflare_accounts.name AS account_name
                    FROM grants
                    LEFT JOIN cloudflare_accounts
                      ON cloudflare_accounts.slug = COALESCE(grants.account_slug, grants.page)
                    WHERE grants.revoked_at IS NULL AND grants.expires_at > ?
                    ORDER BY grants.expires_at ASC
                    """,
                    (now,),
                )
            )

    def get_grant(self, grant_id: int) -> sqlite3.Row | None:
        with self.connect() as conn:
            return conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()

    def mark_revoked(self, grant_id: int) -> None:
        with self.connect() as conn:
            conn.execute("UPDATE grants SET revoked_at = ? WHERE id = ?", (iso(utcnow()), grant_id))

    def has_active_grant_for_ip(
        self,
        *,
        list_name: str,
        ip: str,
        account_slug: str | None = None,
        exclude_grant_id: int | None = None,
    ) -> bool:
        now = iso(utcnow())
        params: list[object] = [list_name, ip, now]
        clause = ""
        if account_slug is not None:
            clause += " AND COALESCE(account_slug, page) = ?"
            params.append(account_slug)
        if exclude_grant_id is not None:
            clause += " AND id != ?"
            params.append(exclude_grant_id)

        with self.connect() as conn:
            row = conn.execute(
                f"""
                SELECT 1 FROM grants
                WHERE revoked_at IS NULL
                  AND list_name = ?
                  AND ip = ?
                  AND expires_at > ?
                  {clause}
                LIMIT 1
                """,
                params,
            ).fetchone()
            return row is not None

    def create_pending_code(
        self,
        *,
        page: str,
        ip: str,
        code_hash: str,
        requester_phone: str,
        requester_name: str,
        access_expires_at: datetime,
        code_expires_at: datetime,
    ) -> None:
        now = iso(utcnow())
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO pending_codes (
                    page, ip, code_hash, requester_phone, requester_name,
                    access_expires_at, code_expires_at, created_at, used_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    page,
                    ip,
                    code_hash,
                    requester_phone,
                    requester_name,
                    iso(access_expires_at),
                    iso(code_expires_at),
                    now,
                ),
            )

    def get_active_pending_code(self, code_hash: str) -> sqlite3.Row | None:
        now = iso(utcnow())
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM pending_codes
                WHERE code_hash = ? AND used_at IS NULL AND code_expires_at > ?
                """,
                (code_hash, now),
            ).fetchone()
            return row

    def mark_pending_used(self, pending_id: int) -> None:
        with self.connect() as conn:
            conn.execute(
                "UPDATE pending_codes SET used_at = ? WHERE id = ?",
                (iso(utcnow()), pending_id),
            )
