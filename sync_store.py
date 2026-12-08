"""SQLite state store for per-user sync credentials, book links, and conflict holds."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "bridge.db"

_lock = threading.RLock()


def _connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with _lock, _connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS user_accounts (
                user_key TEXT PRIMARY KEY,
                display_name TEXT,
                email TEXT,
                kindle_email TEXT,
                kindle_auth_json TEXT,
                kindle_device_name TEXT,
                storyteller_token TEXT,
                storyteller_url TEXT DEFAULT 'http://storyteller:8001',
                kosync_user TEXT,
                kosync_pass_md5 TEXT,
                conflict_policy TEXT DEFAULT 'latest',
                sync_enabled INTEGER DEFAULT 1,
                onboarding_done INTEGER DEFAULT 0,
                uses_kindle INTEGER DEFAULT 0,
                uses_storyteller INTEGER DEFAULT 0,
                uses_koreader INTEGER DEFAULT 0,
                auto_send_kindle INTEGER DEFAULT 0,
                updated_at REAL
            );

            CREATE TABLE IF NOT EXISTS book_sync_links (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_key TEXT NOT NULL,
                storyteller_uuid TEXT NOT NULL,
                title TEXT NOT NULL,
                author TEXT DEFAULT '',
                epub_path TEXT DEFAULT '',
                kindle_asin TEXT DEFAULT '',
                kindle_guid TEXT DEFAULT '',
                kosync_hash TEXT DEFAULT '',
                total_chars INTEGER DEFAULT 0,
                last_kindle_loc INTEGER,
                last_kindle_sync_token TEXT,
                last_storyteller_prog REAL,
                last_storyteller_ts INTEGER,
                last_kosync_prog REAL,
                last_kosync_ts INTEGER,
                pending_conflict_json TEXT,
                last_synced_at REAL,
                enabled INTEGER DEFAULT 1,
                UNIQUE(user_key, storyteller_uuid)
            );
            """
        )
        # Safe migrations for existing DBs
        existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(user_accounts)").fetchall()}
        for col, ddl in [
            ("onboarding_done", "INTEGER DEFAULT 0"),
            ("uses_kindle", "INTEGER DEFAULT 0"),
            ("uses_storyteller", "INTEGER DEFAULT 0"),
            ("uses_koreader", "INTEGER DEFAULT 0"),
            ("auto_send_kindle", "INTEGER DEFAULT 0"),
            ("stk_client_json", "TEXT"),
            ("kindle_library_json", "TEXT"),
            ("kindle_library_cached_at", "REAL DEFAULT 0"),
        ]:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE user_accounts ADD COLUMN {col} {ddl}")


def get_user_account(user_key: str) -> Optional[Dict[str, Any]]:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM user_accounts WHERE user_key = ?", (user_key,)
        ).fetchone()
        return dict(row) if row else None


def list_sync_enabled_users() -> List[Dict[str, Any]]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM user_accounts
            WHERE sync_enabled = 1
              AND email IS NOT NULL AND email != ''
              AND (kindle_auth_json IS NOT NULL OR kosync_user IS NOT NULL)
            """
        ).fetchall()
        return [dict(r) for r in rows]


def upsert_user_account(user_key: str, **fields: Any) -> Dict[str, Any]:
    allowed = {
        "display_name",
        "email",
        "kindle_email",
        "kindle_auth_json",
        "kindle_device_name",
        "storyteller_token",
        "storyteller_url",
        "kosync_user",
        "kosync_pass_md5",
        "conflict_policy",
        "sync_enabled",
        "onboarding_done",
        "uses_kindle",
        "uses_storyteller",
        "uses_koreader",
        "auto_send_kindle",
        "stk_client_json",
        "kindle_library_json",
        "kindle_library_cached_at",
    }
    clean = {k: v for k, v in fields.items() if k in allowed}
    clean["updated_at"] = time.time()

    with _lock, _connect() as conn:
        existing = conn.execute(
            "SELECT user_key FROM user_accounts WHERE user_key = ?", (user_key,)
        ).fetchone()
        if existing:
            set_clause = ", ".join(f"{k} = ?" for k in clean)
            conn.execute(
                f"UPDATE user_accounts SET {set_clause} WHERE user_key = ?",
                (*clean.values(), user_key),
            )
        else:
            cols = ["user_key", *clean.keys()]
            placeholders = ", ".join("?" for _ in cols)
            conn.execute(
                f"INSERT INTO user_accounts ({', '.join(cols)}) VALUES ({placeholders})",
                (user_key, *clean.values()),
            )
        row = conn.execute(
            "SELECT * FROM user_accounts WHERE user_key = ?", (user_key,)
        ).fetchone()
        return dict(row)


def list_book_links(user_key: str) -> List[Dict[str, Any]]:
    with _lock, _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM book_sync_links WHERE user_key = ? ORDER BY title COLLATE NOCASE",
            (user_key,),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if d.get("pending_conflict_json"):
                try:
                    d["pending_conflict"] = json.loads(d["pending_conflict_json"])
                except Exception:
                    d["pending_conflict"] = None
            else:
                d["pending_conflict"] = None
            out.append(d)
        return out


def get_book_link(user_key: str, link_id: int) -> Optional[Dict[str, Any]]:
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT * FROM book_sync_links WHERE user_key = ? AND id = ?",
            (user_key, link_id),
        ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["pending_conflict"] = (
            json.loads(d["pending_conflict_json"]) if d.get("pending_conflict_json") else None
        )
        return d


def upsert_book_link(user_key: str, storyteller_uuid: str, **fields: Any) -> Dict[str, Any]:
    allowed = {
        "title",
        "author",
        "epub_path",
        "kindle_asin",
        "kindle_guid",
        "kosync_hash",
        "total_chars",
        "last_kindle_loc",
        "last_kindle_sync_token",
        "last_storyteller_prog",
        "last_storyteller_ts",
        "last_kosync_prog",
        "last_kosync_ts",
        "pending_conflict_json",
        "last_synced_at",
        "enabled",
    }
    clean = {k: v for k, v in fields.items() if k in allowed}

    with _lock, _connect() as conn:
        existing = conn.execute(
            "SELECT id FROM book_sync_links WHERE user_key = ? AND storyteller_uuid = ?",
            (user_key, storyteller_uuid),
        ).fetchone()
        if existing:
            if clean:
                set_clause = ", ".join(f"{k} = ?" for k in clean)
                conn.execute(
                    f"UPDATE book_sync_links SET {set_clause} WHERE id = ?",
                    (*clean.values(), existing["id"]),
                )
            link_id = existing["id"]
        else:
            clean.setdefault("title", "Untitled")
            cols = ["user_key", "storyteller_uuid", *clean.keys()]
            placeholders = ", ".join("?" for _ in cols)
            cur = conn.execute(
                f"INSERT INTO book_sync_links ({', '.join(cols)}) VALUES ({placeholders})",
                (user_key, storyteller_uuid, *clean.values()),
            )
            link_id = cur.lastrowid
        row = conn.execute("SELECT * FROM book_sync_links WHERE id = ?", (link_id,)).fetchone()
        return dict(row)


def delete_book_link(user_key: str, link_id: int) -> bool:
    with _lock, _connect() as conn:
        cur = conn.execute(
            "DELETE FROM book_sync_links WHERE user_key = ? AND id = ?",
            (user_key, link_id),
        )
        return cur.rowcount > 0


init_db()
