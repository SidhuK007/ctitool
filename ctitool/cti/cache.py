from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import Any, Dict, Optional


class Cache:
    def __init__(self, db_path: str):
        self.db_path = os.path.expanduser(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._disabled = False
        self._init()

    def disable(self) -> None:
        self._disabled = True

    def _init(self):
        with sqlite3.connect(self.db_path) as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS cache (
                    provider TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    artifact TEXT NOT NULL,
                    fetched_at INTEGER NOT NULL,
                    response_json TEXT NOT NULL,
                    PRIMARY KEY(provider, artifact_type, artifact)
                )
                """
            )
            con.commit()

    def get(self, provider: str, artifact_type: str, artifact: str, ttl_seconds: int) -> Optional[Dict[str, Any]]:
        if self._disabled:
            return None
        now = int(time.time())
        with sqlite3.connect(self.db_path) as con:
            row = con.execute(
                "SELECT fetched_at, response_json FROM cache WHERE provider=? AND artifact_type=? AND artifact=?",
                (provider, artifact_type, artifact),
            ).fetchone()
        if not row:
            return None
        fetched_at, response_json = row
        if now - int(fetched_at) > ttl_seconds:
            return None
        try:
            return json.loads(response_json)
        except Exception:
            return None

    def set(self, provider: str, artifact_type: str, artifact: str, response: Dict[str, Any]) -> None:
        if self._disabled:
            return
        payload = json.dumps(response, ensure_ascii=False)
        with sqlite3.connect(self.db_path) as con:
            con.execute(
                "INSERT OR REPLACE INTO cache(provider, artifact_type, artifact, fetched_at, response_json) VALUES (?,?,?,?,?)",
                (provider, artifact_type, artifact, int(time.time()), payload),
            )
            con.commit()
        def purge(self, provider: str | None = None) -> None:
            if self._disabled:
                return

            with sqlite3.connect(self.db_path) as con:
                if provider:
                    con.execute("DELETE FROM cache WHERE provider = ?", (provider,))
                else:
                    con.execute("DELETE FROM cache")
                con.commit()

