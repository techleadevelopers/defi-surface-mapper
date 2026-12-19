"""Pluggable persistence while preserving the existing JSONL helpers."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from abc import ABC, abstractmethod
from contextlib import contextmanager
from typing import Any, Iterable

from .phase2.wallet_hardening import redact_secrets


def _payload(record: Any) -> dict[str, Any]:
    payload = record.to_dict() if hasattr(record, "to_dict") else record
    return redact_secrets(payload)


class Storage(ABC):
    @abstractmethod
    def append(self, collection: str, record: Any) -> None:
        raise NotImplementedError

    @abstractmethod
    def write(self, collection: str, records: Iterable[Any]) -> int:
        raise NotImplementedError

    @abstractmethod
    def read(self, collection: str) -> list[dict[str, Any]]:
        raise NotImplementedError

    @abstractmethod
    def cache_get(self, key: str, ttl: int) -> Any | None:
        raise NotImplementedError

    @abstractmethod
    def cache_set(self, key: str, value: Any) -> None:
        raise NotImplementedError


class JsonlStorage(Storage):
    def __init__(self, root: str = ".") -> None:
        self.root = root
        self._cache: dict[str, tuple[float, Any]] = {}

    def _path(self, collection: str) -> str:
        return collection if os.path.isabs(collection) else os.path.join(self.root, collection)

    def append(self, collection: str, record: Any) -> None:
        path = self._path(collection)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(_payload(record), ensure_ascii=False) + "\n")
            handle.flush()

    def write(self, collection: str, records: Iterable[Any]) -> int:
        path = self._path(collection)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        count = 0
        with open(path, "w", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps(_payload(record), ensure_ascii=False) + "\n")
                count += 1
        return count

    def read(self, collection: str) -> list[dict[str, Any]]:
        path = self._path(collection)
        if not os.path.exists(path):
            return []
        with open(path, "r", encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def cache_get(self, key: str, ttl: int) -> Any | None:
        item = self._cache.get(key)
        if item and time.time() - item[0] < ttl:
            return item[1]
        return None

    def cache_set(self, key: str, value: Any) -> None:
        self._cache[key] = (time.time(), value)


class SqliteStorage(Storage):
    def __init__(self, path: str = "defi_recon.db") -> None:
        self.path = path
        self._initialize()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS recon (id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS documented_vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT, record_id TEXT, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS incident_cache (cache_key TEXT PRIMARY KEY, fetched_at REAL NOT NULL, payload TEXT NOT NULL);
            """)

    @staticmethod
    def _record_id(record: dict[str, Any]) -> str | None:
        value = record.get("id") or record.get("protocol_id")
        return str(value) if value is not None else None

    @staticmethod
    def _append_documents(connection: sqlite3.Connection, record_id: str | None,
                           item: dict[str, Any]) -> None:
        for vulnerability in item.get("documented_vulnerabilities", []) or []:
            connection.execute(
                "INSERT INTO documented_vulnerabilities (record_id, payload) VALUES (?, ?)",
                (record_id, json.dumps(vulnerability, ensure_ascii=False)),
            )

    def append(self, collection: str, record: Any) -> None:
        item = _payload(record)
        with self._connect() as connection:
            connection.execute(f"INSERT INTO {collection} (record_id, payload) VALUES (?, ?)",
                               (self._record_id(item), json.dumps(item, ensure_ascii=False)))
            self._append_documents(connection, self._record_id(item), item)

    def write(self, collection: str, records: Iterable[Any]) -> int:
        items = [_payload(record) for record in records]
        with self._connect() as connection:
            connection.execute(f"DELETE FROM {collection}")
            if collection == "recon" or collection == "findings":
                connection.execute("DELETE FROM documented_vulnerabilities")
            for item in items:
                connection.execute(f"INSERT INTO {collection} (record_id, payload) VALUES (?, ?)",
                                   (self._record_id(item), json.dumps(item, ensure_ascii=False)))
                self._append_documents(connection, self._record_id(item), item)
        return len(items)

    def read(self, collection: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(f"SELECT payload FROM {collection} ORDER BY id").fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def cache_get(self, key: str, ttl: int) -> Any | None:
        with self._connect() as connection:
            row = connection.execute("SELECT fetched_at, payload FROM incident_cache WHERE cache_key = ?",
                                     (key,)).fetchone()
            if not row:
                return None
            if time.time() - row["fetched_at"] >= ttl:
                connection.execute("DELETE FROM incident_cache WHERE cache_key = ?", (key,))
                return None
            return json.loads(row["payload"])

    def cache_set(self, key: str, value: Any) -> None:
        with self._connect() as connection:
            connection.execute("INSERT OR REPLACE INTO incident_cache (cache_key, fetched_at, payload) VALUES (?, ?, ?)",
                               (key, time.time(), json.dumps(value, ensure_ascii=False)))


class PostgresStorage(Storage):
    """Optional backend; psycopg2 is intentionally not a base dependency."""
    def __init__(self, database_url: str | None = None) -> None:
        self.database_url = database_url or os.environ.get("DATABASE_URL", "")
        if not self.database_url:
            raise RuntimeError("DATABASE_URL is required for PostgresStorage")
        try:
            import psycopg2
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("psycopg2 is required for PostgresStorage") from exc
        self._psycopg2 = psycopg2
        self._initialize()

    def _connect(self):
        return self._psycopg2.connect(self.database_url)

    def _initialize(self) -> None:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS recon (id BIGSERIAL PRIMARY KEY, record_id TEXT, payload JSONB NOT NULL);
                CREATE TABLE IF NOT EXISTS findings (id BIGSERIAL PRIMARY KEY, record_id TEXT, payload JSONB NOT NULL);
                CREATE TABLE IF NOT EXISTS documented_vulnerabilities (id BIGSERIAL PRIMARY KEY, record_id TEXT, payload JSONB NOT NULL);
                CREATE TABLE IF NOT EXISTS incident_cache (cache_key TEXT PRIMARY KEY, fetched_at DOUBLE PRECISION NOT NULL, payload JSONB NOT NULL);
            """)

    @staticmethod
    def _record_id(item: dict[str, Any]) -> str | None:
        value = item.get("id") or item.get("protocol_id")
        return str(value) if value is not None else None

    def _append_documents(self, cursor, record_id: str | None, item: dict[str, Any]) -> None:
        for vulnerability in item.get("documented_vulnerabilities", []) or []:
            cursor.execute(
                "INSERT INTO documented_vulnerabilities (record_id, payload) VALUES (%s, %s)",
                (record_id, json.dumps(vulnerability)),
            )

    def append(self, collection: str, record: Any) -> None:
        item = _payload(record)
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute(f"INSERT INTO {collection} (record_id, payload) VALUES (%s, %s)",
                           (self._record_id(item), json.dumps(item)))
            self._append_documents(cursor, self._record_id(item), item)

    def write(self, collection: str, records: Iterable[Any]) -> int:
        items = [_payload(record) for record in records]
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute(f"DELETE FROM {collection}")
            for item in items:
                cursor.execute(f"INSERT INTO {collection} (record_id, payload) VALUES (%s, %s)",
                               (self._record_id(item), json.dumps(item)))
                self._append_documents(cursor, self._record_id(item), item)
        return len(items)

    def read(self, collection: str) -> list[dict[str, Any]]:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute(f"SELECT payload FROM {collection} ORDER BY id")
            return [row[0] for row in cursor.fetchall()]

    def cache_get(self, key: str, ttl: int) -> Any | None:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("SELECT fetched_at, payload FROM incident_cache WHERE cache_key = %s", (key,))
            row = cursor.fetchone()
            if not row or time.time() - row[0] >= ttl:
                if row:
                    cursor.execute("DELETE FROM incident_cache WHERE cache_key = %s", (key,))
                return None
            return row[1]

    def cache_set(self, key: str, value: Any) -> None:
        with self._connect() as connection, connection.cursor() as cursor:
            cursor.execute("""INSERT INTO incident_cache (cache_key, fetched_at, payload)
                           VALUES (%s, %s, %s) ON CONFLICT (cache_key) DO UPDATE SET
                           fetched_at = EXCLUDED.fetched_at, payload = EXCLUDED.payload""",
                           (key, time.time(), json.dumps(value)))


def get_storage(kind: str | None = None, env: dict[str, str] | None = None) -> Storage:
    env = env or os.environ
    selected = (kind or env.get("DEFI_RECON_STORAGE", "jsonl")).lower()
    if selected == "jsonl":
        return JsonlStorage()
    if selected == "sqlite":
        return SqliteStorage(env.get("DEFI_RECON_SQLITE_PATH", "defi_recon.db"))
    if selected == "postgres":
        return PostgresStorage(env.get("DATABASE_URL", ""))
    raise ValueError(f"Unsupported storage backend: {selected}")


def append_jsonl(path: str, record: Any) -> None:
    JsonlStorage().append(path, record)


def write_jsonl(path: str, records: Iterable[Any]) -> int:
    return JsonlStorage().write(path, records)


def load_jsonl(path: str) -> list[dict]:
    return JsonlStorage().read(path)
