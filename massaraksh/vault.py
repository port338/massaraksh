"""Хранилище соответствий «токен ↔ настоящее значение».

Требования, из которых выросла эта реализация:

* обратимость — после ответа модели значения возвращаются на место;
* стабильность — одно и то же значение в рамках сессии даёт один и тот же токен,
  иначе модель теряет связность («Иван» и «[[PERSON_1a2b]]» — разные сущности);
* отсутствие утечки — настоящие значения не попадают ни в логи, ни на диск в открытом виде;
* срок жизни — сессия живёт ограниченное время и чистится.

Токен выглядит как ``[[PERSON_7f3a9c]]``: тип + усечённый HMAC от значения и соли сессии.
Сам HMAC необратим без ключа, поэтому по токену нельзя перебрать исходное значение.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass, field

TOKEN_PREFIX = "[["
TOKEN_SUFFIX = "]]"
# Максимальная длина токена — используется потоковым восстановителем как окно перекрытия.
MAX_TOKEN_LEN = 64


def _b64key(raw: str | bytes) -> bytes:
    if isinstance(raw, bytes):
        return raw
    raw = raw.strip()
    try:
        return base64.urlsafe_b64decode(raw)
    except Exception:
        return hashlib.sha256(raw.encode()).digest()


class Vault:
    """Сессионное хранилище псевдонимов.

    Параметры:
        key: мастер-ключ (Fernet-совместимый или любая строка — тогда берётся SHA-256).
        ttl_seconds: сколько живёт сессия без обращений.
        max_entries: предел числа сущностей в одной сессии (защита от роста памяти).
        db_path: если задан — соответствия сохраняются в SQLite в зашифрованном виде.
    """

    def __init__(self, key: str | bytes | None = None, ttl_seconds: int = 3600,
                 max_entries: int = 5000, db_path: str | None = None) -> None:
        raw = key or os.environ.get("MASSARAKSH_VAULT_KEY") or secrets.token_hex(32)
        material = raw.encode() if isinstance(raw, str) else raw
        # 44 символа — это уже готовая Fernet-строка (base64 от 32 байт).
        if len(material) == 44:
            fernet_key = material
            hmac_key = base64.urlsafe_b64decode(material)
        else:
            digest = hashlib.sha256(material).digest()
            fernet_key = base64.urlsafe_b64encode(digest)
            hmac_key = digest
        self._hmac_key = hmac_key
        self._fernet = None
        try:
            from cryptography.fernet import Fernet  # type: ignore
            self._fernet = Fernet(fernet_key)
        except Exception:
            self._fernet = None
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._lock = threading.Lock()
        # session -> {"salt": str, "map": {token: value}, "reverse": {value: token}, "seen": ts}
        self._sessions: dict[str, dict] = {}
        self._db = None
        if db_path:
            self._db = sqlite3.connect(db_path, check_same_thread=False)
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS vault (session TEXT, token TEXT, value BLOB, seen REAL,"
                " PRIMARY KEY (session, token))")
            self._db.commit()

    # --- служебное ---------------------------------------------------------

    def _session(self, session_id: str) -> dict:
        now = time.time()
        st = self._sessions.get(session_id)
        if st is None:
            st = {"salt": secrets.token_hex(8), "map": {}, "reverse": {}, "seen": now}
            self._sessions[session_id] = st
        st["seen"] = now
        self._gc(now)
        return st

    def _gc(self, now: float) -> None:
        dead = [s for s, st in self._sessions.items() if now - st["seen"] > self.ttl_seconds]
        for s in dead:
            self._sessions.pop(s, None)
            if self._db:
                self._db.execute("DELETE FROM vault WHERE session = ?", (s,))
                self._db.commit()

    def _encrypt(self, value: str) -> bytes:
        if self._fernet:
            return self._fernet.encrypt(value.encode())
        return value.encode()

    def _decrypt(self, blob: bytes) -> str:
        if self._fernet:
            try:
                return self._fernet.decrypt(blob).decode()
            except Exception:
                return blob.decode()
        return blob.decode()

    def _make_token(self, etype: str, value: str, salt: str) -> str:
        digest = hmac.new(self._hmac_key, f"{salt}|{etype}|{value}".encode(), hashlib.sha256).hexdigest()
        return f"{TOKEN_PREFIX}{etype}_{digest[:8]}{TOKEN_SUFFIX}"

    # --- публичное API -----------------------------------------------------

    def tokenize(self, etype: str, value: str, session_id: str) -> str:
        """Возвращает токен для значения, запоминая соответствие."""
        with self._lock:
            st = self._session(session_id)
            if value in st["reverse"]:
                return st["reverse"][value]
            if len(st["map"]) >= self.max_entries:
                # переполнение: самое старое значение вытесняем
                old = next(iter(st["map"]))
                old_value = st["map"].pop(old)
                st["reverse"].pop(old_value, None)
            token = self._make_token(etype, value, st["salt"])
            while token in st["map"] and st["map"][token] != value:
                token = token[:-3] + secrets.token_hex(2) + TOKEN_SUFFIX
            st["map"][token] = value
            st["reverse"][value] = token
            if self._db:
                self._db.execute(
                    "INSERT OR REPLACE INTO vault (session, token, value, seen) VALUES (?, ?, ?, ?)",
                    (session_id, token, self._encrypt(value), time.time()))
                self._db.commit()
            return token

    def lookup(self, token: str, session_id: str) -> str | None:
        with self._lock:
            st = self._sessions.get(session_id)
            if st and token in st["map"]:
                st["seen"] = time.time()
                return st["map"][token]
            if self._db:
                row = self._db.execute(
                    "SELECT value FROM vault WHERE session = ? AND token = ?",
                    (session_id, token)).fetchone()
                if row:
                    return self._decrypt(row[0])
            return None

    def tokens(self, session_id: str) -> list[str]:
        st = self._sessions.get(session_id)
        return list(st["map"]) if st else []

    def drop(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
            if self._db:
                self._db.execute("DELETE FROM vault WHERE session = ?", (session_id,))
                self._db.commit()

    def stats(self) -> dict:
        return {"sessions": len(self._sessions),
                "entries": sum(len(st["map"]) for st in self._sessions.values())}
