"""Маскирование запроса и обратное восстановление ответа.

Отдельный модуль, чтобы логика работала и в прокси, и в CLI, и в тестах.

Ключевая тонкость — потоковые ответы: токен ``[[PERSON_7f3a]]`` может прийти
разрезанным на два-три чанка. Поэтому восстановитель держит «хвост» длиной
MAX_TOKEN_LEN и не отдаёт наружу текст, который ещё может оказаться началом токена.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

from .detect import Entity, detect
from .vault import MAX_TOKEN_LEN, TOKEN_PREFIX, TOKEN_SUFFIX, Vault

# Токен в ответе модели может прийти без скобок: «[[EMAIL_1a2b]]» → «EMAIL_1a2b».
# Поэтому ищем оба варианта и подставляем значение только если такой токен есть в vault.
TOKEN_RE = re.compile(r"(?:" + re.escape(TOKEN_PREFIX) + r")?[A-Z][A-Z_]{1,15}_[0-9a-f]{4,12}(?:" + re.escape(TOKEN_SUFFIX) + r")?")
# Хвост, который может оказаться недописанным токеном без скобок:
# либо уже есть hex-часть, либо тип закончился ровно на подчёркивании.
KNOWN_TYPES = ("EMAIL|PHONE|CARD|IBAN|IP|API_KEY|PERSON|PASSPORT_RU|INN_RU|SNILS_RU|SECRET")
BARE_TOKEN_TAIL = re.compile(r"(?:[A-Z][A-Z_]{1,15}_[0-9a-f]{1,12}|(?:" + KNOWN_TYPES + r")_)$")


@dataclass
class MaskResult:
    text: str
    entities: list[Entity] = field(default_factory=list)
    tokens: dict[str, str] = field(default_factory=dict)  # token -> type

    @property
    def count(self) -> int:
        return len(self.entities)


def mask_text(text: str, session_id: str, vault: Vault, *,
              types: Iterable[str] | None = None, use_ner: bool = True,
              language: str = "en", actions: dict[str, str] | None = None) -> MaskResult:
    """Заменяет найденные сущности токенами.

    actions: тип -> "tokenize" (по умолчанию) | "redact" | "allow".
    """
    actions = actions or {}
    entities = detect(text, types=types, use_ner=use_ner, language=language)
    out: list[str] = []
    cursor = 0
    used: list[Entity] = []
    tokens: dict[str, str] = {}
    for e in entities:
        action = actions.get(e.type, "tokenize")
        if action == "allow":
            continue
        out.append(text[cursor:e.start])
        if action == "redact":
            out.append(f"[{e.type}]")
        else:
            token = vault.tokenize(e.type, e.value, session_id)
            out.append(token)
            tokens[token] = e.type
        cursor = e.end
        used.append(e)
    out.append(text[cursor:])
    return MaskResult("".join(out), used, tokens)


def restore_text(text: str, session_id: str, vault: Vault) -> str:
    """Подставляет настоящие значения вместо токенов (непотоковый случай)."""
    def _sub(m: re.Match[str]) -> str:
        raw = m.group(0)
        bare = raw.strip("[]")
        for candidate in (raw, f"{TOKEN_PREFIX}{bare}{TOKEN_SUFFIX}"):
            value = vault.lookup(candidate, session_id)
            if value is not None:
                return value
        return raw
    return TOKEN_RE.sub(_sub, text)


class StreamRestorer:
    """Восстанавливает значения в потоке, не разрезая токены.

    Использование::

        sr = StreamRestorer(session_id, vault)
        for chunk in stream:
            out = sr.feed(chunk)
            if out:
                send(out)
        tail = sr.flush()
    """

    def __init__(self, session_id: str, vault: Vault) -> None:
        self.session_id = session_id
        self.vault = vault
        self._buf = ""

    def feed(self, chunk: str) -> str:
        self._buf += chunk
        # Держим только то, что действительно может оказаться началом токена:
        # незакрытый «[[…» или одиночную «[» в конце чанка.
        start = self._buf.rfind(TOKEN_PREFIX)
        if start != -1 and TOKEN_SUFFIX not in self._buf[start:]:
            if len(self._buf) - start < MAX_TOKEN_LEN:
                head, self._buf = self._buf[:start], self._buf[start:]
            else:
                # слишком длинный «незакрытый токен» — это просто текст
                head, self._buf = self._buf, ""
        elif self._buf.endswith("["):
            head, self._buf = self._buf[:-1], self._buf[-1:]
        elif BARE_TOKEN_TAIL.search(self._buf):
            # хвост похож на недописанный токен без скобок — придержим его
            m = BARE_TOKEN_TAIL.search(self._buf)
            cut = m.start()
            head, self._buf = self._buf[:cut], self._buf[cut:]
        else:
            head, self._buf = self._buf, ""
        return restore_text(head, self.session_id, self.vault)

    def flush(self) -> str:
        head, self._buf = self._buf, ""
        return restore_text(head, self.session_id, self.vault)


def restore_deep(obj, session_id: str, vault: Vault):
    """Рекурсивно восстанавливает строки в JSON-подобной структуре (tool_calls и пр.)."""
    if isinstance(obj, str):
        return restore_text(obj, session_id, vault)
    if isinstance(obj, list):
        return [restore_deep(x, session_id, vault) for x in obj]
    if isinstance(obj, dict):
        return {k: restore_deep(v, session_id, vault) for k, v in obj.items()}
    return obj


def mask_messages(messages: list[dict], session_id: str, vault: Vault, **kwargs) -> tuple[list[dict], int]:
    """Маскирует все текстовые поля сообщений ChatGPT-формата."""
    total = 0
    out: list[dict] = []
    for msg in messages:
        new = dict(msg)
        content = new.get("content")
        if isinstance(content, str):
            res = mask_text(content, session_id, vault, **kwargs)
            new["content"] = res.text
            total += res.count
        elif isinstance(content, list):
            parts = []
            for part in content:
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    res = mask_text(part["text"], session_id, vault, **kwargs)
                    p = dict(part)
                    p["text"] = res.text
                    parts.append(p)
                    total += res.count
                else:
                    parts.append(part)
            new["content"] = parts
        # tool calls: аргументы — обычная строка JSON
        if isinstance(new.get("tool_calls"), list):
            calls = []
            for call in new["tool_calls"]:
                call = dict(call)
                fn = dict(call.get("function") or {})
                if isinstance(fn.get("arguments"), str):
                    res = mask_text(fn["arguments"], session_id, vault, **kwargs)
                    fn["arguments"] = res.text
                    total += res.count
                call["function"] = fn
                calls.append(call)
            new["tool_calls"] = calls
        out.append(new)
    return out, total
