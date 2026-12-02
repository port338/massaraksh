"""massaraksh — детекторы чувствительных данных.

Слой из трёх частей:
1. regex-правила (быстрые, без зависимостей) — почта, телефоны, карты, IBAN,
   ключи API, IP, российские ИНН/СНИЛС/паспорт;
2. валидаторы (Луна для карт, контрольная сумма ИНН/СНИЛС);
3. опциональный NER через Presidio, если он установлен (`pip install ".[ner]"`).

Функция `detect()` возвращает список сущностей с типом, значением и позицией.
Значения нигде не логируются — только типы и количество.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

# --- типы сущностей ---------------------------------------------------------

EMAIL = "EMAIL"
PHONE = "PHONE"
CARD = "CARD"
IBAN = "IBAN"
IP = "IP"
API_KEY = "API_KEY"
PERSON = "PERSON"
PASSPORT_RU = "PASSPORT_RU"
INN_RU = "INN_RU"
SNILS_RU = "SNILS_RU"
SECRET = "SECRET"

DEFAULT_TYPES = (
    EMAIL, PHONE, CARD, IBAN, IP, API_KEY, PASSPORT_RU, INN_RU, SNILS_RU, SECRET,
)


@dataclass(frozen=True)
class Entity:
    type: str
    value: str
    start: int
    end: int


# --- валидаторы -------------------------------------------------------------

def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def inn_ok(value: str) -> bool:
    """Контрольные суммы ИНН 10 и 12 знаков."""
    digits = [int(c) for c in value if c.isdigit()]
    if len(digits) == 10:
        weights = [2, 4, 10, 3, 5, 9, 4, 6, 8]
        control = sum(d * w for d, w in zip(digits, weights)) % 11 % 10
        return control == digits[9]
    if len(digits) == 12:
        w1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        w2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
        c1 = sum(d * w for d, w in zip(digits, w1)) % 11 % 10
        c2 = sum(d * w for d, w in zip(digits, w2)) % 11 % 10
        return c1 == digits[10] and c2 == digits[11]
    return False


def snils_ok(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if len(digits) != 11:
        return False
    total = sum(d * (9 - i) for i, d in enumerate(digits[:9]))
    control = total % 101 if total > 101 else total
    if control in (100, 101):
        control = 0
    return control == digits[9] * 10 + digits[10]


# --- regex-правила ----------------------------------------------------------

# Порядок важен: более специфичные шаблоны идут раньше.
_RULES: list[tuple[str, re.Pattern[str]]] = [
    (API_KEY, re.compile(
        r"\b(?:sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}"
        r"|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,}"
        r"|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
    (SECRET, re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*"
        r"[\"']?([^\s\"',;]{4,})[\"']?")),
    (EMAIL, re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    (IBAN, re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    (CARD, re.compile(r"\b(?:\d[ \-]?){13,19}\b")),
    (IP, re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    (PHONE, re.compile(r"(?<![\w+])(?:\+?\d{1,3}[ \-]?)?(?:\(?\d{2,4}\)?[ \-]?){2,4}\d{2,4}(?![\w])")),
    # Паспорт РФ: серия и номер разделены пробелом или знаком «№».
    # Без разделителя шаблон ловил бы любой 10-значный ИНН.
    (PASSPORT_RU, re.compile(r"\b\d{2}\s\d{2}\s?№?\s?\d{6}\b|\b\d{2}\s?\d{2}\s?№\s?\d{6}\b")),
    (SNILS_RU, re.compile(r"\b\d{3}-\d{3}-\d{3}\s?\d{2}\b")),
    (INN_RU, re.compile(r"\b\d{10}\b|\b\d{12}\b")),
]


def _spans_from_regex(text: str) -> list[Entity]:
    found: list[Entity] = []
    for etype, pattern in _RULES:
        for m in pattern.finditer(text):
            raw = m.group(0)
            start, end = m.start(), m.end()
            if etype == SECRET:
                # маскируем только само значение, а не «password:»
                if m.lastindex:
                    raw = m.group(1)
                    start = m.start(1)
                    end = m.end(1)
            if etype == CARD and not luhn_ok(raw):
                continue
            if etype == INN_RU and not inn_ok(raw):
                continue
            if etype == SNILS_RU and not snils_ok(raw):
                continue
            if etype == PHONE:
                digits = re.sub(r"\D", "", raw)
                if not 10 <= len(digits) <= 15:
                    continue
                if text[max(0, start - 1):start] in "+" and len(digits) < 11:
                    continue
            if etype == IBAN and not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", raw.replace(" ", "")):
                continue
            found.append(Entity(etype, raw, start, end))
    return found


def _presidio_entities(text: str, language: str = "en") -> list[Entity]:
    """NER через Presidio, если он установлен. Молча возвращает [] иначе."""
    try:
        from .ner import get_analyzer
    except Exception:
        return []
    analyzer = get_analyzer(language)
    if analyzer is None:
        return []
    try:
        results = analyzer.analyze(text=text, language=language)
    except Exception:
        return []
    mapping = {"PERSON": PERSON, "EMAIL_ADDRESS": EMAIL, "PHONE_NUMBER": PHONE,
               "CREDIT_CARD": CARD, "IP_ADDRESS": IP, "IBAN_CODE": IBAN,
               "RU_PERSON": PERSON}
    out = []
    for r in results:
        etype = mapping.get(r.entity_type)
        if not etype:
            continue
        out.append(Entity(etype, text[r.start:r.end], r.start, r.end))
    return out


def _dedupe(entities: Iterable[Entity]) -> list[Entity]:
    """Убирает перекрытия: приоритет у более длинного и более специфичного совпадения."""
    # Чем выше приоритет, тем раньше тип проверяется при равной длине совпадения.
    priority = {SNILS_RU: 0, CARD: 0, IBAN: 0, PASSPORT_RU: 0, API_KEY: 0,
                SECRET: 0, EMAIL: 1, IP: 1, INN_RU: 2, PHONE: 3}
    ordered = sorted(entities, key=lambda e: (e.start, -(e.end - e.start),
                                              priority.get(e.type, 9)))
    result: list[Entity] = []
    for e in ordered:
        if result and e.start < result[-1].end:
            # пересечение: оставляем более длинное
            if (e.end - e.start) > (result[-1].end - result[-1].start):
                result[-1] = e
            continue
        result.append(e)
    return result


def merge_person_spans(text: str, entities: list[Entity]) -> list[Entity]:
    """Склеивает соседние PERSON-спаны: «Иван» + «Петров» → «Иван Петров».

    NER иногда режет имя на части; если маскировать их по отдельности, получаются
    два разных псевдонима для одного человека и модель теряет связность.
    """
    merged: list[Entity] = []
    for e in entities:
        if (merged and e.type == PERSON and merged[-1].type == PERSON
                and text[merged[-1].end:e.start].strip() == ""):
            prev = merged[-1]
            merged[-1] = Entity(PERSON, text[prev.start:e.end], prev.start, e.end)
        else:
            merged.append(e)
    return merged


def detect(text: str, types: Iterable[str] | None = None, use_ner: bool = True,
           language: str = "en") -> list[Entity]:
    """Находит сущности в тексте. Возвращает отсортированный список без пересечений."""
    allowed = set(types) if types else set(DEFAULT_TYPES) | {PERSON}
    entities = [e for e in _spans_from_regex(text) if e.type in allowed]
    if use_ner and PERSON in allowed:
        entities += [e for e in _presidio_entities(text, language) if e.type in allowed]
    return merge_person_spans(text, _dedupe(entities))
