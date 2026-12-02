"""Сборка NER-движка Presidio под конкретный язык.

Presidio по умолчанию поднимает английскую модель. Для русского нужен свой
NlpEngineProvider с моделью spaCy `ru_core_news_sm` — иначе `language="ru"`
падает с «No matching NLP engine found». Движок создаётся один раз и кешируется.
"""
from __future__ import annotations

import threading

_lock = threading.Lock()
_engines: dict[str, object] = {}


def get_analyzer(language: str = "ru"):
    """Возвращает AnalyzerEngine для языка или None, если NER недоступен."""
    with _lock:
        if language in _engines:
            return _engines[language]

    try:
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider
    except Exception:
        return None

    model = {"ru": "ru_core_news_sm", "en": "en_core_web_lg"}.get(language)
    try:
        if model:
            provider = NlpEngineProvider(nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": language, "model_name": model}],
            })
            engine = provider.create_engine()
            analyzer = AnalyzerEngine(nlp_engine=engine, supported_languages=[language])
        else:
            analyzer = AnalyzerEngine()
    except Exception:
        return None

    with _lock:
        _engines[language] = analyzer
    return analyzer
