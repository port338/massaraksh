from massaraksh.detect import (CARD, EMAIL, INN_RU, IP, PHONE, SNILS_RU, detect,
                             inn_ok, luhn_ok, snils_ok)


def types(text: str) -> list[str]:
    return [e.type for e in detect(text, use_ner=False)]


def test_email():
    assert EMAIL in types("пишите на ivan.petrov@example.com сегодня")


def test_phone_ru_and_intl():
    assert PHONE in types("звони +7 916 123-45-67")
    assert PHONE in types("call +1 415 555 0132 now")


def test_card_luhn():
    assert CARD in types("карта 4111 1111 1111 1111")
    assert CARD not in types("число 1234 5678 9012 3456")  # не проходит Луна


def test_ip():
    assert IP in types("хост 192.168.1.10 отвечает")


def test_inn_and_snils_validators():
    assert inn_ok("7707083893")           # ИНН Сбербанка
    assert not inn_ok("7707083894")
    assert snils_ok("112-233-445 95")
    assert SNILS_RU in types("СНИЛС 112-233-445 95")
    assert INN_RU in types("ИНН 7707083893")


def test_redacts_nothing_for_clean_text():
    assert types("сегодня хорошая погода") == []


def test_no_overlapping_entities():
    ents = detect("Иван, ivan@example.com, +79161234567", use_ner=False)
    spans = sorted((e.start, e.end) for e in ents)
    for (s1, e1), (s2, _) in zip(spans, spans[1:]):
        assert e1 <= s2, spans
