import json

from massaraksh.mask import (StreamRestorer, mask_messages, mask_text,
                           restore_deep, restore_text)
from massaraksh.vault import Vault

TEXT = "Иван Петров (ivan@example.com, +7 916 123-45-67) оплатил картой 4111 1111 1111 1111"


def make_vault() -> Vault:
    return Vault(key="test-key-not-for-production")


def test_roundtrip_returns_original():
    vault = make_vault()
    res = mask_text(TEXT, "s1", vault, use_ner=False)
    assert "ivan@example.com" not in res.text
    assert "4111 1111 1111 1111" not in res.text
    assert restore_text(res.text, "s1", vault) == TEXT


def test_same_value_same_token():
    vault = make_vault()
    a = mask_text("почта ivan@example.com", "s1", vault, use_ner=False).text
    b = mask_text("снова ivan@example.com", "s1", vault, use_ner=False).text
    assert a.split()[1] == b.split()[1]


def test_sessions_are_isolated():
    vault = make_vault()
    a = mask_text("ivan@example.com", "s1", vault, use_ner=False).text
    b = mask_text("ivan@example.com", "s2", vault, use_ner=False).text
    assert a != b
    assert restore_text(b, "s1", vault) != "ivan@example.com"


def test_stream_split_token_is_restored():
    vault = make_vault()
    token = vault.tokenize("EMAIL", "ivan@example.com", "s1")
    parts = [token[:4], token[4:9], token[9:]]
    sr = StreamRestorer("s1", vault)
    out = "".join(sr.feed(p) for p in parts) + sr.flush()
    assert out == "ivan@example.com"


def test_stream_does_not_emit_partial_token():
    vault = make_vault()
    token = vault.tokenize("PERSON", "Иван", "s1")
    sr = StreamRestorer("s1", vault)
    first = sr.feed("Привет, " + token[:6])
    assert "[[" not in first
    out = first + sr.feed(token[6:] + ", как дела?") + sr.flush()
    assert out == "Привет, Иван, как дела?"


def test_messages_and_tool_calls():
    vault = make_vault()
    msgs = [{"role": "user", "content": "мой телефон +79161234567"},
            {"role": "assistant", "content": None,
             "tool_calls": [{"id": "1", "type": "function",
                             "function": {"name": "send", "arguments": json.dumps(
                                 {"to": "+79161234567"})}}]}]
    masked, count = mask_messages(msgs, "s1", vault, use_ner=False)
    assert count >= 2
    assert "+79161234567" not in json.dumps(masked, ensure_ascii=False)
    restored = restore_deep(masked, "s1", vault)
    assert "+79161234567" in json.dumps(restored, ensure_ascii=False)


def test_redact_action_has_no_token():
    vault = make_vault()
    res = mask_text("почта ivan@example.com", "s1", vault, use_ner=False,
                    actions={"EMAIL": "redact"})
    assert res.text == "почта [EMAIL]"


def test_allow_action_keeps_value():
    vault = make_vault()
    res = mask_text("почта ivan@example.com", "s1", vault, use_ner=False,
                    actions={"EMAIL": "allow"})
    assert res.text == "почта ivan@example.com"


def test_no_plaintext_in_vault_db(tmp_path):
    db = tmp_path / "vault.db"
    vault = Vault(key="k" * 32, db_path=str(db))
    vault.tokenize("EMAIL", "ivan@example.com", "s1")
    blob = db.read_bytes()
    assert b"ivan@example.com" not in blob


def test_restore_tolerates_stripped_brackets():
    """Модели иногда срезают «[[» и «]]» — значение всё равно должно вернуться."""
    vault = make_vault()
    token = vault.tokenize("EMAIL", "ivan@example.com", "s1")
    bare = token.strip("[]")
    assert restore_text(f"почта: {bare}", "s1", vault) == "почта: ivan@example.com"


def test_bare_token_split_across_chunks():
    vault = make_vault()
    token = vault.tokenize("PHONE", "+79161234567", "s1").strip("[]")
    sr = StreamRestorer("s1", vault)
    cut = len(token) - 3
    out = sr.feed("тел. " + token[:cut]) + sr.feed(token[cut:] + " — звони") + sr.flush()
    assert out == "тел. +79161234567 — звони"
