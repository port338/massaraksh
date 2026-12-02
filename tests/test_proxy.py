"""Сквозные тесты прокси: подменяем httpx на MockTransport, без реальной сети."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from massaraksh import proxy


class AsyncChunks(httpx.AsyncByteStream):
    def __init__(self, chunks):
        self._chunks = chunks

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk


@pytest.fixture()
def client(monkeypatch):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen["body"] = body
        if body.get("stream"):
            # берём настоящий токен из замаскированного запроса и рвём его на две части,
            # как это делает реальный провайдер при потоковой отдаче
            masked = body["messages"][0]["content"]
            token = masked.split()[-1]
            half = len(token) // 2
            first = json.dumps({"choices": [{"index": 0, "delta": {"content": "Готово: " + token[:half]}}]},
                               ensure_ascii=False)
            second = json.dumps({"choices": [{"index": 0, "delta": {"content": token[half:] + " отправлено"}}]},
                                ensure_ascii=False)
            chunks = [f"data: {first}\n\n".encode(), f"data: {second}\n\n".encode(),
                      b"data: [DONE]\n\n"]
            return httpx.Response(200, stream=AsyncChunks(chunks),
                                  headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json={
            "choices": [{"index": 0, "message": {"role": "assistant",
                                                "content": "Написал на ivan@example.com"}}],
        })

    transport = httpx.MockTransport(handler)
    real_client = httpx.AsyncClient

    def fake_client(*args, **kwargs):
        kwargs.pop("timeout", None)
        return real_client(transport=transport)

    monkeypatch.setattr(proxy.httpx, "AsyncClient", fake_client)
    proxy.VAULT.drop("t1")
    with TestClient(proxy.app) as c:
        c.seen = seen  # type: ignore[attr-defined]
        yield c


def test_non_stream_masks_and_restores(client):
    r = client.post("/v1/chat/completions",
                    json={"model": "x", "messages": [
                        {"role": "user", "content": "мой адрес ivan@example.com"}]},
                    headers={"X-Massaraksh-Session": "t1"})
    assert r.status_code == 200
    sent = json.dumps(client.seen["body"], ensure_ascii=False)
    assert "ivan@example.com" not in sent          # провайдер не увидел почту
    assert "[[EMAIL_" in sent                     # вместо неё токен
    assert "ivan@example.com" in r.json()["choices"][0]["message"]["content"]


def test_stream_restores_split_token(client):
    with client.stream("POST", "/v1/chat/completions",
                       json={"model": "x", "stream": True,
                             "messages": [{"role": "user", "content": "почта ivan@example.com"}]},
                       headers={"X-Massaraksh-Session": "t1"}) as r:
        text = "".join(r.iter_text())
    assert "[[EMAIL_" not in text
    assert "ivan@example.com" in text


def test_session_isolation(client):
    client.post("/v1/chat/completions",
                json={"model": "x", "messages": [{"role": "user", "content": "ivan@example.com"}]},
                headers={"X-Massaraksh-Session": "t1"})
    assert "ivan@example.com" not in json.dumps(client.seen["body"], ensure_ascii=False)


def test_healthz(client):
    assert client.get("/healthz").json()["status"] == "ok"
