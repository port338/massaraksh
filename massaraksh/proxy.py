"""OpenAI-совместимый прокси, который обезличивает запросы к LLM.

Принцип: клиент работает как обычно, меняется только base_url. На пути «туда»
персональные данные заменяются токенами, на пути «обратно» — восстанавливаются.
Провайдер (OpenAI, DeepSeek, Anthropic через совместимый шлюз, локальная модель)
видит только псевдонимы.

Запуск:
    uvicorn massaraksh.proxy:app --host 127.0.0.1 --port 8090
"""
from __future__ import annotations

import json
import os
import time
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from .mask import (StreamRestorer, mask_messages, mask_text, restore_deep,
                   restore_text)
from .vault import Vault

UPSTREAM = os.environ.get("MASSARAKSH_UPSTREAM", "https://api.openai.com/v1").rstrip("/")
VAULT = Vault(
    key=os.environ.get("MASSARAKSH_VAULT_KEY"),
    ttl_seconds=int(os.environ.get("MASSARAKSH_TTL", "3600")),
    db_path=os.environ.get("MASSARAKSH_VAULT_DB") or None,
)
USE_NER = os.environ.get("MASSARAKSH_NER", "1") != "0"
LANGUAGE = os.environ.get("MASSARAKSH_LANG", "ru")
CLIENT_KEY = os.environ.get("MASSARAKSH_CLIENT_KEY")  # если задан — требуем от клиентов
TIMEOUT = float(os.environ.get("MASSARAKSH_TIMEOUT", "120"))

app = FastAPI(title="Massaraksh", version="0.1.0",
              description="Reversible PII pseudonymization proxy for LLM APIs")


def _session(headers: dict, body: dict | None = None) -> str:
    sid = headers.get("x-massaraksh-session") or headers.get("X-Massaraksh-Session")
    if not sid and body:
        sid = body.get("user")
    return sid or "default"


def _check_client(key: str | None) -> None:
    if CLIENT_KEY and key != CLIENT_KEY:
        raise HTTPException(status_code=401, detail="invalid massaraksh client key")


@app.get("/healthz")
async def healthz() -> dict:
    return {"status": "ok", "upstream": UPSTREAM, "ner": USE_NER, **VAULT.stats()}


@app.post("/v1/mask")
async def mask_endpoint(request: Request) -> JSONResponse:
    """Утилита: обезличить произвольный текст, вернуть текст и статистику по типам."""
    payload = await request.json()
    text = payload.get("text", "")
    sid = payload.get("session") or "default"
    res = mask_text(text, sid, VAULT, use_ner=payload.get("ner", USE_NER), language=LANGUAGE)
    counts: dict[str, int] = {}
    for e in res.entities:
        counts[e.type] = counts.get(e.type, 0) + 1
    return JSONResponse({"text": res.text, "entities": counts})


@app.post("/v1/restore")
async def restore_endpoint(request: Request) -> JSONResponse:
    payload = await request.json()
    sid = payload.get("session") or "default"
    return JSONResponse({"text": restore_text(payload.get("text", ""), sid, VAULT)})


@app.get("/v1/models")
async def models(authorization: str | None = Header(default=None)):
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        r = await client.get(f"{UPSTREAM}/models", headers={"Authorization": authorization or ""})
    return JSONResponse(r.json(), status_code=r.status_code)


@app.post("/v1/chat/completions")
async def chat(request: Request, authorization: str | None = Header(default=None),
               x_massaraksh_key: str | None = Header(default=None)):
    _check_client(x_massaraksh_key)
    body: dict[str, Any] = await request.json()
    sid = _session(dict(request.headers), body)

    messages, count = mask_messages(body.get("messages", []), sid, VAULT,
                                    use_ner=USE_NER, language=LANGUAGE)
    body["messages"] = messages
    stream = bool(body.get("stream"))

    headers = {"Content-Type": "application/json"}
    if authorization:
        headers["Authorization"] = authorization
    else:
        upstream_key = os.environ.get("MASSARAKSH_UPSTREAM_KEY")
        if upstream_key:
            headers["Authorization"] = f"Bearer {upstream_key}"

    started = time.time()
    if not stream:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            r = await client.post(f"{UPSTREAM}/chat/completions", json=body, headers=headers)
        data = r.json() if r.content else {}
        if isinstance(data, dict):
            for choice in data.get("choices", []):
                msg = choice.get("message") or {}
                if "content" in msg:
                    msg["content"] = restore_deep(msg["content"], sid, VAULT)
                if "tool_calls" in msg:
                    msg["tool_calls"] = restore_deep(msg["tool_calls"], sid, VAULT)
        resp = JSONResponse(data, status_code=r.status_code)
        resp.headers["X-Massaraksh-Entities"] = str(count)
        resp.headers["X-Massaraksh-Ms"] = str(int((time.time() - started) * 1000))
        return resp

    # --- потоковый режим ---
    restorers: dict[tuple[int, str], StreamRestorer] = {}

    async def upstream_stream():
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            async with client.stream("POST", f"{UPSTREAM}/chat/completions",
                                     json=body, headers=headers) as r:
                async for line in r.aiter_lines():
                    if not line:
                        continue
                    if not line.startswith("data:"):
                        yield line + "\n"
                        continue
                    payload = line[5:].strip()
                    if payload == "[DONE]":
                        # отдаём хвосты, которые восстановитель придерживал
                        for (idx, key), sr in restorers.items():
                            tail = sr.flush()
                            if tail:
                                frame = {"choices": [{"index": idx,
                                                      "delta": {"content": tail}}]}
                                yield "data: " + json.dumps(frame, ensure_ascii=False) + "\n\n"
                        yield "data: [DONE]\n\n"
                        continue
                    try:
                        obj = json.loads(payload)
                    except json.JSONDecodeError:
                        yield line + "\n"
                        continue
                    for choice in obj.get("choices", []):
                        idx = choice.get("index", 0)
                        delta = choice.get("delta") or {}
                        if isinstance(delta.get("content"), str) and delta["content"]:
                            sr = restorers.setdefault((idx, "content"), StreamRestorer(sid, VAULT))
                            delta["content"] = sr.feed(delta["content"])
                        for ti, call in enumerate(delta.get("tool_calls") or []):
                            fn = call.get("function") or {}
                            if isinstance(fn.get("arguments"), str) and fn["arguments"]:
                                key = (idx, f"args{ti}")
                                sr = restorers.setdefault(key, StreamRestorer(sid, VAULT))
                                fn["arguments"] = sr.feed(fn["arguments"])
                                call["function"] = fn
                    yield "data: " + json.dumps(obj, ensure_ascii=False) + "\n\n"

    return StreamingResponse(upstream_stream(), media_type="text/event-stream",
                             headers={"X-Massaraksh-Entities": str(count),
                                      "Cache-Control": "no-cache"})


@app.post("/v1/responses")
async def responses_passthrough(request: Request, authorization: str | None = Header(default=None)):
    """Простой passthrough для тех, кому нужен другой эндпоинт: без маскирования."""
    body = await request.json()
    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        r = await client.post(f"{UPSTREAM}/responses", json=body,
                              headers={"Authorization": authorization or ""})
    return JSONResponse(r.json(), status_code=r.status_code)


@app.delete("/v1/sessions/{sid}")
async def drop_session(sid: str) -> dict:
    VAULT.drop(sid)
    return {"dropped": sid}
