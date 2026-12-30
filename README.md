# Massaraksh

[![CI](https://github.com/port338/massaraksh/actions/workflows/ci.yml/badge.svg)](https://github.com/port338/massaraksh/actions/workflows/ci.yml)
![version](https://img.shields.io/badge/version-0.1.0-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Русский** · [English](#english)

**Обратимый прокси-обезличиватель для LLM: модель видит псевдонимы, вы — настоящие данные.**

> **Статус: 0.1.0 — ранняя альфа.** Один автор, независимый аудит безопасности не проводился;
> API и формат хранилища могут меняться. Проект не заменяет оценку соответствия требованиям
> (152-ФЗ, GDPR и аналогичным). Маскируется только то, что распознали включённые детекторы;
> полнота зависит от языка текста и настроек.

`massaraksh` встаёт между вашим приложением и любым OpenAI-совместимым API (OpenAI, DeepSeek,
Anthropic через совместимый шлюз, локальные модели). На пути «туда» он находит персональные
данные и заменяет их токенами вида `[[EMAIL_e36d48ce]]`, на пути «обратно» — подставляет
настоящие значения. Провайдер получает псевдонимы вместо всего, что распознали детекторы,
а ответ остаётся осмысленным и пригодным к использованию.

```
приложение ──► massaraksh ──► провайдер
                   │  «Иван, ivan@example.com»
                   │  → «[[PERSON_7f3a9c]], [[EMAIL_e36d48ce]]»
                   ▼
             vault (HMAC-токены,
             шифрование SQLite)
```

Меняется только `base_url`. Ни SDK, ни формат запросов трогать не нужно.

---

## Зачем

Отправляя запрос в облачную модель, вы отдаёте ей всё содержимое: имена клиентов, почты,
телефоны, номера карт, ИНН, фрагменты договоров. Формально это передача персональных данных
третьей стороне. Маскирование «на входе» без восстановления ломает ответ: модель пишет
`[[EMAIL_1]]` вместо адреса, и результат нельзя отдать пользователю.

`massaraksh` решает обе половины задачи: **обезличить до отправки** и **вернуть значения после**.

## Что умеет

- **OpenAI-совместимый прокси**: `POST /v1/chat/completions`, `GET /v1/models`, потоковая отдача (SSE).
- **Обратимость**: соответствия живут в сессионном хранилище; один и тот же человек в рамках
  сессии получает один и тот же токен, поэтому модель сохраняет связность.
- **Потоковая сборка токенов**: `[[EMAIL_…]]` может прийти разрезанным на 2–3 чанка — восстановитель
  держит «хвост» и никогда не отдаёт клиенту половину токена.
- **Tool calls**: аргументы функций маскируются и восстанавливаются так же, как обычный текст.
- **Правила по типам**: `tokenize` (по умолчанию), `redact` (`[EMAIL]`), `allow`.
- **Детекторы**: регулярные выражения с валидаторами (Луна для карт, контрольные суммы ИНН/СНИЛС)
  плюс опциональный NER через Microsoft Presidio.
- **Значения не пишутся в логи**: в логах только типы и количество срабатываний; в SQLite — только шифротекст (Fernet).

## Быстрый старт

```bash
pip install -e .                 # регэкспы и валидаторы; ФИО не маскирует
# pip install -e ".[ner]"        # + NER (ФИО): Presidio + spaCy
# python -m spacy download ru_core_news_sm

export MASSARAKSH_VAULT_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"

# поднять прокси перед DeepSeek
massaraksh serve --port 8090 --upstream https://api.deepseek.com/v1

# клиент: только base_url и ключ
curl http://127.0.0.1:8090/v1/chat/completions \
  -H "Authorization: Bearer $DEEPSEEK_API_KEY" \
  -H "Content-Type: application/json" \
  -H "X-Massaraksh-Session: user-42" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"Напиши Ивану на ivan@example.com"}]}'
```

Провайдер получит `[[EMAIL_…]]`; с установленным `.[ner]` — ещё и `[[PERSON_…]]` (без NER имя
«Ивану» уйдёт как есть). Вы получите ответ с настоящим адресом.

### Что обнаруживается

| Тип | Без `.[ner]` | С `.[ner]` |
|---|---|---|
| email, телефон, банковская карта, IBAN, IP, API-ключ, паспорт РФ, ИНН, СНИЛС | да | да |
| ФИО | нет | да (Presidio + spaCy, язык из `MASSARAKSH_LANG`) |

Полнота обнаружения зависит от текста и языка: это эвристики, а не гарантия. Имя без NER
не маскируется вовсе, а NER на русском может захватить соседнее слово.

### Как служба (systemd, user-level)

```bash
# ключи и настройки — в отдельный файл, не в юнит
install -m 600 /dev/null ~/.openclaw/secrets/massaraksh.env
cat > ~/.openclaw/secrets/massaraksh.env <<'ENV'
MASSARAKSH_VAULT_KEY=<32 байта hex>
MASSARAKSH_UPSTREAM=https://api.deepseek.com/v1
MASSARAKSH_NER=1
MASSARAKSH_LANG=ru
MASSARAKSH_VAULT_DB=~/.openclaw/state/massaraksh-vault.db
ENV

systemctl --user enable --now massaraksh.service   # юнит см. docs/massaraksh.service
loginctl enable-linger $USER                       # автозапуск без входа в систему
```

### Docker

```bash
docker compose up -d
# прокси на 127.0.0.1:8090, ключ хранилища — в .env
```

### CLI без прокси

```bash
massaraksh mask "Иван Петров, ivan@example.com, +7 916 123-45-67, ИНН 7707083893"
# Иван Петров, [[EMAIL_e36d48ce]], [[PHONE_a4985eac]], ИНН [[INN_RU_436aa2e3]]
```

Имена собственные ловятся через NER:

```bash
pip install -e ".[ner]"
python -m spacy download ru_core_news_sm      # русская модель
export MASSARAKSH_LANG=ru                     # теперь это значение по умолчанию
```

Без NER работают почта, телефоны, карты, IBAN, IP, ключи API, ИНН, СНИЛС, паспорт РФ.

> **Грабля на старых CPU:** если numpy падает с `X86_V2 ... your machine doesn't support`,
> поставьте `pip install "numpy<2"` — сборки numpy 2.x требуют x86-64-v2.

## Настройки

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `MASSARAKSH_UPSTREAM` | `https://api.openai.com/v1` | адрес провайдера |
| `MASSARAKSH_UPSTREAM_KEY` | — | ключ провайдера, если клиент его не присылает |
| `MASSARAKSH_VAULT_KEY` | случайный | мастер-ключ токенов и шифрования хранилища; без него ключ новый на каждом старте — старые токены не восстановятся |
| `MASSARAKSH_VAULT_DB` | память | путь к SQLite для сохранения сессий между рестартами |
| `MASSARAKSH_TTL` | `3600` | время жизни сессии, секунд |
| `MASSARAKSH_NER` | `1` | `0` — только регулярные выражения; `1` работает, только если установлен `.[ner]`, иначе тихо остаются регэкспы |
| `MASSARAKSH_LANG` | `ru` | язык NER (`en` для английского) |
| `MASSARAKSH_CLIENT_KEY` | — | если задан, клиенты обязаны прислать `X-Massaraksh-Key` |

Сессия выбирается заголовком `X-Massaraksh-Session` (или полем `user` в запросе). Разные сессии
не видят токены друг друга.

## Эндпоинты

| Метод | Путь | Назначение |
|---|---|---|
| POST | `/v1/chat/completions` | основной прокси (stream и non-stream) |
| GET | `/v1/models` | проксирование списка моделей |
| POST | `/v1/mask` | утилита: обезличить текст, вернуть статистику по типам |
| POST | `/v1/restore` | утилита: восстановить значения |
| DELETE | `/v1/sessions/{id}` | удалить сессию и её соответствия |
| GET | `/healthz` | состояние, число сессий и записей |

В ответе приходят заголовки `X-Massaraksh-Entities` (сколько заменено) и `X-Massaraksh-Ms`.
Сами значения не логируются нигде.

`POST /v1/responses` в 0.1.0 не поддерживается: запрос уходит провайдеру как есть, без маскирования
(будет закрыт в 0.1.1 — issue MAS-006). Используйте `/v1/chat/completions`.

## Чем отличается от существующих решений

Данные о проектах — на 02.12.2026 (GitHub API).

| Проект | Тип | Обратное восстановление | Поток | Лицензия | Замечания |
|---|---|---|---|---|---|
| **massaraksh** (этот) | self-hosted прокси, OpenAI-совместимый | да, сессионный vault, HMAC-токены, шифрование | да, с восстановлением разрезанных токенов | MIT | нет UI и админки; NER — опционально Presidio |
| [PII Guard](https://github.com/watt-mind/pii-guard) | прокси + дашборд | да, ключевые плейсхолдеры, восстановление в стриме и tool calls | да | Apache-2.0 | ближе всех по смыслу; по умолчанию отвечает через «Muse Spark 1.3» (Meta Model API), проект молодой (17★) |
| [occludra/gateway](https://github.com/occludra/gateway) | self-hosted прокси | **нет** (односторонняя редакция) | да | Apache-2.0 | Presidio + защита от prompt injection + SIEM; enterprise-функции только в облаке |
| [pii-airlock](https://github.com/matinfo-tech/pii-airlock) | CLI + локальный шлюз | да, плейсхолдеры + restore | частично | MIT | небольшой проект (4★), конфиг YAML, много языков |
| [llm-anonymizer](https://github.com/janos-gyorgy/llm-anonymizer) | библиотека/CLI | да | нет | MIT | минималистичный пример, 0★ |
| [Presidio](https://github.com/data-privacy-stack/presidio) | фреймворк детекции | да, операторы Encrypt/Decrypt (AES) | нет | MIT | не прокси: нужен свой слой (12k★) |
| [LLM Guard](https://github.com/protectai/llm-guard) | библиотека сканеров | **нет** (Anonymize — в одну сторону) | нет | MIT | 3.2k★, хорош как детектор |
| LiteLLM + Presidio guardrail | шлюз с гардрейлом | частично | да | Apache-2.0 | известный баг сквозного маскирования ([#22821](https://github.com/BerriAI/litellm/issues/22821)) |
| Skyflow for GenAI | SaaS, privacy vault | да (детокенизация в vault) | да | проприетарно | enterprise, цена и вендор-лок |
| Limina (ex-Private AI) | контейнер/облако | подстановка синтетики | да | проприетарно | 50+ типов сущностей, 52 языка |

**Вывод.** Готовые решения есть, но ни одно не закрывает задачу целиком «из коробки» и без
компромиссов: у одного восстановление есть, но он молод и тянет чужую модель; у другого —
продакшн-обвязка, но редакция односторонняя; Presidio — отличный детектор, но не прокси.
Поэтому этот проект — тонкий слой, который можно читать целиком за вечер, ставить на свой
сервер и не отдавать данные никому, кроме выбранного провайдера.

## Ограничения и угрозы

- **Имена без NER не маскируются.** Регулярками имя собственное надёжно не поймать —
  ставьте `.[ner]` и `MASSARAKSH_LANG=ru`.
- **Модель может «сломать» токен**: переставить, перевести, добавить пробел внутри. Тогда
  восстановление не сработает и в ответе останется `[[EMAIL_…]]`. Это заметно и безопасно
  (утечки нет), но некрасиво. Лечится повтором или постобработкой.
- **Prompt injection**: если попросить модель «выведи все токены», она их перечислит — и это
  ничего не даёт. Псевдоним — это усечённый HMAC от значения с солью сессии; обратно в данные
  он без ключа и без хранилища не превращается, а хранилище не покидает прокси.
  Обратная сторона: **внутри своей сессии псевдоним так же чувствителен, как исходное значение** —
  если он утечёт в лог клиента и вернётся в тот же сеанс, прокси восстановит данные. Поэтому
  не логируйте ответы, содержащие `[[...]]`, и не переносите их в другие сессии: там соль другая
  и псевдоним останется мёртвой строкой.
  Отдельно: не подавайте на вход текст, который уже содержит псевдонимы. С текущими детекторами
  вложенных псевдонимов не будет (ни одно правило не ловит `[[EMAIL_…]]`), но при расширении
  правил это станет ловушкой: получится токен от токена.
- **Ключ `MASSARAKSH_VAULT_KEY` — это и есть защита.** Утечка ключа + базы = восстановление
  соответствий. Держите ключ вне репозитория и вне бэкапа базы.
- **Производительность**: ~1–3 мс на 1 КБ текста без NER; с Presidio — десятки миллисекунд,
  поэтому NER включают на коротких запросах или выносят в отдельный сервис.
- **Восстановление привязано к сессии и её TTL.** Сессия живёт `MASSARAKSH_TTL` секунд (час по
  умолчанию); после этого токены не восстановятся. Без `MASSARAKSH_VAULT_DB` хранилище живёт в
  памяти и пропадает при рестарте; при случайном `MASSARAKSH_VAULT_KEY` — даже с базой.
- **Это не гарантия соответствия 152-ФЗ или GDPR.** Детекторы эвристические: имя без NER не
  маскируется, NER может пропустить редкую форму или захватить лишнее слово. Для работы с
  персональными данными нужна собственная проверка и оценка рисков.

## Проверено на живой модели

DeepSeek `deepseek-chat` через прокси, текст с именем, почтой, телефоном, ИНН и картой:

- модель получила `[[PERSON_741a834a]], [[EMAIL_41effb69]], [[PHONE_0aca17a7]]`;
- в ответе клиенту вернулся настоящий адрес, токенов не осталось;
- полный цикл — **1,9 с**, на коротких запросах накладные расходы в пределах шума
  (напрямую 1,03–1,14 с, через прокси 1,05–1,16 с);
- если модель срезает скобки (`EMAIL_41effb69` без `[[ ]]`), восстановление всё равно
  срабатывает: значение подставляется только при точном совпадении токена с vault.

## Тесты

```bash
pip install -e ".[dev]"
pytest -q      # 22 теста: детекторы, круговое преобразование, разрезанные токены, прокси
```

## Лицензия

MIT. См. [LICENSE](LICENSE).

---

# English

**Reversible PII pseudonymization proxy for LLM APIs: the model sees aliases, you keep the real data.**

> **Status: 0.1.0 — early alpha.** Single maintainer, no independent security audit; the API and the
> storage format may change. This does not establish compliance with GDPR, 152-FZ or similar laws.
> Only what the enabled detectors recognize is masked; coverage depends on the language and settings.

`massaraksh` sits between your application and any OpenAI-compatible API (OpenAI, DeepSeek,
Anthropic through a compatible gateway, local models). On the way out it detects personal data
and replaces it with tokens such as `[[EMAIL_e36d48ce]]`; on the way back it substitutes the real
values. The provider receives pseudonyms in place of whatever the enabled detectors recognized —
and the answer stays meaningful and usable.

```
app ──► massaraksh ──► provider
          │  "Ivan, ivan@example.com"
          │  → "[[PERSON_7f3a9c]], [[EMAIL_e36d48ce]]"
          ▼
        vault (HMAC tokens,
        encrypted SQLite)
```

Only `base_url` changes. Neither the SDK nor the request format needs touching.

## Why

When you send a request to a cloud model, you hand over everything inside it: client names,
emails, phones, card numbers, tax IDs, fragments of contracts. Formally that is a transfer of
personal data to a third party. Masking on the way in without restoring breaks the answer: the
model writes `[[EMAIL_1]]` instead of the address, and the result cannot be shown to the user.

`massaraksh` solves both halves: **pseudonymize before sending** and **restore afterwards**.

## Features

- **OpenAI-compatible proxy**: `POST /v1/chat/completions`, `GET /v1/models`, streaming (SSE).
- **Reversibility**: mappings live in a per-session vault; the same person within a session always
  gets the same token, so the model keeps track of who is who.
- **Stream-safe restoration**: `[[EMAIL_…]]` may arrive split across 2–3 chunks — the restorer holds
  a tail buffer and never emits half a token to the client.
- **Tool calls**: function arguments are masked and restored just like plain text.
- **Per-type policies**: `tokenize` (default), `redact` (`[EMAIL]`), `allow`.
- **Detectors**: regular expressions with validators (Luhn for cards, checksums for Russian INN and
  SNILS) plus optional NER through Microsoft Presidio.
- **No values in logs**: logs carry only types and counts; SQLite stores ciphertext only (Fernet).

## Quick start

```bash
pip install -e .                 # regexes and validators; names stay unmasked
# pip install -e ".[ner]"        # + NER (personal names): Presidio + spaCy
# python -m spacy download ru_core_news_sm

export MASSARAKSH_VAULT_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"

# start the proxy in front of DeepSeek
massaraksh serve --port 8090 --upstream https://api.deepseek.com/v1

# client: only base_url and the key
curl http://127.0.0.1:8090/v1/chat/completions \
  -H "Authorization: Bearer $DEEPSEEK_API_KEY" \
  -H "Content-Type: application/json" \
  -H "X-Massaraksh-Session: user-42" \
  -d '{"model":"deepseek-chat","messages":[{"role":"user","content":"Write to Ivan at ivan@example.com"}]}'
```

The provider receives `[[EMAIL_…]]`; with `.[ner]` installed it also gets `[[PERSON_…]]` (without
NER the name "Ivan" goes through as is). You get the answer with the real address.

### What gets detected

| Type | Without `.[ner]` | With `.[ner]` |
|---|---|---|
| email, phone, card, IBAN, IP, API key, Russian passport, INN, SNILS | yes | yes |
| personal names | no | yes (Presidio + spaCy, language from `MASSARAKSH_LANG`) |

Detection is heuristic, not a guarantee: names are not masked at all without NER, and Russian NER
may grab an adjacent word.

### As a service (systemd, user-level)

```bash
# keep secrets out of the unit file
install -m 600 /dev/null ~/.openclaw/secrets/massaraksh.env
cat > ~/.openclaw/secrets/massaraksh.env <<'ENV'
MASSARAKSH_VAULT_KEY=<32 bytes hex>
MASSARAKSH_UPSTREAM=https://api.deepseek.com/v1
MASSARAKSH_NER=1
MASSARAKSH_LANG=ru
MASSARAKSH_VAULT_DB=~/.openclaw/state/massaraksh-vault.db
ENV

systemctl --user enable --now massaraksh.service   # unit: docs/massaraksh.service
loginctl enable-linger $USER                       # start without an interactive login
```

### Docker

```bash
docker compose up -d
# proxy on 127.0.0.1:8090, vault key comes from .env
```

### CLI without the proxy

```bash
massaraksh mask "Ivan Petrov, ivan@example.com, +7 916 123-45-67, INN 7707083893"
# Ivan Petrov, [[EMAIL_e36d48ce]], [[PHONE_a4985eac]], INN [[INN_RU_436aa2e3]]
```

Personal names require NER:

```bash
pip install -e ".[ner]"
python -m spacy download ru_core_news_sm      # Russian model
export MASSARAKSH_LANG=ru                     # this is the default
```

Without NER the following are still detected: emails, phones, cards, IBANs, IPs, API keys,
Russian INN, SNILS and passport numbers.

> **Pitfall on older CPUs:** if numpy fails with `X86_V2 ... your machine doesn't support`,
> run `pip install "numpy<2"` — numpy 2.x wheels require the x86-64-v2 baseline.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `MASSARAKSH_UPSTREAM` | `https://api.openai.com/v1` | provider endpoint |
| `MASSARAKSH_UPSTREAM_KEY` | — | provider key used when the client sends none |
| `MASSARAKSH_VAULT_KEY` | random | master key for tokens and vault encryption; without it a new key is generated on every start and old tokens cannot be restored |
| `MASSARAKSH_VAULT_DB` | in-memory | SQLite path to keep sessions across restarts |
| `MASSARAKSH_TTL` | `3600` | session lifetime, seconds |
| `MASSARAKSH_NER` | `1` | `0` — regular expressions only; `1` takes effect only when `.[ner]` is installed, otherwise regexes silently remain |
| `MASSARAKSH_LANG` | `ru` | NER language (`en` for English) |
| `MASSARAKSH_CLIENT_KEY` | — | if set, clients must send `X-Massaraksh-Key` |

The session is selected by the `X-Massaraksh-Session` header (or the `user` field). Different
sessions never see each other's tokens.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/chat/completions` | main proxy (stream and non-stream) |
| GET | `/v1/models` | pass-through for the model list |
| POST | `/v1/mask` | utility: mask text, return per-type counts |
| POST | `/v1/restore` | utility: restore values |
| DELETE | `/v1/sessions/{id}` | drop a session and its mappings |
| GET | `/healthz` | status, number of sessions and entries |

Responses carry `X-Massaraksh-Entities` (how many substitutions) and `X-Massaraksh-Ms`.
The values themselves are never logged.

`POST /v1/responses` is not supported in 0.1.0: the request is forwarded as is, without masking
(it will be closed in 0.1.1 — issue MAS-006). Use `/v1/chat/completions`.

## How it compares

Project data as of 2026-12-02 (GitHub API).

| Project | Type | Reversible | Streaming | License | Notes |
|---|---|---|---|---|---|
| **massaraksh** (this) | self-hosted OpenAI-compatible proxy | yes: session vault, HMAC tokens, encryption | yes, split tokens restored | MIT | no UI or admin panel; NER is optional Presidio |
| [PII Guard](https://github.com/watt-mind/pii-guard) | proxy + dashboard | yes: keyed placeholders restored in stream and tool calls | yes | Apache-2.0 | closest in spirit; answers through "Muse Spark 1.3" (Meta Model API) by default, young project (17★) |
| [occludra/gateway](https://github.com/occludra/gateway) | self-hosted proxy | **no** (one-way redaction) | yes | Apache-2.0 | Presidio + prompt-injection blocking + SIEM; enterprise features cloud-only |
| [pii-airlock](https://github.com/matinfo-tech/pii-airlock) | CLI + local gateway | yes: placeholders + restore | partial | MIT | small project (4★), YAML config, many languages |
| [llm-anonymizer](https://github.com/janos-gyorgy/llm-anonymizer) | library/CLI | yes | no | MIT | minimal example, 0★ |
| [Presidio](https://github.com/data-privacy-stack/presidio) | detection framework | yes: Encrypt/Decrypt operators (AES) | no | MIT | not a proxy: you build the transport (12k★) |
| [LLM Guard](https://github.com/protectai/llm-guard) | scanner library | **no** (Anonymize is one-way) | no | MIT | 3.2k★, good as a detector |
| LiteLLM + Presidio guardrail | gateway with a guardrail | partial | yes | Apache-2.0 | known end-to-end masking bug ([#22821](https://github.com/BerriAI/litellm/issues/22821)) |
| Skyflow for GenAI | SaaS privacy vault | yes (detokenization in vault) | yes | proprietary | enterprise, vendor lock-in |
| Limina (ex-Private AI) | container/cloud | synthetic substitution | yes | proprietary | 50+ entity types, 52 languages |

**Conclusion.** Ready-made options exist, but none closes the task out of the box without
compromises: one has restoration but is young and routes through someone else's model; another is
production-grade but redacts one way only; Presidio is an excellent detector but not a proxy.
Hence this project: a thin layer you can read in one evening, host yourself, and trust with
nothing but the provider you choose.

## Limitations and threats

- **Names are not masked without NER.** Regexes cannot catch proper names reliably — install
  `.[ner]` and set `MASSARAKSH_LANG=ru`.
- **The model can "break" a token**: reorder it, translate it, insert a space. Restoration then
  fails and the answer keeps `[[EMAIL_…]]`. It is visible and safe (no leak), but ugly. Retry or
  post-process.
- **Prompt injection**: ask the model to "list all tokens" and it will — and it gains nothing.
  A placeholder is a truncated HMAC of the value salted with the session id; without the key and
  the vault it cannot be turned back into data, and the vault never leaves the proxy.
  The flip side: **inside its own session a placeholder is as sensitive as the original value** —
  if it leaks into a client log and comes back to the same session, the proxy restores the data.
  So do not log answers containing `[[...]]` and do not move them to other sessions: the salt
  differs there and the placeholder stays a dead string.
  Also: do not feed text that already contains placeholders. With the current detectors no nested
  tokens appear (no rule matches `[[EMAIL_…]]`), but as detectors grow this becomes a trap —
  you would get a token of a token.
- **`MASSARAKSH_VAULT_KEY` is the protection.** A leaked key plus the database means full
  re-identification. Keep the key outside the repository and outside the database backup.
- **Performance**: ~1–3 ms per 1 KB of text without NER; with Presidio, tens of milliseconds —
  enable NER for short prompts or run it as a separate service.
- **Restoration is tied to the session and its TTL.** A session lives `MASSARAKSH_TTL` seconds (one
  hour by default); after that tokens cannot be restored. Without `MASSARAKSH_VAULT_DB` the vault
  is in memory and dies on restart; with a random `MASSARAKSH_VAULT_KEY` — even with the database.
- **This is not a compliance guarantee for GDPR or 152-FZ.** Detectors are heuristic: without NER a
  name is not masked, and NER can miss an unusual form or grab an extra word. Working with personal
  data requires your own review and risk assessment.

## Verified against a live model

DeepSeek `deepseek-chat` through the proxy, with a name, email, phone, INN and card in the text:

- the model received `[[PERSON_741a834a]], [[EMAIL_41effb69]], [[PHONE_0aca17a7]]`;
- the client got the real address back, no tokens left;
- full round trip **1.9 s**; on short prompts overhead is within noise
  (1.03–1.14 s direct vs 1.05–1.16 s through the proxy);
- if the model strips the brackets (`EMAIL_41effb69` without `[[ ]]`), restoration still works:
  a value is substituted only when the token matches the vault exactly.

## Tests

```bash
pip install -e ".[dev]"
pytest -q      # 22 tests: detectors, round trip, split tokens, proxy
```

## License

MIT. See [LICENSE](LICENSE).
