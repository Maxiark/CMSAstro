# Инструкция по подключению внешних интерактивных сервисов (Layer 3) к CMSAstro

Этот документ описывает, как подключать к Минимальному Ядру **CMSAstro** отдельные сервисы со своим сложным UI — например, систему проверки сканов работ, портал апелляций, интерактивный рейтинг или учебный контур (LMS / Moodle-адаптер).

---

## 1. Архитектурное правило: кто такой «внешний сервис»

В 3-слойной архитектуре CMSAstro любой внешний интерактивный сервис относится к **Слою 3 (Layer 3 — независимый модуль)**, а **не** к драйверам Слоя 2:

| Что внешний сервис МОЖЕТ делать | Что внешнему сервису ЗАПРЕЩЕНО |
|---|---|
| Иметь свой контейнер, стек (FastAPI, React/Vue, PHP и т.д.) и свою локальную БД для черновиков, комментариев и UI-состояния | Подключаться напрямую к PostgreSQL Ядра (`core_net` изолирована) |
| Проверять сессию пользователя через Ядро и получать его **роли** и слепой **`local_id`** | Получать или хранить глобальный `gid`, ФИО, телефоны, паспортные данные из `pii_vault` |
| Забирать обезличенные списки участников (`cohort/query`) и записывать оценки/статусы в `facts/write` (с `acted_by` для жюри) | Принимать ПДн в URL-параметрах (утекают в логи Caddy и историю браузера) |
| Добавляться в верхнее меню портала через `/admin/settings` с фильтрацией по ролям | Игнорировать статус `FROZEN` мероприятия (после заморозки кнопки редактирования скрываются, а Ядро вернёт `409 Conflict`) |

---

## 2. Пошаговое подключение нового сервиса

### Шаг 1. Опишите `manifest.yaml` и зарегистрируйте сервис в Ядре

Внешний сервис регистрируется точно так же, как обычный модуль. Пример минимального `manifest.yaml` для сервиса апелляций:

```yaml
module_id: appeals_portal
version: "1.0.0"
display_name: "Система апелляций"
event_roles:
  - role_code: JURY
    title: "Член жюри"
    inherits_from_global: ["JURY", "JURY_CHAIR", "SYSTEM_ADMIN"]
    can_write_facts: true
    can_view_pii_files: false
cohort_read:
  allowed_filters: ["core.grade", "core.region"]
  returned_fields: ["core.grade"]
facts_write:
  metrics:
    - key: "mod.appeals_portal.appeal_status"
      data_type: "enum"
      visibility: "public_to_modules"
      visible_to_subject: true
      description: "Статус апелляции участника"
    - key: "mod.appeals_portal.final_score"
      data_type: "float"
      visibility: "public_to_modules"
      visible_to_subject: true
      description: "Итоговый балл после апелляции"
```

Регистрация на сервере (выдаст `X-Module-Key` один раз — сохраните его в `.env` внешнего сервиса):

```bash
cd /opt/docker/CMSAstro
docker compose exec core python3 -m src.core.cli register-module --manifest /path/to/manifest.yaml
```

### Шаг 2. Подключите сервис к общей сети Caddy (`caddy_net`)

Чтобы сервис мог общаться с Ядром по внутренней Docker-сети (без выхода в интернет) и отдаваться через общий `shared-caddy`:

1. В `docker-compose.yml` внешнего сервиса добавьте внешнюю сеть `caddy_net` и уникальный алиас (например, `appeals-web`):
   ```yaml
   services:
     web:
       environment:
         CORE_API_URL: http://cmsastro-core:8000
         CORE_MODULE_ID: appeals_portal
         CORE_MODULE_KEY: ${CORE_MODULE_KEY:?required}
       networks:
         app_internal_net: {}
         caddy_net:
           aliases:
             - appeals-web

   networks:
     app_internal_net:
       internal: true
     caddy_net:
       external: true
   ```
2. В `/opt/docker/caddynet/sites/appeals.caddy` пропишите домен или путь (см. Варианты SSO ниже) и выполните:
   ```bash
   docker exec shared-caddy caddy reload --config /etc/caddy/Caddyfile
   ```

### Шаг 3. Добавьте кнопку сервиса в верхнее меню портала

Откройте `/admin/settings` → блок **«Подключённые внешние сервисы (Layer 3)»**:
- `app_id`: `appeals_portal`
- `Название в меню`: `Апелляции`
- `URL`: `https://app.v.maxiark.ru` (или относительный путь `/appeals`)
- `Роли через запятую`: например, `STUDENT,JURY,JURY_CHAIR` (или оставьте пустым, чтобы видели все вошедшие пользователи).

После сохранения ссылка сразу появится в навигации портала у подходящих ролей.

---

## 3. Единый вход (SSO): два готовых сценария

### Вариант А (рекомендуемый) — общий домен или поддомены (`POST /core/auth/introspect`)

Подходит, если портал и внешний сервис работают на одном домене (`/appeals/*`) или на поддоменах одного корня (`cms.v.maxiark.ru` и `app.v.maxiark.ru`).

1. **Настройка куки (только для поддоменов):** в `.env` проекта `CMSAstro` задайте:
   ```env
   COOKIE_SECURE=true
   COOKIE_DOMAIN=.v.maxiark.ru
   ```
   и перезапустите `core` (`docker compose up -d core`). Теперь браузер автоматически отправляет `HttpOnly`-куку `olympiad_session` и на `cms.v.maxiark.ru`, и на `app.v.maxiark.ru`.
2. **Проверка сессии на стороне внешнего сервиса:** при входящем HTTP-запросе сервис берёт значение куки `olympiad_session` и делает внутренний POST-запрос в Ядро:

```http
POST http://cmsastro-core:8000/core/auth/introspect
X-Module-Id: appeals_portal
X-Module-Key: mod_xxxxxxxxxxxxxxxx
Content-Type: application/json

{
  "session_cookie": "<значение куки olympiad_session>",
  "event_id": "<опционально UUID мероприятия>"
}
```

**Ответ Ядра (`200 OK`):**
```json
{
  "active": true,
  "local_id": "loc_a1b2c3d4e5f6",
  "global_roles": ["JURY"],
  "event_roles": ["JURY"]
}
```
Если сессия истекла, отозвана или пользователь переведён в статус `BLOCKED`/`PENDING`, Ядро вернёт `{"active": false, ...}` — сервис делает редирект на `https://cms.v.maxiark.ru/login`.

**Готовый пример dependency для FastAPI во внешнем сервисе:**

```python
import os
import httpx
from fastapi import Cookie, HTTPException, Request

CORE_URL = os.environ["CORE_API_URL"]          # http://cmsastro-core:8000
MODULE_ID = os.environ["CORE_MODULE_ID"]       # appeals_portal
MODULE_KEY = os.environ["CORE_MODULE_KEY"]     # mod_...

async def require_core_user(
    olympiad_session: str | None = Cookie(default=None),
    event_id: str | None = None,
) -> dict:
    if not olympiad_session:
        raise HTTPException(status_code=401, detail="Redirect to CMSAstro /login")
    async with httpx.AsyncClient(timeout=3.0) as client:
        resp = await client.post(
            f"{CORE_URL}/core/auth/introspect",
            headers={"X-Module-Id": MODULE_ID, "X-Module-Key": MODULE_KEY},
            json={"session_cookie": olympiad_session, "event_id": event_id},
        )
    data = resp.json()
    if resp.status_code != 200 or not data.get("active"):
        raise HTTPException(status_code=401, detail="Session expired or blocked")
    return data  # {"active": True, "local_id": ..., "global_roles": [...], "event_roles": [...]}
```

> **Совет по производительности:** можно кэшировать положительный ответ `introspect` в памяти внешнего сервиса на 30–60 секунд по ключу `(hash(cookie), event_id)`.

---

### Вариант Б — разные домены (`POST /core/auth/sso-ticket` + `POST /core/auth/exchange`)

Если внешний сервис живёт на совершенно другом домене (например, `lms.otherdomain.ru`) и куку разделить нельзя:

1. Браузер пользователя (с активной сессией в CMSAstro) запрашивает одноразовый 30-секундный тикет:
   ```http
   POST https://cms.v.maxiark.ru/core/auth/sso-ticket
   Cookie: olympiad_session=...
   Content-Type: application/json

   {"module_id": "appeals_portal"}
   ```
   Ответ: `{"ticket": "sso_...", "expires_in_sec": 30}`.
2. Браузер переходит на `https://lms.otherdomain.ru/sso?ticket=sso_...`.
3. Бэкенд внешнего сервиса **однократно** обменивает тикет на роли и `local_id`:
   ```http
   POST http://cmsastro-core:8000/core/auth/exchange
   X-Module-Id: appeals_portal
   X-Module-Key: mod_xxxxxxxxxxxxxxxx
   Content-Type: application/json

   {"ticket": "sso_...", "event_id": "<опционально UUID>"}
   ```
   Тикет сгорает сразу после первого обмена (`used_at = NOW()`). Повторный запрос с тем же тикетом вернёт `{"active": false}`. Внешний сервис выставляет пользователю свою локальную сессионную куку.

---

## 4. Обмен данными с Ядром (оценки, апелляции, аудит жюри)

После авторизации внешний сервис работает с данными строго через стандартные эндпоинты Ядра с заголовками `X-Module-Id` и `X-Module-Key`:

1. **Получить обезличенный список участников:** `POST /core/cohort/query` → вернёт `[{local_id, fields}]`.
2. **Прочитать факты других модулей (разрешённые манифестом):** `POST /core/facts/query`.
3. **Записать оценку или статус апелляции:** `POST /core/facts/write`:
   ```json
   {
     "event_id": "11111111-2222-3333-4444-555555555555",
     "acted_by": "jury_ivanov",
     "items": [
       {
         "local_id": "loc_a1b2c3d4e5f6",
         "field_key": "mod.appeals_portal.final_score",
         "value": 47.5,
         "idempotency_key": "appeal-loc_a1b2c3d4e5f6-v2"
       }
     ]
   }
   ```
   - Поле `acted_by` обязательно заполняйте при действиях жюри/модераторов: если у мероприятия включён режим `PROTOCOL`, Ядро запишет старое/новое значение и `acted_by` в хеш-цепочку Порта логов.
   - `idempotency_key` защищает от дублей при повторных кликах или сетевых ретраях.
   - Если мероприятие заморожено (`FROZEN`), Ядро вернёт `409 Conflict` и запишет попытку изменения в аудит.

---

## 5. Чек-лист перед выкаткой внешнего сервиса

- [ ] Зарегистрирован `manifest.yaml`, ключ `X-Module-Key` лежит только в `.env` (не в Git).
- [ ] В `POST`-формах внешнего сервиса есть CSRF-защита и проверка ролей (`global_roles` / `event_roles`) из `introspect`/`exchange`.
- [ ] При `active: false` пользователь перенаправляется на `/login` портала CMSAstro.
- [ ] В URL, логах и HTML внешнего сервиса нигде не фигурируют `gid` и персональные данные.
- [ ] В шапке внешнего сервиса есть кнопка возврата на основной портал (`https://cms.v.maxiark.ru`).
- [ ] Сервис добавлен в `/admin/settings` → «Внешние сервисы» с правильным списком `required_roles`.
