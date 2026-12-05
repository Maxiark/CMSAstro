# Руководство разработчика модуля (`docs/MODULE_DEV_GUIDE.md`)

Этот документ — полное техническое задание для создания и подключения нового модуля мероприятия (пробника, вступительного теста, сборов, регистрации точек, рейтинга и др.) **без необходимости читать или менять код Ядра**.

## 1. Ментальная модель за 60 секунд

Система разделена на три слоя:

1. **Ядро (`core`)** — держит БД контингента, Сейф ПДн (`pii_vault`), авторизацию, проверку манифестов, таблицу `gid ↔ local_id` и Порт логов.

2. **Оболочка драйверов (`drivers`)** — единственные сервисы, которым доступны ПДн и файлы (Почтальон TG/MAX/Email, File Vault, Драйвер Бланков).

3. **Ваш модуль** — независимая программа со своей внутренней логикой (опросы, проверка тестов, квоты, теневые проверки `2/2`, расписание туров).

### Четыре жёстких правила для автора модуля

* **Deny-by-Default:** всё, что не прописано явно в вашем `manifest.yaml`, Ядро отклоняет с кодом `403 Forbidden` и записывает в Порт логов.

* **Никаких ПДн и глобальных `gid`:** Ядро выдаёт вашему мероприятию уникальные слепые идентификаторы `local_id` (`loc_...`). Вы никогда не видите ФИО, телефоны, Telegram, email или настоящий `gid`. В двух разных мероприятиях один и тот же ученик имеет **разные** `local_id`.

* **Никаких прямых импортов Ядра и БД:** модуль общается с Ядром **только по HTTP API** с заголовками `X-Module-Id` и `X-Module-Key`. Импортировать `src.core.db`, `src.core.pii_vault` или `src.drivers` запрещено.

* **Идемпотентность всех записей и рассылок:** любая запись факта (`facts/write`) и рассылка (`notify`) обязана передавать `idempotency_key` / `idempotency_prefix`, чтобы повторный запуск скрипта не создал дублей.

## 2. Рекомендуемая структура папки модуля

```
src/modules/<module_id>/
├── __init__.py          # 1-строчный docstring о назначении модуля
├── manifest.yaml        # Паспорт прав модуля (проверяется check_manifests.py)
├── forms/               # Декларативные JSON-схемы форм для Единого UI
│   └── reg_form.json
├── client.py            # HTTP-клиент к Ядру (можно переиспользовать CoreApiClient)
├── service.py           # Ваша бизнес-логика (работает строго с local_id)
└── tests/               # Юнит-тесты логики + негативные тесты на 403

```

## 3. Спецификация `manifest.yaml`

Манифест валидируется строгой JSON-схемой (`contracts/manifest.schema.json`, `additionalProperties: false` — любые неизвестные поля запрещены).

### Полный шаблон с пояснениями

```
# Обязательные поля паспорта
module_id: "camp_winter_2027"        # ^[a-z][a-z0-9_]{2,48}$ — только lowercase snake_case
version: "1.0.0"                     # SemVer X.Y.Z
display_name: "Зимние сборы 2027"    # Название в админке и Едином UI

# 1. Чтение контингента (запрещены любые поля с префиксом pii.*)
cohort_read:
  allowed_filters:                   # По каким полям можно фильтровать выборку
    - "core.grade"
    - "core.region"
  returned_fields:                   # Какие поля Ядро вернёт рядом с local_id
    - "core.grade"
    - "core.region"

# 2. Запись фактов/статусов в core.facts (автоматически попадают в core.field_registry)
# Ключ ОБЯЗАН начинаться с "mod.<module_id>."
facts_write:
  metrics:
    - key: "mod.camp_winter_2027.status"
      data_type: "enum"              # int | decimal | string | bool | enum | file_id | json
      visibility: "public_to_modules" # public_to_modules | private_to_owner
      description: "Статус участника на зимних сборах (INVITED / ADMITTED / DECLINED)"
    - key: "mod.camp_winter_2027.passport_file"
      data_type: "file_id"
      visibility: "private_to_owner"
      description: "Ссылка на скан паспорта в File Vault"

# 3. Запрашиваемые права к Оболочке драйверов (указывайте только реально нужные!)
drivers:
  notifications:
    allowed_templates:               # Имена заранее утверждённых плоских {{var}} шаблонов
      - "camp_invite"
      - "camp_admitted"
  files:
    allow_classes:                   # "event_ttl" (временный кеш) и/или "pii_vault" (ПДн)
      - "pii_vault"
      - "event_ttl"
    ttl_days: 30                     # Срок жизни для класса event_ttl (1..365)
  blanks:
    allow_render: true               # Право заказывать PDF/XLSX через Драйвер Бланков

# 4. События (опционально)
events:
  subscribe:
    - "module.probnik_autumn_2026.graded"
  publish:
    - "module.camp_winter_2027.finalized"

# 5. Декларативные формы, которые Единый UI отрендерит за вас
forms:
  - form_id: "camp_reg"
    schema_file: "forms/camp_reg.json"

```

## 4. Справочник HTTP API Ядра для модулей

**Базовый URL внутри Docker-сети:** `http://core:8000` (или локально `http://127.0.0.1:8000`).

**Обязательные заголовки на каждый запрос:**

```
Content-Type: application/json
X-Module-Id: <ваш_module_id>
X-Module-Key: <секретный_ключ_из_register-module>

```

**Общие коды ошибок Ядра:**

* `401 Unauthorized` — неверный `X-Module-Id` или `X-Module-Key`.

* `403 Forbidden` — попытка обратиться к чужому `event_id`, полю `pii.*`, незадекларированному фильтру, чужому неймспейсу метрики, неразрешённому шаблону или классу файлов.

* `404 Not Found` — неизвестный `local_id` внутри указанного `event_id`.

* `422 Unprocessable Entity` — ошибка формата JSON или лишнее незадекларированное поле (`extra="forbid"`).

### 4.1. Получить слепой список участников (`POST /core/cohort/query`)

Возвращает участников, подходящих под фильтр, и выдаёт (или переиспользует) их `local_id` для вашего `event_id`.

**Запрос:**

```
{
  "event_id": "f4f2e517-8a29-4e18-b280-11abb5f97d56",
  "filters": { "core.grade": 9, "core.region": "Moscow" },
  "fields": ["core.grade", "core.region"],
  "limit": 100
}

```

**Ответ (`200 OK`):**

```
[
  {
    "local_id": "loc_9a81f2c01b3d",
    "fields": { "core.grade": 9, "core.region": "Moscow" }
  }
]

```

### 4.2. Записать факты, баллы или статусы (`POST /core/facts/write`)

Ядро само переводит `local_id → gid`, сохраняет срез `grade_at_event` и проверяет статус заморозки `frozen_at`.

**Запрос:**

```
{
  "event_id": "f4f2e517-8a29-4e18-b280-11abb5f97d56",
  "items": [
    {
      "local_id": "loc_9a81f2c01b3d",
      "field_key": "mod.probnik_autumn_2026.score",
      "value": 85,
      "idempotency_key": "score:ev1:loc_9a81f2c01b3d"
    }
  ]
}

```

**Ответ (`200 OK`):**

```
{ "recorded": 1, "frozen_alert": false }

```

> **Важно про Freeze:** если ответ содержит `"frozen_alert": true`, это означает, что запуск заморожен администратором. Ваш модуль **не должен** автоматически рассылать участникам новые итоги или запускать следующий этап — дождитесь ручного подтверждения новой ревизии администратором.

### 4.3. Прочитать факты других модулей (`POST /core/facts/query`)

Позволяет получить значения метрик (например, баллы пробника для модуля сборов/рейтинга). Доступны только поля с `visibility = public_to_modules` и собственные поля вашего модуля; любые `pii.*` возвращают `403`.

**Запрос:**

```
{
  "event_id": "f4f2e517-8a29-4e18-b280-11abb5f97d56",
  "local_ids": ["loc_9a81f2c01b3d"],
  "field_keys": ["mod.probnik_autumn_2026.score"]
}

```

**Ответ (`200 OK`):**

```
{
  "loc_9a81f2c01b3d": { "mod.probnik_autumn_2026.score": 85 }
}

```

### 4.4. Отправить уведомления через Почтальона (`POST /core/notify`)

Ядро создаёт одноразовые `delivery_tickets` для Драйвера Почтальона (TG → MAX → Email). Сырой текст запрещён — передавайте только `template_id` и плоские значения `flat_vars`.

**Запрос:**

```
{
  "event_id": "f4f2e517-8a29-4e18-b280-11abb5f97d56",
  "local_ids": ["loc_9a81f2c01b3d"],
  "template_id": "probnik_invite",
  "flat_vars": { "event": "Осенний пробник 2026", "date": "15 декабря" },
  "idempotency_prefix": "inv_2026_12_01"
}

```

**Ответ (`202 Accepted`):**

```
{ "queued_tickets": 1 }

```

### 4.5. Выделить слот загрузки файла в File Vault (`POST /core/files/slot`)

Модуль никогда не принимает файлы на свой диск. Вместо этого вы запрашиваете слот, отдаёте `upload_token` браузеру/UI, а себе сохраняете только обезличенный `file_id`.

**Запрос:**

```
{
  "event_id": "f4f2e517-8a29-4e18-b280-11abb5f97d56",
  "local_id": "loc_9a81f2c01b3d",
  "file_class": "event_ttl",
  "mime_type": "application/pdf",
  "max_size_bytes": 10485760
}

```

**Ответ (`200 OK`):**

```
{
  "file_id": "7f3c9b2e-11a4-4d09-9e01-42c6a1f0b912",
  "upload_token": "up_...",
  "file_class": "event_ttl"
}

```

### 4.6. Заказать сборку именных бланков / ведомости (`POST /core/blanks/render`)

Передаёт задание Драйверу Бланков (он сам подставит ФИО по `gid`). Поле `reason` обязательно и уходит в Порт логов.

**Запрос:**

```
{
  "event_id": "f4f2e517-8a29-4e18-b280-11abb5f97d56",
  "local_ids": ["loc_9a81f2c01b3d"],
  "template_id": "tour_blank_v1",
  "output_format": "PDF",
  "reason": "Печать бланков для точки проведения №7"
}

```

**Ответ (`200 OK`):**

```
{
  "render_job_id": "2c8d1f0a-...",
  "subject_count": 1,
  "output_format": "PDF"
}

```

## 5. Как описывать формы (`forms/*.json`) и работать с Единым UI

Вам **не нужно верстать HTML-страницы** для анкет. Достаточно положить JSON-файл в `forms/` и указать его в `manifest.yaml`. Единый UI сам отрендерит форму и разведёт поля по нужным хранилищам на основе поля `target`:

| Значение `target` | Куда уходят данные при отправке формы | Что получает ваш модуль | 
| ----- | ----- | ----- | 
| `module` | Напрямую на ваш модуль | Значение поля как есть (`slot_time: "10:00"`) | 
| `core_pii` | Напрямую в Ядро (`pii_vault`) | Ничего (или флаг `updated: true`) | 
| `file_vault_pii` | Напрямую в File Vault (Класс 1, AES-256-GCM) | Только обезличенный `file_id` | 
| `file_vault_ttl` | Напрямую в File Vault (Класс 2, автоудаление по TTL) | Только обезличенный `file_id` | 

**Допустимые типы полей (`type`):** `text`, `textarea`, `int`, `select` (требует `options`), `date`, `phone`, `email`, `file` (опционально `accept`, `max_size_mb`), `bool`.

### Взаимодействие модуля с Единым UI при вводе оценок жюри

1. Жюри авторизуется в Едином UI (сессию проверяет Ядро).

2. Единый UI отправляет введённые оценки на ваш модуль с подтверждённым заголовком `X-Acted-By: user:<jury_id>`.

3. Ваш модуль проверяет предметную логику (например, диапазон баллов `0..100`) и вызывает `POST /core/facts/write`, чтобы зафиксировать итоговый балл в Ядре.

## 6. Как узнать, какие поля уже есть в базе

Попросите администратора выполнить запрос к каталогу полей (или посмотреть страницу каталога в админке):

```
GET /core/catalog/fields

```

Ядро вернёт полный список всех полей `core.*` и `mod.<другой_модуль>.*` с указанием `owner_module`, `data_type`, `visibility` и описания. Берите в свой `manifest.yaml` только те поля, у которых `visibility = public_to_modules`.

## 7. Чеклист приемки и подключения модуля (6 шагов)

Перед передачей модуля администратору на подключение убедитесь, что выполнены все пункты:

1. **Манифест и формы валидны:** `python3 scripts/check_manifests.py` завершается с кодом `0`.

2. **Библиотека знаний обновлена:** у всех публичных классов и функций есть 1-строчный docstring, `python3 scripts/build_kb.py --check` проходит без ошибок.

3. **Изоляция слоёв соблюдена:** в коде модуля нет импортов `src.core.db`, `src.core.pii_vault`, `src.drivers` и прямых SQL-запросов к БД Ядра.

4. **Негативные тесты написаны:** в тестах модуля проверено, что попытка запросить `pii.*` или записать метрику вне `mod.<module_id>.*` корректно обрабатывает `403 Forbidden`.

5. **Ревью манифеста администратором:** администратор проверяет `manifest.yaml` «глазами» и убеждается, что модуль не просит лишних прав (например, `pii_vault`, если паспорта не нужны).

6. **Регистрация на сервере:** администратор запускает:

   ```
   docker compose exec core python3 -m src.core.cli register-module --manifest src/modules/<module_id>/manifest.yaml
   
   ```

   и передаёт вам выданный `X-Module-Key` для `.env` вашего модуля.
---

## 8. Локальные роли модуля (`event_roles`) и наследование из глобальных ролей

Ядро **не хардкодит** список ролей мероприятий. Каждый модуль сам объявляет в `manifest.yaml` секцию `event_roles`:
* Вы можете использовать стандартные коды (`EVENT_ORGANIZER`, `JURY_CHAIR`, `JURY_MEMBER`, `VENUE_ADMIN`, `TEAM_LEADER`) **или объявить свою кастомную роль** (например, `LAB_PROCTOR` для практического тура).
* Поле `inherits_from_global` позволяет автоматически унаследовать эту роль от глобальной роли Ядра (например, `["SYSTEM_ADMIN"]`).
* При назначении роли (`POST /core/events/{event_id}/roles`) Ядро проверяет, что `role_code` объявлен в `manifest.yaml` модуля, а для `VENUE_ADMIN` / `TEAM_LEADER` принимает дополнительный `scope` (например, `{"venue_id": "v7"}`).

### Пресеты срока хранения файлов (`retention_policy` в `forms/*.json`)
* `event_short` — 30 дней после мероприятия (медсправки, билеты).
* `event_tactical` — 1 год (сканы работ, протоколы апелляций).
* `legal_archive` — 5 лет (согласия на ПДн, приказы площадок).
* `profile_permanent` — постоянно в профиле (`gid`, напр. паспорт).
