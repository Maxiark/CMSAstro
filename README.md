# CMSAstro — Платформа управления олимпиадным контингентом (Wave 10)

Рабочий прототип платформы управления олимпиадным контингентом: Минимальное Ядро (`Core`) + Оболочка доверенных драйверов ПДн (HTTP File Vault и каскадный Почтальон `Email → Telegram → MAX`) + Единый веб-портал (Jinja2 + HTMX) + Модули мероприятий (`probnik_autumn_2026`, `camp`, `rating`) + Автономный Layer-3 сервис слепой онлайн-проверки сканов жюри (`services/grading_portal`).

## Архитектурные слои

1. **Слой 1 · Минимальное Ядро (`src/core/`)** — аутентификация (`HttpOnly`-кука + `COOKIE_DOMAIN`), проверка `manifest.yaml` (deny-by-default), трансляция `gid ↔ local_id`, SQL-шлюз (`Subjects`, `Events`, `Facts`, `field_registry`, `pii_vault`, `site_settings`, `invites`, `sso_tickets`, `camp_applications`, `import_batches`), массовый импорт базы учеников и таблиц результатов CSV/XLSX (`importer.py`), перевод учебного года, протокольный аудит (`STANDARD`/`PROTOCOL`) и хеш-цепочка Порта логов (`core:9100`).
2. **Слой 2 · Оболочка драйверов (`src/drivers/`)** — `log_collector`, `file_vault` + HTTP-шлюз `file_vault_http` (AEAD Class 1 + 60-секундные HMAC-ссылки), каскадный `notifier` + `notifier_worker` (**Яндекс SMTP → Telegram → MAX**), `blanks` (анти-CSV-инъекции).
3. **Слой 3 · Модули и внешние сервисы (`src/modules/`, `services/`)** — `probnik_autumn_2026`, `camp`, `rating` (взвешенный рейтинг по нескольким пробникам) (полный цикл сборов: отбор, документы, операционные статусы `CHECKED_IN`/`DEPARTED`, внутренние туры, преподаватели/жюри) и автономный сервис `services/grading_portal/` (слепая проверка сканов жюри, спорные оценки `DISPUTED`, финализация `JURY_CHAIR`, SSO через `POST /core/auth/introspect`).
4. **Единый веб-портал (`src/ui/`)** — `/login`, `/register`, `/me` (очищенный кабинет ученика без техжаргона и неприглашённых форм, человекочитаемые статусы и результаты, календарь дедлайнов, инвайт родителя), `/me/camps/{event_id}` (реальная загрузка сканов в шифрованный File Vault + «Памятка участника»), `/staff/events` (кабинет штаба/тренеров с доступом только к своим мероприятиям), `/admin` (мероприятия и запись участников), `/admin/import` (массовый импорт учеников и результатов), `/admin/camps/{event_id}` (отбор, защищённый просмотр сканов `/files/{file_id}`, памятка `/info`, модерация, `CHECKED_IN`/`DEPARTED`, внутренние туры, штаб, ведомость `attendance.html`, HTMX-конструктор анкеты с выбором `Сейф ПДн`/`TTL`, лента объявлений с рассылкой, интерактивная таблица-ведомость `/sheet` с вставкой из Google Таблиц, учёт «На базе и питание» `/headcount` с прогнозом завтрак/обед/ужин), `/admin/events/{event_id}` (универсальное управление пробниками: участники, баллы, CSV/XLSX, штаб), `/admin/ratings/{event_id}` (конструктор весов, лидерборд и экспорт CSV), `/admin/users` и `/admin/settings` (включая сворачиваемую регистрацию `manifest.yaml`).

## Документация и тестовые данные

- `examples/sample_students_roster.csv` — готовый тестовый список из 20 выдуманных учеников (копируется в Docker-образ).
- `scripts/seed_demo_cohort.py` — идемпотентный скрипт развёртывания тестового стенда (20 учеников, 3 сотрудника, осенний пробник с баллами и зимние сборы).
- `docs/GRADING_PORTAL_GUIDE.md` — развёртывание и работа сервиса слепой проверки сканов жюри + HTTP File Vault.
- `docs/CAMP_AND_IMPORT_GUIDE.md` — массовый импорт CSV/XLSX (ученики и результаты с возвратом брака) и полный цикл сборов.
- `docs/NOTIFIER_SETUP_GUIDE.md` — матрица доступов и настройка почтальона (Яндекс SMTP, Telegram, MAX).
- `docs/EXTERNAL_SERVICES_GUIDE.md` — подключение любых внешних сервисов (SSO `introspect` / `exchange`, Caddy, сеть `caddy_net`).
- `docs/LMS_INTEGRATION_BLUEPRINT.md` — набросок стыковки собственной LMS и дорожная карта доп. функций.
- `docs/MODULE_DEV_GUIDE.md` — руководство разработчика модулей (`manifest.yaml`, роли, формы, ретеншн).
- `docs/knowledge_base.md` и `docs/call_graph.mmd` — автогенерируемая карта классов, функций и вызовов (`scripts/build_kb.py`).

## Быстрый старт, CI и тестовый стенд

В GitHub Actions (`.github/workflows/deploy.yml`) на каждый пуш поднимается временный контейнер `postgres:16-alpine`, накатываются все миграции `db/migrations/*.sql` (плюс повторная проверка идемпотентности `003..006`) и прогоняется `tests/test_postgres_integration.py` на реальном PostgreSQL до начала деплоя.

```bash
python3 scripts/init_env.py          # сгенерировать .env с паролями и ключом ПДн (chmod 0600)
python3 scripts/check_manifests.py   # проверить manifest.yaml и JSON-схемы форм
python3 scripts/build_kb.py --check  # проверить актуальность knowledge_base.md и call_graph.mmd
python3 -m unittest discover -s tests -v

# Развернуть тестовый стенд на сервере (после накатки миграций 001..006):
docker compose exec core python3 scripts/seed_demo_cohort.py
```
