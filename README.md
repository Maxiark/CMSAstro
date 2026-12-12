# CMSAstro — Платформа управления олимпиадным контингентом (Wave 8)

Рабочий прототип платформы управления олимпиадным контингентом: Минимальное Ядро (`Core`) + Оболочка доверенных драйверов ПДн (включая HTTP File Vault и каскадный Почтальон `Email → Telegram → MAX`) + Единый веб-портал (Jinja2 + HTMX) + Модули мероприятий (`probnik`, `camp`) + Отдельный Layer-3 сервис слепой онлайн-проверки сканов жюри (`services/grading_portal`).

## Архитектурные слои

1. **Слой 1 · Минимальное Ядро (`src/core/`)** — аутентификация (`HttpOnly`-кука + `COOKIE_DOMAIN`), проверка `manifest.yaml` (deny-by-default), трансляция `gid ↔ local_id`, SQL-шлюз (`Subjects`, `Events`, `Facts`, `field_registry`, `pii_vault`, `site_settings`, `invites`, `sso_tickets`, `camp_applications`, `import_batches`), табличный импорт CSV/XLSX (`importer.py`), перевод учебного года, протокольный аудит (`STANDARD`/`PROTOCOL`) и хеш-цепочка Порта логов (`core:9100`).
2. **Слой 2 · Оболочка драйверов (`src/drivers/`)** — `log_collector`, `file_vault` + HTTP-шлюз `file_vault_http` (AEAD Class 1 + 60-секундные HMAC-ссылки), каскадный `notifier` + `notifier_worker` (**Яндекс SMTP → Telegram → MAX**), `blanks` (анти-CSV-инъекции).
3. **Слой 3 · Модули и внешние сервисы (`src/modules/`, `services/`)** — `probnik`, `camp` (полный цикл сборов) и автономный сервис `services/grading_portal/` (слепая проверка сканов жюри, спорные оценки `DISPUTED`, финализация `JURY_CHAIR`, SSO через `POST /core/auth/introspect`).
4. **Единый веб-портал (`src/ui/`)** — `/login`, `/register`, `/me` (профиль, календарь дедлайнов, анкеты, инвайт родителя), `/me/camps/{event_id}`, `/admin`, `/admin/import`, `/admin/camps/{event_id}` (+ печатная ведомость `attendance.html`), `/admin/users`, `/admin/settings`.

## Документация проекта

- `docs/GRADING_PORTAL_GUIDE.md` — развёртывание и работа сервиса слепой проверки сканов жюри + HTTP File Vault.
- `docs/CAMP_AND_IMPORT_GUIDE.md` — массовый импорт CSV/XLSX (с возвратом брака) и полный цикл сборов.
- `docs/NOTIFIER_SETUP_GUIDE.md` — матрица доступов и настройка почтальона (Яндекс SMTP, Telegram, MAX).
- `docs/EXTERNAL_SERVICES_GUIDE.md` — подключение любых внешних сервисов (SSO `introspect` / `exchange`, Caddy).
- `docs/LMS_INTEGRATION_BLUEPRINT.md` — набросок стыковки собственной LMS и дорожная карта доп. функций.
- `docs/MODULE_DEV_GUIDE.md` — руководство разработчика модулей (`manifest.yaml`, роли, формы, ретеншн).
- `docs/knowledge_base.md` и `docs/call_graph.mmd` — автогенерируемая карта классов, функций и вызовов (`scripts/build_kb.py`).

## Быстрый старт и проверка

```bash
python3 scripts/init_env.py          # сгенерировать .env с паролями и ключом ПДн (chmod 0600)
python3 scripts/check_manifests.py   # проверить manifest.yaml и JSON-схемы форм
python3 scripts/build_kb.py --check  # проверить актуальность knowledge_base.md и call_graph.mmd
python3 -m unittest discover -s tests -v
```
