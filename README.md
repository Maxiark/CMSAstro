# Olympiad Contingent System — Wave 0 (Foundation & Contracts)

Минимальное Ядро (Core) + Оболочка доверенных драйверов ПДн + Независимые модули мероприятий.

## Архитектурные слои
1. **Слой 1 · Минимальное Ядро (`src/core/`)** — аутентификация, проверка `manifest.yaml`, трансляция `gid ↔ local_id`, SQL-шлюз (`Subjects`, `Events`, `Facts`, `field_registry`, `pii_vault`) и Порт событий/логов.
2. **Слой 2 · Оболочка драйверов (`src/drivers/`)** — единственные процессы с привилегированным доступом к ПДн: Почтальон (TG/MAX/Email), File Vault (Класс 1 ПДн + Класс 2 TTL-кеш) и Бланки/Экспорт.
3. **Слой 3 · Модули мероприятий (`src/modules/`, `examples/`)** — самобытные программы с `manifest.yaml`, работающие строго с `local_id` и `file_id`.

## Быстрый старт и проверка Wave 0
```bash
python3 scripts/init_env.py          # сгенерировать .env с паролями и ключом ПДн (0600)
python3 scripts/check_manifests.py   # проверить manifest.yaml и схемы форм
python3 scripts/build_kb.py --check  # проверить библиотеку знаний и граф вызовов
docker compose up -d postgres        # поднять БД и накатить 001_init_core.sql
```
