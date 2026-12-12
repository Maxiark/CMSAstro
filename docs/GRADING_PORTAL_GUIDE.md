# Руководство: Сервис слепой онлайн-проверки работ жюри (`grading_portal`) и HTTP File Vault

Сервис `services/grading_portal/` — это эталонный отдельный сервис **Слоя 3 (Layer 3)** для проведения тестировочных мероприятий с ручной онлайн-проверкой сканов работ жюри. Он полностью изолирован от базы Ядра и `pii_vault`, работает строго по слепым `local_id` и использует единый вход через `POST /core/auth/introspect`.

---

## 1. Как устроена работа жюри (сквозной поток)

1. **Авторизация (SSO):** член жюри (`JURY` / `JURY_MEMBER`) или председатель (`JURY_CHAIR` / `SYSTEM_ADMIN`) входит один раз на основном портале (`https://cms.v.maxiark.ru/login`) и нажимает кнопку «Проверка работ» в шапке.
2. **Слепая очередь (`/grading`):** сервис показывает только код работы (`local_id`), ссылку на скан (60-секундный подписанный URL из `file_vault_http`) и поля баллов по задачам (`З1`, `З2`, `З3`). ФИО и `gid` полностью скрыты.
3. **Оценка или эскалация:**
   - Кнопка **«Оценить»** суммирует баллы, переводит работу в статус `GRADED` и отправляет результат в Ядро (`POST /core/facts/write` с `acted_by`). При включённом режиме `PROTOCOL` Ядро пишет каждый балл и `acted_by` в хеш-цепочку Порта логов.
   - Кнопка **«Спорная»** переводит работу в `DISPUTED` с комментарием проверяющего.
4. **Финализация председателем (`JURY_CHAIR`):** председатель видит спорные работы и утверждает итоговый балл кнопкой **«Утвердить (Председатель)»** → `FINALIZED`.
5. **Заморозка (`Freeze`):** после нажатия `Freeze` на мероприятии в админке CMSAstro Ядро блокирует любые дальнейшие изменения оценок с ответом `409 Conflict`.

---

## 2. Запуск `grading_portal` рядом с CMSAstro на VPS

1. Зарегистрируйте манифест модуля в Ядре и сохраните выданный `X-Module-Key`:
   ```bash
   cd /opt/docker/CMSAstro
   docker compose exec core python3 -m src.core.cli register-module --manifest services/grading_portal/manifest.yaml
   ```
2. Задайте `GRADING_MODULE_KEY=<выданный ключ>` и запустите контейнер в общей сети `caddy_net`:
   ```bash
   cd /opt/docker/CMSAstro/services/grading_portal
   GRADING_MODULE_KEY=mod_... docker compose up -d --build
   ```
3. Добавьте маршрут в `/opt/docker/caddynet/sites/grading.caddy` (или подпуть в `cmsastro.caddy`):
   ```caddyfile
   grading.v.maxiark.ru {
       reverse_proxy grading-portal:8081
   }
   ```
   и выполните `docker exec shared-caddy caddy reload --config /etc/caddy/Caddyfile`.
4. В `/admin/settings` → «Подключённые внешние сервисы» добавьте кнопку:
   - `app_id`: `grading_portal`, `title`: `Проверка работ`, `url`: `https://grading.v.maxiark.ru/grading`, `required_roles`: `JURY,JURY_CHAIR`.

---

## 3. HTTP-шлюз File Vault (`src/drivers/file_vault_http.py`)

Шлюз Слоя 2 обеспечивает реальную загрузку и защищённый просмотр файлов (документов сборов и сканов работ):
- `POST /vault/upload` (требует `X-Vault-Token`): шифрует файлы Class 1 (`pii_vault`) алгоритмом **AES-256-GCM** с привязкой AAD=`file_id` (на диске никогда не лежит открытый PDF/JPG), а файлы Class 2 (`event_ttl`) сохраняет с метаданными срока жизни.
- `POST /vault/sign` (требует `X-Vault-Token`): выпускает одноразовую HMAC-подписанную ссылку сроком на **60 секунд** (`/vault/view/{file_id}?exp=...&sig=...`).
- `GET /vault/view/{file_id}`: проверяет подпись и срок действия, расшифровывает файл в оперативной памяти и отдаёт браузеру с заголовками `Cache-Control: no-store` и `X-Content-Type-Options: nosniff`.
