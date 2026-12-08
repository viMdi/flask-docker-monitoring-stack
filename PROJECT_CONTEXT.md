# PROJECT_CONTEXT: UptimeGuard (get200)

## 1. Общая информация
*   **Название:** UptimeGuard (домен: `uptimeguard.ru`)
*   **Суть:** B2B SaaS сервис мониторинга доступности сайтов, SSL-сертификатов и ключевых слов.
*   **Репозиторий:** `viMdi/flask-docker-monitoring-stack`
*   **Инфраструктура:** VPS (Fornex, 2ГБ RAM, Debian 12), Nginx (reverse proxy, HTTP/2, HSTS, Rate-limit 429), PostgreSQL 15, Docker Compose (healthcheck, mem_limit 512/384/384/128, restart: unless-stopped).
*   **CI/CD:** GitHub Actions собирает образ в GHCR и деплоит на сервер по SSH.

## 2. Стек и структура
*   `app.py` — Основное Flask-приложение (роуты, авторизация, CSRF через Flask-WTF, `db_session` context manager, инициализация БД через ретраи).
*   `checker.py` — Фоновый воркер (интервал 60 сек с monotonic sleep). Проверяет доступность, SSL, ключевые слова. Реализована State Machine (алерты только при смене состояния, напоминания раз в 30 мин).
*   `utils.py` — Утилиты: `is_safe_url` (SSRF-защита, IPv6, CGNAT, allowlist портов), `check_site_availability` (пиннинг IP через кастомный DNS-резолвер, SNI сохранен, `verify=True`, лимит тела 512КБ), `check_ssl_expiry`, `check_keyword_in_response`.
*   `templates/` — HTML (Jinja2). На всех 6 POST-формах внедрен `csrf_token`.
*   `nginx.conf` — `resolver 127.0.0.11 valid=10s`, `set $backend`, X-Forwarded-*, `limit_req_status 429`, раздельные зоны (`api_limit` 2r/s, `auth_limit` 1r/s), HSTS, http2.

## 3. База данных (PostgreSQL)
Таблица `users`: `id`, `username`, `password_hash`, `created_at`.
Таблица `monitors`: `id`, `user_id`, `url`, `telegram_chat_id`, `is_active`, `last_check`, `ssl_days_left`, `expected_keyword`, `last_is_up`, `last_alert_at`, `ssl_alert_date`. *(UNIQUE(user_id, url))*
Таблица `checks`: `id`, `url`, `status_code`, `is_up`, `ip_address`, `created_at`.

## 4. Безопасность и надежность (Реализовано)
*   Защита от SSRF (все IP проверяются, порты 80/443/8080/8443).
*   Защита от подмены DNS (TOCTOU) через пиннинг IP в `socket.getaddrinfo`.
*   Защита от CSRF, Session Fixation, Open Redirect, IDOR.
*   БД не течет (contextmanager `db_session`), при старте `init_db` делает 10 ретраев.
*   Ограничение парсинга тела ответа (512 КБ, 10 сек) — защита от OOM.
*   Секреты (токен бота) вырезаются из логов при ошибках.
