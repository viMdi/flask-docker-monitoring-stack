# Ops scripts

Операционный слой SilentPing. Крон - состояние хоста (/var/spool/cron/crontabs/qoqo1),
в репо не хранится. При переезде сервера расписание восстанавливать по этому файлу.

## watchdog.sh
Проверяет: контейнер worker запущен, в checks есть свежие строки (<3 мин), web отвечает /ping.
TG-алерт только на переходах: OK->ALERT (алерт) и ALERT->OK (recovery).
Дедуп: /tmp/silentping-watchdog.state. Секреты читает из .env (не хардкодятся).

Крон:
* * * * * cd /home/qoqo1/projects/flask-docker-monitoring-stack && ./scripts/watchdog.sh >> /tmp/silentping-watchdog.log 2>&1

## backup-pg.sh
Ежедневный портабельный pg_dump (--no-owner --no-privileges), gzip, ротация файлов старше 7 дней.
set -euo pipefail: nonzero exit при сбое любого этапа. Лог: ~/backups/backup-pg.log.

Крон:
0 3 * * * /home/qoqo1/projects/flask-docker-monitoring-stack/scripts/backup-pg.sh >> /home/qoqo1/backups/backup-pg.log 2>&1
