#!/bin/bash
set -euo pipefail

STATE_FILE="/tmp/silentping-watchdog.state"
LOG_PREFIX="[WATCHDOG]"
CHECKS_FRESHNESS_MINUTES=3

# Функция отправки TG
send_tg() {
    local text="$1"
    source .env
    if [[ -z "${TG_BOT_TOKEN:-}" || -z "${TG_CHAT_ID:-}" ]]; then
        echo "$LOG_PREFIX TG secrets missing, skipping alert"
        return 1
    fi
    curl -s -X POST "https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage" \
        -d chat_id="$TG_CHAT_ID" \
        -d text="$text" \
        -d disable_web_page_preview=true >/dev/null
}

# Функция проверки свежести checks
check_freshness() {
    local max_age
    max_age=$(docker compose exec -T psqldatabases sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "SELECT EXTRACT(EPOCH FROM (NOW() - max(created_at))) FROM checks WHERE monitor_id IS NOT NULL;"' 2>/dev/null)
    if [[ -z "$max_age" ]]; then
        echo "$LOG_PREFIX freshness check failed: no result"
        return 1
    fi
    local threshold=$((CHECKS_FRESHNESS_MINUTES * 60))
    if (( $(echo "$max_age > $threshold" | bc -l) )); then
        echo "$LOG_PREFIX checks are stale: ${max_age}s old (threshold ${threshold}s)"
        return 1
    fi
    return 0
}

# Основная логика
main() {
    local healthy=true
    local failures=""

    # Проверка 1: worker запущен
    if ! docker inspect flask-docker-monitoring-stack-worker-1 --format='{{.State.Running}}' 2>/dev/null | grep -q true; then
        healthy=false
        failures+="worker not running; "
    fi

    # Проверка 2: checks свежие
    if ! check_freshness; then
        healthy=false
        failures+="checks stale; "
    fi

    # Проверка 3: web отвечает
    if ! curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1:5000/ping | grep -q 200; then
        healthy=false
        failures+="web not responding; "
    fi

    # Читаем предыдущее состояние
    local prev_state="OK"
    if [[ -f "$STATE_FILE" ]]; then
        prev_state=$(cat "$STATE_FILE")
    fi

    if [[ "$healthy" == true ]]; then
        if [[ "$prev_state" != "OK" ]]; then
            echo "$LOG_PREFIX recovered: all checks passed"
            echo "OK" > "$STATE_FILE"
            send_tg "✅ SilentPing watchdog: все системы восстановлены"
        fi
    else
        if [[ "$prev_state" != "ALERT" ]]; then
            echo "$LOG_PREFIX ALERT: $failures"
            echo "ALERT" > "$STATE_FILE"
            send_tg "🚨 SilentPing watchdog: ${failures%%; }"
        else
            echo "$LOG_PREFIX still failing: $failures"
        fi
    fi
}

# flock защищает от параллельных запусков
(
    flock -n 200 || { echo "$LOG_PREFIX another instance running, exit"; exit 0; }
    main
) 200>/var/lock/silentping-watchdog.lock
