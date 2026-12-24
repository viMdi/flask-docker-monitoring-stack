import os
import time
from datetime import UTC, datetime
from urllib.parse import urlparse

import psycopg2
import requests

import mailer
from models import can_check_ssl, db_session
from utils import (
    check_keyword_in_response,
    check_ssl_expiry,
    fetch_with_safe_redirects,
    is_safe_url,
)

ALERT_REPEAT_SECONDS = 1800
FLAP_CONFIRM_THRESHOLD = 2
CLEANUP_INTERVAL_SECONDS = 86400  # раз в сутки
CLEANUP_BATCH_SIZE = 5000  # строк за один delete
CLEANUP_MAX_BATCHES = 20  # потолок: 100 000 строк за один проход
SCHEDULE_TOLERANCE_SECONDS = 5
HEARTBEAT_URL = os.getenv("HEARTBEAT_URL", "").strip()
HEARTBEAT_TIMEOUT = (3, 5)


def send_heartbeat():
    if not HEARTBEAT_URL:
        return False
    try:
        resp = requests.get(HEARTBEAT_URL, timeout=HEARTBEAT_TIMEOUT)
        if resp.status_code < 400:
            return True
        print(f"[HEARTBEAT] rejected: HTTP {resp.status_code}")
        return False
    except requests.exceptions.RequestException as e:
        print(f"[HEARTBEAT] failed: {type(e).__name__}")
        return False


def get_db_connection():
    return psycopg2.connect(
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        host="psqldatabases",
        port="5432",
        connect_timeout=3,
    )


def send_alert(url, status_code, chat_id, custom_text=None):
    token = os.getenv("TG_BOT_TOKEN")
    if not token or not chat_id:
        return
    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    text = custom_text if custom_text else f"🚨 {url} is down! HTTP status: {status_code or 'No response'}"
    try:
        requests.post(api_url, json={"chat_id": chat_id, "text": text}, timeout=5)
    except Exception as e:
        safe_msg = str(e).replace(token, "***") if token else str(e)
        print(f"Telegram alert error: {safe_msg}")


def cleanup_old_checks():
    total_deleted = 0
    try:
        for _ in range(CLEANUP_MAX_BATCHES):
            with db_session() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        DELETE FROM checks
                        WHERE id IN (
                            SELECT id FROM checks
                            WHERE created_at < NOW() - INTERVAL '30 days'
                               OR (monitor_id IS NULL AND created_at < NOW() - INTERVAL '7 days')
                            LIMIT %s
                        );
                        """,
                        (CLEANUP_BATCH_SIZE,),
                    )
                    deleted = cur.rowcount
            total_deleted += deleted
            if deleted < CLEANUP_BATCH_SIZE:
                print(f"[CLEANUP] Done. Deleted {total_deleted} rows.")
                return True
        print(f"[CLEANUP] Batch limit reached, deleted {total_deleted}. Will continue next cycle.")
        return False
    except Exception as e:
        print(f"[CLEANUP ERROR] {e} (deleted so far: {total_deleted})")
        return False


def evaluate_state_machine(prev_confirmed, is_up, down_streak, up_streak, last_alert_at, now):
    if is_up:
        new_down, new_up = 0, up_streak + 1
    else:
        new_down, new_up = down_streak + 1, 0

    alert_kind = None
    confirmed = prev_confirmed
    if not is_up and new_down >= FLAP_CONFIRM_THRESHOLD and prev_confirmed is not False:
        alert_kind = "down"
        confirmed = False
    elif is_up and new_up >= FLAP_CONFIRM_THRESHOLD and prev_confirmed is False:
        alert_kind = "recovery"
        confirmed = True
    elif is_up and new_up >= FLAP_CONFIRM_THRESHOLD and prev_confirmed is None:
        confirmed = True
    elif (
        not is_up
        and prev_confirmed is False
        and last_alert_at is not None
        and (now - last_alert_at).total_seconds() >= ALERT_REPEAT_SECONDS
    ):
        alert_kind = "repeat_down"
    return alert_kind, confirmed, new_down, new_up


def check_all():
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT m.id, m.url, m.telegram_chat_id, m.expected_keyword,
                   m.last_is_up, m.last_alert_at, m.ssl_alert_date,
                   m.down_streak, m.up_streak,
                   m.user_id, u.email, u.email_verified_at IS NOT NULL AS email_verified,
                   u.plan
            FROM monitors m
            JOIN users u ON m.user_id = u.id
            WHERE m.is_active = TRUE
              AND (
                m.last_check IS NULL
                OR m.last_check < NOW() - (
                  CASE
                    WHEN u.plan = 'free' THEN INTERVAL '5 minutes'
                    ELSE INTERVAL '1 minute'
                  END
                ) + (%s * INTERVAL '1 second')
              );
            """,
            (SCHEDULE_TOLERANCE_SECONDS,),
        )
        monitors = cursor.fetchall()

        for (
            monitor_id,
            url,
            chat_id,
            expected_keyword,
            prev_up,
            last_alert_at,
            ssl_alert_date,
            down_streak,
            up_streak,
            user_id,
            email,
            email_verified,
            plan,
        ) in monitors:
            try:
                is_safe, result_data = is_safe_url(url)
                if not is_safe:
                    print(f"[BLOCKED] {url} - {result_data}")
                    continue
                checked_ip = result_data
                response, failure_reason, detail = fetch_with_safe_redirects(url, checked_ip)
                status_code = response.status_code if response is not None else None
                is_up = False
                failure_text = None
                hops = len(response.history) if response is not None else 0

                if failure_reason == "https_downgrade":
                    failure_text = f"🔥 {url} редиректит HTTPS→HTTP (plaintext): {detail}"
                elif response is None:
                    failure_text = f"🔥 {url} недоступен: {detail or failure_reason}"
                elif status_code >= 400:
                    failure_text = f"🔥 {url} вернул HTTP {status_code} (hops={hops})"
                    failure_reason = f"http_{status_code}"
                elif 200 <= status_code < 300:
                    if expected_keyword and not check_keyword_in_response(response, expected_keyword):
                        failure_text = (
                            f"⚠️  {url} доступен ({status_code}), но ключевое слово '{expected_keyword}' не найдено!"
                        )
                        failure_reason = "keyword_missing"
                    else:
                        is_up = True
                else:
                    failure_text = f"🔥 {url} вернул HTTP {status_code} без финального ответа (hops={hops})"
                    failure_reason = f"http_{status_code}_no_location"

                now = datetime.now(UTC)
                alert_kind, confirmed, new_down, new_up = evaluate_state_machine(
                    prev_up, is_up, down_streak, up_streak, last_alert_at, now
                )
                alert_sent = False
                if alert_kind in ("down", "repeat_down"):
                    send_alert(url, status_code, chat_id, custom_text=failure_text)
                    if alert_kind == "down" and email_verified and email:
                        subject = f"🚨 {url} недоступен"
                        body = (
                            f"Сайт {url} недоступен.\n\n"
                            f"HTTP статус: {status_code or 'Нет ответа'}\n\n"
                            f"Проверьте сайт и примите меры."
                        )
                        try:
                            verdict = mailer.send_email(
                                user_id, email, subject, body, kind="down", monitor_id=monitor_id
                            )
                            if verdict not in ("sent", "disabled"):
                                print(f"[EMAIL {verdict}] {url} kind=down")
                        except Exception as e:
                            print(f"[EMAIL ERROR] {url}: {type(e).__name__}")
                    alert_sent = True
                    print(f"[DOWN] {url} (Status: {status_code}, alert={alert_kind})")
                elif alert_kind == "recovery":
                    send_alert(url, status_code, chat_id, custom_text=f"✅ {url} снова работает (HTTP {status_code}).")
                    if email_verified and email:
                        subject = f"✅ {url} снова работает"
                        body = f"Сайт {url} снова работает (HTTP {status_code})."
                        try:
                            verdict = mailer.send_email(
                                user_id, email, subject, body, kind="recovery", monitor_id=monitor_id
                            )
                            if verdict not in ("sent", "disabled"):
                                print(f"[EMAIL {verdict}] {url} kind=recovery")
                        except Exception as e:
                            print(f"[EMAIL ERROR] {url}: {type(e).__name__}")
                    print(f"[OK] {url} (Status: {status_code}, alert=recovery)")
                elif is_up:
                    print(f"[OK] {url} (Status: {status_code})")
                else:
                    print(f"[DOWN] {url} (Status: {status_code}, alert=suppressed)")

                cursor.execute(
                    "INSERT INTO checks (monitor_id, url, status_code, is_up, failure_reason) VALUES (%s, %s, %s, %s, %s);",
                    (monitor_id, url, status_code, is_up, failure_reason),
                )
                cursor.execute(
                    "UPDATE monitors SET last_check = NOW(), last_is_up = %s, "
                    "last_alert_at = CASE WHEN %s THEN NOW() ELSE last_alert_at END, "
                    "down_streak = %s, up_streak = %s "
                    "WHERE id = %s;",
                    (confirmed, alert_sent, new_down, new_up, monitor_id),
                )
                conn.commit()

                parsed_url = urlparse(url)
                if not can_check_ssl(plan):
                    cursor.execute(
                        "UPDATE monitors SET ssl_days_left = NULL, ssl_alert_date = NULL "
                        "WHERE id = %s AND (ssl_days_left IS NOT NULL OR ssl_alert_date IS NOT NULL);",
                        (monitor_id,),
                    )
                    conn.commit()
                elif parsed_url.scheme == "https":
                    hostname = parsed_url.hostname
                    port = parsed_url.port or 443
                    days_left, ssl_error = check_ssl_expiry(checked_ip, hostname, port)
                    if days_left is not None:
                        print(f"[SSL] {url} expires in {days_left} days")
                        cursor.execute(
                            "UPDATE monitors SET ssl_days_left = %s WHERE id = %s;",
                            (days_left, monitor_id),
                        )
                        conn.commit()
                        if days_left <= 10 and ssl_alert_date != now.date():
                            send_alert(
                                url,
                                200,
                                chat_id,
                                custom_text=f"⚠️ SSL-сертификат {url} истекает через {days_left} дн.!",
                            )
                            cursor.execute(
                                "UPDATE monitors SET ssl_alert_date = %s WHERE id = %s;",
                                (now.date(), monitor_id),
                            )
                            conn.commit()
                    elif ssl_error:
                        print(f"[SSL ERROR] {url}: {ssl_error}")
            except Exception as e:
                print(f"[FATAL ERROR] Skipping monitor {url}: {e}")
                if conn:
                    conn.rollback()
                continue

        return True

    except Exception as e:
        print(f"Worker DB error: {e}")
        if conn:
            conn.rollback()
        return False

    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


if __name__ == "__main__":
    print("Background checker started...")
    print(f"[HEARTBEAT] {'enabled' if HEARTBEAT_URL else 'disabled (HEARTBEAT_URL is empty)'}")
    last_cleanup = None
    while True:
        started = time.monotonic()
        cycle_ok = check_all()
        if cycle_ok:
            send_heartbeat()
        else:
            print("[HEARTBEAT] skipped: cycle failed")

        if last_cleanup is None or time.monotonic() - last_cleanup >= CLEANUP_INTERVAL_SECONDS:
            if cleanup_old_checks():
                last_cleanup = time.monotonic()

        elapsed = time.monotonic() - started
        time.sleep(max(5, 60 - elapsed))
