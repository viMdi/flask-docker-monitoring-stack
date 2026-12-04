import os
import time
import psycopg2
import requests
from urllib.parse import urlparse
from utils import is_safe_url, check_site_availability, check_ssl_expiry, check_keyword_in_response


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
        requests.post(
            api_url,
            json={"chat_id": chat_id, "text": text},
            timeout=5,
        )
    except Exception as e:
        safe_msg = str(e).replace(token, "***") if token else str(e)
        print(f"Telegram alert error: {safe_msg}")


def check_all():
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, url, telegram_chat_id, expected_keyword FROM monitors WHERE is_active = TRUE;")
        monitors = cursor.fetchall()

        for monitor in monitors:
            monitor_id, url, chat_id, expected_keyword = monitor

            try:
                is_safe, result_data = is_safe_url(url)
                if not is_safe:
                    print(f"[BLOCKED] {url} - {result_data}")
                    continue

                checked_ip = result_data
                status_code = None
                is_up = False

                response, error_msg = check_site_availability(url, checked_ip)

                if response is not None:
                    status_code = response.status_code
                    if status_code < 400:
                        if expected_keyword and not check_keyword_in_response(response, expected_keyword):
                            is_up = False
                            print(f"[KEYWORD MISSING] {url} (Искали: '{expected_keyword}')")
                            send_alert(
                                url,
                                status_code,
                                chat_id,
                                custom_text=f"⚠️ {url} доступен ({status_code}), но ключевое слово '{expected_keyword}' не найдено!",
                            )
                        else:
                            is_up = True
                            print(f"[OK] {url} (Status: {status_code})")
                    else:
                        print(f"[DOWN] {url} (Status: {status_code})")
                        send_alert(url, status_code, chat_id)
                else:
                    print(f"[ERROR] {url} is unreachable: {error_msg}")
                    send_alert(url, None, chat_id)

                cursor.execute(
                    "INSERT INTO checks (url, status_code, is_up) VALUES (%s, %s, %s);",
                    (url, status_code, is_up),
                )
                cursor.execute(
                    "UPDATE monitors SET last_check = NOW() WHERE id = %s;",
                    (monitor_id,),
                )
                conn.commit()

                parsed_url = urlparse(url)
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

                    if days_left <= 10:
                        msg = f"⚠️ ВНИМАНИЕ! SSL-сертификат для {url} истекает через {days_left} дней!"
                        send_alert(url, 200, chat_id, custom_text=msg)
                elif ssl_error:
                    print(f"[SSL ERROR] {url}: {ssl_error}")

            except Exception as e:
                print(f"[FATAL ERROR] Skipping monitor {url}: {e}")
                if conn:
                    conn.rollback()

                continue

    except Exception as e:
        print(f"Worker DB error: {e}")
        if conn:
            conn.rollback()
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


if __name__ == "__main__":
    print("Background checker started...")
    while True:
        check_all()
        time.sleep(60)
