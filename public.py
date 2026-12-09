import os
import requests
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from flask_login import login_required
from models import db_session
from utils import is_safe_url, check_site_availability
from extensions import limiter

public_bp = Blueprint("public", __name__)


def send_telegram_alert(url, status_code):
    token = os.getenv("TG_BOT_TOKEN")
    chat_id = os.getenv("TG_CHAT_ID")

    if not token or not chat_id:
        return

    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    text = f"🚨 {url} is down! HTTP status: {status_code or 'No response'}"

    try:
        requests.post(api_url, json={"chat_id": chat_id, "text": text}, timeout=5)
    except Exception as e:
        print(f"Telegram error: {e}")


@public_bp.route("/", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def index():
    if request.method == "POST":
        if request.form.get("website_url", "").strip():
            print(f"[HONEYPOT] Bot detected from {request.headers.get('X-Real-IP', request.remote_addr)}")
            return redirect(url_for("public.index"))

        user_ip = request.headers.get("X-Real-IP", request.remote_addr)
        url = request.form.get("url", "").strip()
        if url and not url.startswith(("http://", "https://")):
            url = "https://" + url

        if url:
            is_safe, result_data = is_safe_url(url)
            if not is_safe:
                flash(result_data, "error")
                return redirect(url_for("public.index"))

            checked_ip = result_data
            status_code = None
            is_up = False

            response, error_msg = check_site_availability(url, checked_ip)

            if response is not None:
                status_code = response.status_code
                if status_code < 400:
                    is_up = True
                    result = f"Сайт {url} доступен (Код: {status_code})"
                    flash(result, "success")
                else:
                    result = f"Сайт {url} вернул ошибку (Код: {status_code})"
                    send_telegram_alert(url, status_code)
                    flash(result, "error")
            else:
                result = f"Ошибка: сайт {url} недоступен или не отвечает."
                send_telegram_alert(url, None)
                flash(result, "error")

            try:
                with db_session() as conn:
                    with conn.cursor() as cur:
                        reason = (
                            "timeout/connection_error"
                            if response is None
                            else (f"http_{status_code}" if status_code >= 400 else None)
                        )
                        cur.execute(
                            "INSERT INTO checks (monitor_id, url, status_code, is_up, failure_reason, ip_address) VALUES (%s, %s, %s, %s, %s, %s)",
                            (None, url, status_code, is_up, reason, user_ip),
                        )
            except Exception as e:
                print(f"DB insert error: {e}")

        return redirect(url_for("public.index"))

    return render_template("index.html")


@public_bp.route("/db-test", methods=["GET"])
@login_required
def dtbase():
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1;")
                cur.fetchone()
        return jsonify({"database": "connected"})
    except Exception:
        return jsonify({"database": "error"}), 500
