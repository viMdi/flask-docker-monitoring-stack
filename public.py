import os

import psycopg2
import requests
from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_login import login_required

from extensions import limiter
from models import db_session
from utils import fetch_with_safe_redirects, is_safe_url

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
            response, failure_reason, _ = fetch_with_safe_redirects(url, checked_ip)
            if response is not None:
                status_code = response.status_code
                if failure_reason == "https_downgrade":
                    result = f"HTTPS недоступен: {url} перенаправляет на {response.url} (незащищённый HTTP)."
                    flash(result, "error")
                elif 200 <= status_code < 300:
                    is_up = True
                    result = f"Сайт {url} доступен (Код: {status_code})"
                    flash(result, "success")
                else:
                    failure_reason = f"http_{status_code}"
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
                        cur.execute(
                            "INSERT INTO checks (monitor_id, url, status_code, is_up, failure_reason, ip_address) VALUES (%s, %s, %s, %s, %s, %s)",
                            (None, url, status_code, is_up, failure_reason, user_ip),
                        )
            except Exception as e:
                print(f"DB insert error: {e}")
            return redirect(url_for("public.index"))

    return render_template("index.html")


@public_bp.route("/db-test", methods=["GET"])
@login_required
def dtbase():
    try:
        with db_session() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1;")
            cur.fetchone()
        return jsonify({"database": "connected"})
    except Exception:
        return jsonify({"database": "error"}), 500


@public_bp.route("/s/<token>", methods=["GET"])
@limiter.limit("30 per minute")
def public_status(token):
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, url, is_active, last_is_up, ssl_days_left "
                    "FROM monitors WHERE public_token = %s AND is_public = TRUE;",
                    (token,),
                )
                monitor = cur.fetchone()
                if monitor is None:
                    abort(404)

                monitor_id, url, is_active, last_is_up, ssl_days_left = monitor

                cur.execute(
                    """
                    SELECT COUNT(*)                          AS total,
                           COUNT(*) FILTER (WHERE is_up)     AS up_count,
                           COUNT(*) FILTER (WHERE NOT is_up) AS down_count
                    FROM checks
                    WHERE monitor_id = %s
                      AND created_at > NOW() - INTERVAL '24 hours';
                    """,
                    (monitor_id,),
                )
                total_24h, up_24h, down_24h = cur.fetchone()

                cur.execute(
                    """
                    SELECT created_at, status_code, is_up, failure_reason
                    FROM checks
                    WHERE monitor_id = %s
                    ORDER BY created_at DESC
                    LIMIT 50;
                    """,
                    (monitor_id,),
                )
                checks = cur.fetchall()
    except psycopg2.Error as e:
        print(f"DB public_status error: {e}")
        abort(500)

    return render_template(
        "public_status.html",
        url=url,
        is_active=is_active,
        last_is_up=last_is_up,
        ssl_days_left=ssl_days_left,
        uptime_24h=round(up_24h * 100.0 / total_24h, 2) if total_24h else None,
        total_24h=total_24h,
        up_24h=up_24h,
        down_24h=down_24h,
        checks=checks,
    )
