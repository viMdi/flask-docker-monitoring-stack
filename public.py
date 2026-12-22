import time

import psycopg2
from flask import Blueprint, abort, flash, jsonify, redirect, render_template, request, session, url_for
from flask_login import login_required

from extensions import limiter
from models import db_session, get_uptime
from utils import fetch_with_safe_redirects, is_safe_url

public_bp = Blueprint("public", __name__)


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
            failure_reason = None
            t0 = time.monotonic()
            response, failure_reason, _ = fetch_with_safe_redirects(url, checked_ip)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            if response is not None:
                status_code = response.status_code
                if failure_reason == "https_downgrade":
                    pass
                elif 200 <= status_code < 300:
                    is_up = True
                else:
                    failure_reason = f"http_{status_code}"
            else:
                failure_reason = failure_reason or "connection_error"

            session["last_check"] = {
                "url": url,
                "is_up": is_up,
                "status_code": status_code,
                "failure_reason": failure_reason,
                "elapsed_ms": elapsed_ms,
            }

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

    last_check = session.pop("last_check", None)
    return render_template("index.html", last_check=last_check)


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
                    "SELECT m.id, m.url, m.is_active, m.last_is_up, m.ssl_days_left "
                    "FROM monitors m "
                    "JOIN users u ON u.id = m.user_id "
                    "WHERE m.public_token = %s AND m.is_public = TRUE AND u.plan = 'business';",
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
                uptime_24h = get_uptime(cur, monitor_id, hours=24)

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
        uptime_24h=uptime_24h,
        total_24h=total_24h,
        up_24h=up_24h,
        down_24h=down_24h,
        checks=checks,
    )
