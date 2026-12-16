import re
import secrets

import psycopg2
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import can_publish_status_page, db_session, get_monitor_limit
from utils import is_safe_url

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/dashboard", methods=["GET"])
@login_required
def index():
    monitors = []
    email = None
    email_verified_at = None
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, url, telegram_chat_id, is_active, last_check, ssl_days_left, expected_keyword, is_public, public_token FROM monitors WHERE user_id = %s ORDER BY id DESC",
                    (current_user.id,),
                )
                monitors = cur.fetchall()
                cur.execute(
                    "SELECT email, email_verified_at FROM users WHERE id = %s",
                    (current_user.id,),
                )
                row = cur.fetchone()
                if row:
                    email, email_verified_at = row
    except Exception as e:
        print(f"DB dashboard select error: {e}")

    return render_template(
        "dashboard.html",
        monitors=monitors,
        can_publish=can_publish_status_page(current_user.plan),
        email=email,
        email_verified_at=email_verified_at,
    )


@dashboard_bp.route("/add_monitor", methods=["POST"])
@login_required
def add_monitor():
    url = request.form.get("url", "").strip()

    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
    expected_keyword = request.form.get("expected_keyword", "").strip() or None

    if expected_keyword and len(expected_keyword) > 255:
        flash("Ошибка: ключевое слово не должно превышать 255 символов.", "error")
        return redirect(url_for("dashboard.index"))

    if url and telegram_chat_id:
        try:
            with db_session() as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) FROM monitors WHERE user_id = %s;",
                    (current_user.id,),
                )
                current_count = cur.fetchone()[0]
        except Exception as e:
            print(f"DB count_monitors error: {e}")
            flash("Ошибка базы данных. Попробуйте позже.", "error")
            return redirect(url_for("dashboard.index"))

        limit = get_monitor_limit(current_user.plan)
        if limit is not None and current_count >= limit:
            flash(f"Лимит тарифа «{current_user.plan}» — {limit} монитор(ов). Обновите тариф.", "error")
            return redirect(url_for("dashboard.index"))

    if url:
        is_safe, error_msg = is_safe_url(url)
        if not is_safe:
            flash(f"Ошибка: {error_msg}", "error")
            return redirect(url_for("dashboard.index"))

    if url and telegram_chat_id:
        try:
            with db_session() as conn:
                with conn.cursor() as cur:
                    public_token = secrets.token_urlsafe(16)
                    cur.execute(
                        "INSERT INTO monitors "
                        "(user_id, url, telegram_chat_id, expected_keyword, public_token) "
                        "VALUES (%s, %s, %s, %s, %s)",
                        (current_user.id, url, telegram_chat_id, expected_keyword, public_token),
                    )
            flash(f"Сайт {url} успешно добавлен в мониторинг!", "success")
        except psycopg2.errors.UniqueViolation:
            flash(f"Ошибка: сайт {url} уже есть в вашем списке.", "error")
        except Exception as e:
            print(f"DB add_monitor error: {e}")
            flash("Произошла ошибка при добавлении сайта.", "error")

    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/monitor/<int:monitor_id>/status", methods=["GET"])
@login_required
def monitor_status(monitor_id):
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, url, is_active FROM monitors WHERE id = %s AND user_id = %s;",
                    (monitor_id, current_user.id),
                )
                monitor = cur.fetchone()
                if not monitor:
                    flash("Монитор не найден или не принадлежит вам.", "error")
                    return redirect(url_for("dashboard.index"))

                cur.execute(
                    """
                    SELECT status_code, is_up, failure_reason, ip_address, created_at
                    FROM checks
                    WHERE monitor_id = %s
                    ORDER BY created_at DESC
                    LIMIT 100;
                    """,
                    (monitor_id,),
                )
                checks = cur.fetchall()

                cur.execute(
                    """
                    SELECT
                        COUNT(*)                                    AS total,
                        COUNT(*) FILTER (WHERE is_up)               AS up_count,
                        COUNT(*) FILTER (WHERE NOT is_up)           AS down_count
                    FROM checks
                    WHERE monitor_id = %s
                      AND created_at > NOW() - INTERVAL '24 hours';
                    """,
                    (monitor_id,),
                )
                total_24h, up_24h, down_24h = cur.fetchone()
                uptime_24h = round(up_24h * 100.0 / total_24h, 2) if total_24h else None

    except Exception as e:
        print(f"DB monitor_status error: {e}")
        flash("Ошибка базы данных.", "error")
        return redirect(url_for("dashboard.index"))

    return render_template(
        "status.html",
        monitor=monitor,
        checks=checks,
        total_24h=total_24h,
        up_24h=up_24h,
        down_24h=down_24h,
        uptime_24h=uptime_24h,
    )


@dashboard_bp.route("/delete_monitor/<int:monitor_id>", methods=["POST"])
@login_required
def delete_monitor(monitor_id):
    try:
        with db_session() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM monitors WHERE id = %s and user_id = %s;",
                (monitor_id, current_user.id),
            )
        flash("Монитор удалён.", "success")
    except Exception as e:
        print(f"DB delete_monitor error: {e}")
        flash("Ошибка при удалении.", "error")

    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/monitor/<int:monitor_id>/publish", methods=["POST"])
@login_required
def toggle_publish(monitor_id):
    publish = request.form.get("publish") == "1"
    if publish and not can_publish_status_page(current_user.plan):
        flash("Публичные статус-страницы доступны на тарифе Business.", "error")
        return redirect(url_for("dashboard.index"))
    changed = 0
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE monitors SET is_public = %s WHERE id = %s AND user_id = %s;",
                    (publish, monitor_id, current_user.id),
                )
                changed = cur.rowcount
    except Exception as e:
        print(f"DB toggle_publish error: {e}")
        flash("Ошибка базы данных.", "error")
        return redirect(url_for("dashboard.index"))

    if changed == 0:
        flash("Монитор не найден или не принадлежит вам.", "error")
    elif publish:
        flash("Страница опубликована. Ссылка — в колонке «Публикация».", "success")
    else:
        flash("Публикация отключена. Прежняя ссылка больше не работает.", "success")
    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/save_email", methods=["POST"])
@login_required
def save_email():
    raw = (request.form.get("email") or "").strip().lower()

    if len(raw) > 254:
        flash("Адрес слишком длинный.", "error")
        return redirect(url_for("dashboard.index"))

    if raw and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}", raw):
        flash("Похоже, в адресе опечатка. Проверьте написание.", "error")
        return redirect(url_for("dashboard.index"))

    unchanged = False
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT email FROM users WHERE id = %s", (current_user.id,))
                row = cur.fetchone()
                current = row[0] if row else None

                if (current or "") == raw:
                    unchanged = True
                else:
                    cur.execute(
                        "UPDATE users SET email = %s, email_verified_at = NULL, "
                        "email_verify_token_hash = NULL, email_verify_expires_at = NULL "
                        "WHERE id = %s",
                        (raw or None, current_user.id),
                    )
    except psycopg2.IntegrityError:
        flash("Этот адрес уже привязан к другому аккаунту.", "error")
        return redirect(url_for("dashboard.index"))
    except Exception as e:
        print(f"DB save_email error: {e}")
        flash("Ошибка базы данных.", "error")
        return redirect(url_for("dashboard.index"))

    if unchanged:
        flash("Адрес не изменился.", "success")
    elif raw:
        flash("Адрес сохранён. Отправка писем пока не включена.", "success")
    else:
        flash("Адрес удалён. Уведомления идут только в Telegram.", "success")
    return redirect(url_for("dashboard.index"))
