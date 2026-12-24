import hashlib
import re
import secrets

import psycopg2
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

import mailer
from billing import billing_enabled, get_gateway
from models import can_check_ssl, can_publish_status_page, db_session, get_monitor_limit, get_uptime
from utils import is_safe_url

dashboard_bp = Blueprint("dashboard", __name__)
VERIFY_CAP_24H = 3
COOLDOWN_WINDOW = "1 minute"
VERIFY_WINDOW = "24 hours"
TOKEN_TTL = "24 hours"


@dashboard_bp.route("/dashboard", methods=["GET"])
@login_required
def index():
    monitors = []
    email = None
    email_verified_at = None
    billing_status = None
    inv_hint = (request.args.get("InvId") or "").strip()
    if not (inv_hint.isdigit() and len(inv_hint) <= 18):
        inv_hint = ""
    payment_notice = None
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, url, telegram_chat_id, is_active, last_check, ssl_days_left, expected_keyword, is_public, public_token FROM monitors WHERE user_id = %s ORDER BY id DESC",
                    (current_user.id,),
                )
                monitors = cur.fetchall()
                cur.execute(
                    "SELECT email, email_verified_at, billing_status FROM users WHERE id = %s",
                    (current_user.id,),
                )
                row = cur.fetchone()
                if row:
                    email, email_verified_at, billing_status = row
                if inv_hint:
                    cur.execute(
                        "SELECT p.status, p.plan_paid, u.subscription_end "
                        "FROM payments p "
                        "JOIN users u ON u.id = p.user_id "
                        "WHERE p.provider_order_id = %s AND p.provider = %s AND p.user_id = %s;",
                        (inv_hint, get_gateway().provider_name, current_user.id),
                    )
                    prow = cur.fetchone()
                    if prow:
                        p_status, p_plan, p_end = prow
                        if p_status == "succeeded":
                            if p_end:
                                payment_notice = (
                                    "success",
                                    f"Оплата получена. Тариф {p_plan.upper()} активен до {p_end:%d.%m.%Y}.",
                                )
                            else:
                                payment_notice = ("success", f"Оплата получена. Тариф {p_plan.upper()} активирован.")
                        elif p_status == "pending":
                            payment_notice = (
                                "success",
                                "Платёж ещё не подтверждён. Если вы оплатили — тариф обновится в течение пары минут.",
                            )
                        else:
                            payment_notice = ("error", "Платёж не прошёл. Деньги не списаны — попробуйте ещё раз.")
    except Exception as e:
        print(f"DB dashboard select error: {e}")

    if inv_hint:
        if payment_notice:
            flash(payment_notice[1], payment_notice[0])
        return redirect(url_for("dashboard.index"))

    can_publish = can_publish_status_page(current_user.plan)
    if not can_publish and monitors and any(m[7] for m in monitors):
        try:
            with db_session() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE monitors SET is_public = FALSE WHERE user_id = %s AND is_public = TRUE RETURNING id;",
                        (current_user.id,),
                    )
                    reset_ids = {row[0] for row in cur.fetchall()}
            if reset_ids:
                monitors = [m[:7] + (False,) + m[8:] if m[0] in reset_ids else m for m in monitors]
                flash(
                    "Публичные статус-страницы доступны только на тарифе Business. Публикация снята.",
                    "error",
                )
        except Exception as e:
            print(f"DB is_public self-heal error: {e}")

    email_used_24h, email_cap_24h, _, _ = mailer.email_usage(current_user.id)

    return render_template(
        "dashboard.html",
        monitors=monitors,
        can_publish=can_publish,
        can_ssl=can_check_ssl(current_user.plan),
        email=email,
        email_verified_at=email_verified_at,
        email_enabled=mailer.email_enabled(),
        email_used_24h=email_used_24h,
        email_cap_24h=email_cap_24h,
        billing_status=billing_status,
        billing_enabled=billing_enabled(),
    )


@dashboard_bp.route("/add_monitor", methods=["POST"])
@login_required
def add_monitor():
    url = request.form.get("url", "").strip()
    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    telegram_chat_id = request.form.get("telegram_chat_id", "").strip() or None
    expected_keyword = request.form.get("expected_keyword", "").strip() or None
    if expected_keyword and len(expected_keyword) > 255:
        flash("Ошибка: ключевое слово не должно превышать 255 символов.", "error")
        return redirect(url_for("dashboard.index"))

    email_verified = False
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT email_verified_at IS NOT NULL FROM users WHERE id = %s", (current_user.id,))
                row = cur.fetchone()
                email_verified = bool(row and row[0])
    except Exception as e:
        print(f"DB add_monitor channel select error: {e}")
        flash("Ошибка базы данных. Попробуйте позже.", "error")
        return redirect(url_for("dashboard.index"))

    if not url:
        flash("Укажите адрес сайта.", "error")
        return redirect(url_for("dashboard.index"))
    if telegram_chat_id is None and not email_verified:
        flash("Нужен хотя бы один канал уведомлений: Telegram ID или подтверждённый email.", "error")
        return redirect(url_for("dashboard.index"))

    is_safe, error_msg = is_safe_url(url)
    if not is_safe:
        flash(f"Ошибка: {error_msg}", "error")
        return redirect(url_for("dashboard.index"))

    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM monitors WHERE user_id = %s;", (current_user.id,))
                current_count = cur.fetchone()[0]
                limit = get_monitor_limit(current_user.plan)
                if limit is not None and current_count >= limit:
                    flash(f"Лимит тарифа «{current_user.plan}» — {limit} монитор(ов). Обновите тариф.", "error")
                    return redirect(url_for("dashboard.index"))
                cur.execute(
                    "INSERT INTO monitors (user_id, url, telegram_chat_id, expected_keyword, public_token) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (current_user.id, url, telegram_chat_id, expected_keyword, secrets.token_urlsafe(16)),
                )
    except psycopg2.errors.UniqueViolation:
        flash(f"Ошибка: сайт {url} уже есть в вашем списке.", "error")
        return redirect(url_for("dashboard.index"))
    except Exception as e:
        print(f"DB add_monitor error: {e}")
        flash("Произошла ошибка при добавлении сайта.", "error")
        return redirect(url_for("dashboard.index"))

    if telegram_chat_id:
        flash(f"Сайт {url} добавлен в мониторинг. Алерты: Telegram.", "success")
    else:
        flash(f"Сайт {url} добавлен в мониторинг. Алерты: подтверждённый email.", "success")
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
                uptime_24h = get_uptime(cur, monitor_id, hours=24)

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
    consent = request.form.get("email_consent") == "1"
    if len(raw) > 254:
        flash("Адрес слишком длинный.", "error")
        return redirect(url_for("dashboard.index"))
    if raw and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}", raw):
        flash("Похоже, в адресе опечатка. Проверьте написание.", "error")
        return redirect(url_for("dashboard.index"))
    if raw and not consent:
        flash("Нужно согласие на обработку адреса электронной почты.", "error")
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
                    if raw and consent:
                        cur.execute(
                            "UPDATE users SET email_consent_at = COALESCE(email_consent_at, NOW()) WHERE id = %s",
                            (current_user.id,),
                        )
                elif raw:
                    cur.execute(
                        "UPDATE users SET email = %s, email_verified_at = NULL, "
                        "email_verify_token_hash = NULL, email_verify_expires_at = NULL, "
                        "email_consent_at = NOW() WHERE id = %s",
                        (raw, current_user.id),
                    )
                else:
                    cur.execute(
                        "UPDATE users SET email = NULL, email_verified_at = NULL, "
                        "email_verify_token_hash = NULL, email_verify_expires_at = NULL, "
                        "email_consent_at = NULL WHERE id = %s",
                        (current_user.id,),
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
        if mailer.email_enabled():
            flash("Адрес сохранён. Подтвердите его, чтобы получать письма.", "success")
        else:
            flash("Адрес сохранён. Отправка писем пока не включена.", "success")
    else:
        flash("Адрес удалён. Согласие отозвано, уведомления идут только в Telegram.", "success")
    return redirect(url_for("dashboard.index"))


def issue_email_token(user_id):
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with db_session() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET email_verify_token_hash = %s, email_verify_expires_at = NOW() + %s::interval "
                "WHERE id = %s",
                (digest, TOKEN_TTL, user_id),
            )
    return token


def confirm_email_token(token):
    digest = hashlib.sha256(token.encode()).hexdigest()
    with db_session() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET email_verified_at = NOW(), email_verify_token_hash = NULL, "
                "email_verify_expires_at = NULL "
                "WHERE email_verify_token_hash = %s AND email_verify_expires_at > NOW() AND email IS NOT NULL "
                "RETURNING id",
                (digest,),
            )
            return cur.fetchone() is not None


@dashboard_bp.route("/request_email_verification", methods=["POST"])
@login_required
def request_email_verification():
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT email, email_verified_at FROM users WHERE id = %s", (current_user.id,))
                row = cur.fetchone()
    except Exception as e:
        print(f"DB request_email_verification error: {e}")
        flash("Ошибка базы данных.", "error")
        return redirect(url_for("dashboard.index"))

    email = row[0] if row else None
    verified_at = row[1] if row else None
    if not email:
        flash("Сначала сохраните адрес электронной почты.", "error")
        return redirect(url_for("dashboard.index"))
    if verified_at:
        flash("Адрес уже подтверждён.", "success")
        return redirect(url_for("dashboard.index"))
    if not mailer.email_enabled():
        flash("Отправка писем ещё не включена: ссылка подтверждения появится после включения канала.", "error")
        return redirect(url_for("dashboard.index"))

    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT count(*) FILTER (WHERE status IN ('pending', 'sent', 'failed') "
                    "AND created_at > NOW() - %s::interval), "
                    "count(*) FILTER (WHERE status IN ('pending', 'sent', 'failed')) "
                    "FROM notification_log "
                    "WHERE user_id = %s AND kind = 'verify' AND created_at > NOW() - %s::interval",
                    (COOLDOWN_WINDOW, current_user.id, VERIFY_WINDOW),
                )
                cool_hits, used_verify = cur.fetchone()
    except Exception as e:
        print(f"DB verify cooldown error: {e}")
        flash("Ошибка базы данных.", "error")
        return redirect(url_for("dashboard.index"))

    if cool_hits:
        flash("Письмо уже отправлено. Проверьте почту — или попробуйте через минуту.", "error")
        return redirect(url_for("dashboard.index"))
    if used_verify >= VERIFY_CAP_24H:
        flash("Лимит писем подтверждения на этот адрес за 24 часа исчерпан. Попробуйте завтра.", "error")
        return redirect(url_for("dashboard.index"))

    token = issue_email_token(current_user.id)
    link = url_for("dashboard.verify_email", token=token, _external=True)
    body = (
        f"Подтвердите адрес для уведомлений SilentPing:\n\n{link}\n\n"
        "Ссылка действует 24 часа и работает один раз. Если вы не запрашивали подтверждение — просто игнорируйте письмо."
    )
    verdict = mailer.send_email(current_user.id, email, "Подтверждение адреса SilentPing", body, kind="verify")
    if verdict == "sent":
        flash("Письмо с подтверждением отправлено. Проверьте почту.", "success")
    elif verdict in ("suppressed_global", "suppressed_user"):
        used_user, cap_user, _, _ = mailer.email_usage(current_user.id)
        flash(f"Достигнут лимит отправки: {used_user} из {cap_user} писем за 24 часа. Попробуйте позже.", "error")
    else:
        flash("Не удалось отправить письмо. Попробуйте позже.", "error")
    return redirect(url_for("dashboard.index"))


@dashboard_bp.route("/verify_email/<token>", methods=["GET"])
def verify_email(token):
    if confirm_email_token(token):
        flash("Адрес электронной почты подтверждён.", "success")
    else:
        flash("Ссылка недействительна или устарела.", "error")
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    return redirect(url_for("auth.login"))
