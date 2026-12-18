import os
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from models import db_session

CHANNEL = "email"
CAP_WINDOW = "24 hours"
SMTP_TIMEOUT = 15
MIN_SEND_INTERVAL = 1.1
TRUE_VALUES = ("1", "true", "yes", "on")

_last_send_monotonic = 0.0


def _log(text):
    print(f"[EMAIL] {text}", flush=True)


def _int_env(name, default):
    raw = (os.getenv(name) or "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def _caps():
    return _int_env("EMAIL_CAP_GLOBAL", 150), _int_env("EMAIL_CAP_USER", 20)


def email_enabled():
    return (os.getenv("EMAIL_ENABLED") or "").strip().lower() in TRUE_VALUES


def email_usage(user_id):
    cap_global, cap_user = _caps()
    used_global = used_user = 0
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT count(*) FROM notification_log "
                    "WHERE channel = %s AND status != 'suppressed' AND created_at > NOW() - %s::interval",
                    (CHANNEL, CAP_WINDOW),
                )
                used_global = cur.fetchone()[0]
                cur.execute(
                    "SELECT count(*) FROM notification_log "
                    "WHERE user_id = %s AND channel = %s AND status != 'suppressed' "
                    "AND created_at > NOW() - %s::interval",
                    (user_id, CHANNEL, CAP_WINDOW),
                )
                used_user = cur.fetchone()[0]
    except Exception as e:
        _log(f"usage failed: {type(e).__name__}")
    return used_user, cap_user, used_global, cap_global


def _reserve_attempt(user_id, monitor_id, kind):
    cap_global, cap_user = _caps()
    with db_session() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", ("silentping:email",))
            cur.execute(
                "SELECT count(*) FROM notification_log "
                "WHERE channel = %s AND status != 'suppressed' AND created_at > NOW() - %s::interval",
                (CHANNEL, CAP_WINDOW),
            )
            used_global = cur.fetchone()[0]
            cur.execute(
                "SELECT count(*) FROM notification_log "
                "WHERE user_id = %s AND channel = %s AND status != 'suppressed' "
                "AND created_at > NOW() - %s::interval",
                (user_id, CHANNEL, CAP_WINDOW),
            )
            used_user = cur.fetchone()[0]

            if used_global >= cap_global:
                verdict = "suppressed_global"
            elif used_user >= cap_user:
                verdict = "suppressed_user"
            else:
                verdict = "reserved"

            cur.execute(
                "INSERT INTO notification_log (user_id, monitor_id, channel, kind, status) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id",
                (user_id, monitor_id, CHANNEL, kind, "pending" if verdict == "reserved" else "suppressed"),
            )
            log_id = cur.fetchone()[0]
    return log_id, verdict


def _set_status(log_id, status):
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE notification_log SET status = %s WHERE id = %s", (status, log_id))
    except Exception as e:
        _log(f"status update failed id={log_id}: {type(e).__name__}")


def _throttle():
    global _last_send_monotonic
    wait = MIN_SEND_INTERVAL - (time.monotonic() - _last_send_monotonic)
    if wait > 0:
        time.sleep(wait)
    _last_send_monotonic = time.monotonic()


def _smtp_send(to_addr, subject, body):
    host = (os.getenv("SMTP_HOST") or "").strip()
    port = _int_env("SMTP_PORT", 587)
    user = (os.getenv("SMTP_USER") or "").strip()
    password = os.getenv("SMTP_PASSWORD") or ""
    sender = (os.getenv("SMTP_FROM") or "").strip()
    if not (host and user and password and sender):
        raise RuntimeError("smtp_misconfigured")

    domain = sender.split("@", 1)[-1]
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=domain)
    msg.set_content(body)

    context = ssl.create_default_context()
    with smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT, local_hostname=domain) as smtp:
        smtp.ehlo()
        if not smtp.has_extn("starttls"):
            raise RuntimeError("starttls_unavailable")
        smtp.starttls(context=context)
        smtp.ehlo()
        smtp.login(user, password)
        smtp.send_message(msg)


def send_email(user_id, to_addr, subject, body, kind, monitor_id=None):
    if not email_enabled():
        _log(f"disabled: kind={kind} user={user_id}")
        return "disabled"
    if not to_addr:
        return "no_address"
    if any(c in to_addr for c in "\r\n"):
        return "invalid_address"

    try:
        log_id, verdict = _reserve_attempt(user_id, monitor_id, kind)
    except Exception as e:
        _log(f"reserve failed user={user_id}: {type(e).__name__}")
        return "error"

    if verdict != "reserved":
        _log(f"{verdict}: kind={kind} user={user_id}")
        return verdict

    try:
        _throttle()
        _smtp_send(to_addr, subject, body)
    except Exception as e:
        _set_status(log_id, "failed")
        code = getattr(e, "smtp_code", "")
        _log(f"failed: kind={kind} user={user_id} reason={type(e).__name__} smtp_code={code}")
        if isinstance(e, smtplib.SMTPResponseException):
            _log(f"smtp said: {e.smtp_code} {e.smtp_error.decode(errors='replace')[:120]}")
        return "failed"

    _set_status(log_id, "sent")
    _log(f"sent: kind={kind} user={user_id} log_id={log_id}")
    return "sent"
