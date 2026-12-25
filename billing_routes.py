from decimal import Decimal, InvalidOperation

from flask import Blueprint, flash, redirect, request, url_for
from flask_login import current_user, login_required

from billing import PLAN_PRICES_KOP, BillingError, billing_enabled, get_gateway
from extensions import limiter
from legal import TERMS_VERSION
from models import db_session

billing_bp = Blueprint("billing", __name__)

ROBOKASSA_IPS = {"185.59.216.65", "185.59.217.65"}


@billing_bp.route("/billing/checkout", methods=["POST"])
@login_required
@limiter.limit("5 per minute")
def checkout():
    if not billing_enabled():
        flash("Оплата временно недоступна.", "error")
        return redirect(url_for("dashboard.index"))
    plan = (request.form.get("plan") or "").strip()
    if plan not in PLAN_PRICES_KOP:
        flash("Неизвестный тариф.", "error")
        return redirect(url_for("dashboard.index"))
    gw = get_gateway()
    if not gw.is_configured():
        flash("Платёжный шлюз не настроен.", "error")
        return redirect(url_for("dashboard.index"))
    uid = current_user.id
    amount = PLAN_PRICES_KOP[plan]
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT billing_status, terms_accepted_at, terms_version FROM users WHERE id = %s;",
                    (uid,),
                )
                urow = cur.fetchone()
                if urow and urow[0] == "internal":
                    print(f"[BILLING checkout] blocked: internal user uid={uid}")
                    flash("Оплата недоступна для этого аккаунта.", "error")
                    return redirect(url_for("dashboard.index"))
                if not urow or urow[1] is None or urow[2] != TERMS_VERSION:
                    print(f"[BILLING checkout] blocked: terms not accepted uid={uid}")
                    flash("Перед оплатой примите оферту в карточке «Тарифы».", "error")
                    return redirect(url_for("dashboard.index"))
                cur.execute("SELECT nextval('billing_inv_seq');")
                inv = cur.fetchone()[0]
                cur.execute(
                    "INSERT INTO payments (user_id, provider, amount_kop, status, provider_order_id, plan_paid, description) "
                    "VALUES (%s, %s, %s, 'pending', %s, %s, %s);",
                    (uid, gw.provider_name, amount, str(inv), plan, f"SilentPing {plan}"),
                )
        url, _ = gw.create_payment(inv, amount, f"SilentPing {plan}", customer_key=str(uid), recurrent=False)
    except BillingError as e:
        print(f"[BILLING checkout] gateway error: {e}")
        flash("Не удалось создать платёж. Попробуйте позже.", "error")
        return redirect(url_for("dashboard.index"))
    except Exception as e:
        print(f"[BILLING checkout] db error: {type(e).__name__}")
        flash("Ошибка базы. Попробуйте позже.", "error")
        return redirect(url_for("dashboard.index"))
    return redirect(url)


@billing_bp.route("/billing/accept-terms", methods=["POST"])
@login_required
@limiter.limit("5 per minute")
def accept_terms():
    if request.form.get("terms_accepted") != "1":
        flash("Нужно отметить согласие с офертой.", "error")
        return redirect(url_for("dashboard.index"))
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE users SET terms_accepted_at = NOW(), terms_version = %s WHERE id = %s;",
                    (TERMS_VERSION, current_user.id),
                )
    except Exception as e:
        print(f"[BILLING accept_terms] db error: {type(e).__name__}")
        flash("Ошибка базы. Попробуйте позже.", "error")
        return redirect(url_for("dashboard.index"))
    flash("Оферта принята. Теперь можно оплатить тариф.", "success")
    return redirect(url_for("dashboard.index"))


@billing_bp.route("/billing/webhook", methods=["POST"])
def webhook():
    if not billing_enabled():
        return "billing disabled", 503
    gw = get_gateway()
    if not gw.is_configured():
        return "billing disabled", 503
    remote = request.remote_addr or ""
    if remote not in ROBOKASSA_IPS:
        print(f"[BILLING webhook] forbidden ip={remote}")
        return "forbidden", 403
    payload = request.form.to_dict()
    inv_id = str(payload.get("InvId", ""))
    sig_ok = gw.verify_webhook_signature(payload)
    print(f"[BILLING webhook] ip={remote} inv={inv_id} sig_ok={sig_ok}")
    if not sig_ok:
        return "bad signature", 400
    try:
        amount_kop = int(Decimal(payload.get("OutSum", "")) * 100)
    except (InvalidOperation, ValueError):
        return "bad amount", 400
    shp_uid = payload.get("Shp_uid")
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT id, user_id, amount_kop, status, plan_paid "
                    "FROM payments WHERE provider_order_id = %s AND provider = %s;",
                    (inv_id, gw.provider_name),
                )
                row = cur.fetchone()
                if row is None:
                    return "unknown invoice", 404
                pay_id, user_id, expected_kop, status, plan_paid = row
                if expected_kop != amount_kop:
                    return "amount mismatch", 400
                if shp_uid is not None and str(shp_uid) != str(user_id):
                    return "user mismatch", 400
                if status != "succeeded":
                    cur.execute(
                        "UPDATE payments SET status = 'succeeded', paid_at = NOW(), provider_payment_id = %s "
                        "WHERE id = %s;",
                        (inv_id, pay_id),
                    )
                    cur.execute("SELECT billing_status FROM users WHERE id = %s;", (user_id,))
                    u = cur.fetchone()
                    if u and u[0] != "internal":
                        cur.execute(
                            "UPDATE users SET plan = %s, billing_status = 'active', "
                            "subscription_end = GREATEST(COALESCE(subscription_end, NOW()), NOW()) + INTERVAL '30 days' "
                            "WHERE id = %s;",
                            (plan_paid, user_id),
                        )
                    print(f"[BILLING webhook] succeeded inv={inv_id} payment_id={pay_id} plan={plan_paid}")
    except Exception as e:
        print(f"[BILLING webhook] db error: {type(e).__name__}")
        return "db error", 500
    return f"OK{inv_id}", 200, {"Content-Type": "text/plain; charset=utf-8"}
