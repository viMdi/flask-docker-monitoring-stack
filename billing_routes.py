from decimal import Decimal, InvalidOperation

from flask import Blueprint, request

from billing import billing_enabled, get_gateway
from models import db_session

billing_bp = Blueprint("billing", __name__)

# IP, с которых Robokassa шлёт ResultURL.
ROBOKASSA_IPS = {"185.59.216.65", "185.59.217.65"}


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
                    "SELECT id, user_id, amount_kop, status FROM payments WHERE provider_order_id = %s;",
                    (inv_id,),
                )
                row = cur.fetchone()
                if row is None:
                    return "unknown invoice", 404
                pay_id, user_id, expected_kop, status = row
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
                    print(f"[BILLING webhook] succeeded inv={inv_id} payment_id={pay_id}")
    except Exception as e:
        print(f"[BILLING webhook] db error: {type(e).__name__}")
        return "db error", 500
    return f"OK{inv_id}", 200, {"Content-Type": "text/plain; charset=utf-8"}
