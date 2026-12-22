import base64
import hashlib
import hmac
import json
import os
from abc import ABC, abstractmethod
from urllib.parse import urlencode

import requests

TBANK_API_BASE = "https://securepay.tinkoff.ru/v2"
ROBOKASSA_INIT_URL = "https://auth.robokassa.ru/Merchant/Index.aspx"
ROBOKASSA_RECURRING_URL = "https://auth.robokassa.ru/Merchant/Recurring"
ROBOKASSA_REFUND_URL = "https://services.robokassa.ru/RefundService/Refund/Create"
REQUEST_TIMEOUT = (5, 10)
MAX_ORDER_ID_LENGTH = 40
TRUE_VALUES = ("1", "true", "yes", "on")


def billing_enabled() -> bool:
    """Тёмный запуск: false = платёжные роуты (checkout и webhook) не активны."""
    return (os.getenv("BILLING_ENABLED") or "").strip().lower() in TRUE_VALUES


PLAN_PRICES_KOP = {"pro": 59000, "business": 199000}


class BillingError(RuntimeError):
    """Ошибка платёжного шлюза: сеть, отказ, неверный ответ."""


class PaymentGateway(ABC):
    """Абстракция платёжного провайдера."""

    provider_name = ""

    @abstractmethod
    def is_configured(self) -> bool:
        """Есть ли креды для работы со шлюзом."""

    @abstractmethod
    def create_payment(self, order_id, amount_kop, description, customer_key=None, recurrent=False):
        """Инициация платежа. Возвращает (payment_url, payment_id)."""

    @abstractmethod
    def create_recurrent_payment(self, order_id, amount_kop, rebill_id, description):
        """Списание по сохранённому способу оплаты."""

    @abstractmethod
    def refund(self, payment_id, amount_kop=None):
        """Возврат средств."""

    @abstractmethod
    def verify_webhook_signature(self, payload) -> bool:
        """Проверка подписи входящего уведомления."""


def get_gateway() -> PaymentGateway:
    provider = (os.getenv("PAYMENT_PROVIDER") or "robokassa").strip().lower()
    if provider == "tbank":
        return TBankGateway()
    if provider == "robokassa":
        return RobokassaGateway()
    raise BillingError(f"unknown payment provider: {provider}")


# ======================================================================
# T-Касса (future adapter, если будет ИП)
# ======================================================================


class TBankGateway(PaymentGateway):
    """Эквайринг Т-Банка. Подпись Init: все поля + Password, SHA-256.
    Подпись вебхука: без TerminalKey."""

    provider_name = "tbank"

    WEBHOOK_EXCLUDE = ("Token", "Receipt", "TerminalKey")

    def __init__(self, terminal_key=None, password=None, notification_url=None, base_url=TBANK_API_BASE):
        self._terminal_key = terminal_key or (os.getenv("TBANK_TERMINAL_KEY") or "").strip()
        self._password = password or (os.getenv("TBANK_PASSWORD") or "").strip()
        self._notification_url = notification_url or (os.getenv("TBANK_NOTIFICATION_URL") or "").strip()
        self._base_url = base_url.rstrip("/")

    def is_configured(self) -> bool:
        return bool(self._terminal_key and self._password)

    def _sign(self, params, exclude_keys=("Token", "Receipt")):
        signable = {k: v for k, v in params.items() if k not in exclude_keys}
        signable["Password"] = self._password
        concat = "".join(str(signable[k]) for k in sorted(signable.keys()))
        return hashlib.sha256(concat.encode("utf-8")).hexdigest()

    def verify_webhook_signature(self, payload) -> bool:
        if not isinstance(payload, dict):
            return False
        token = payload.get("Token")
        if not token:
            return False
        return self._sign(payload, exclude_keys=self.WEBHOOK_EXCLUDE) == str(token)

    @staticmethod
    def _validate_order_id(order_id):
        order_id = str(order_id)
        if not order_id or len(order_id) > MAX_ORDER_ID_LENGTH:
            raise BillingError(f"OrderId must be 1..{MAX_ORDER_ID_LENGTH} chars, got {len(order_id)}")
        return order_id

    def _post(self, method, params):
        url = f"{self._base_url}/{method}"
        body = dict(params)
        body["TerminalKey"] = self._terminal_key
        body["Token"] = self._sign(body)
        try:
            resp = requests.post(url, json=body, timeout=REQUEST_TIMEOUT)
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.RequestException as e:
            raise BillingError(f"network error calling {method}: {type(e).__name__}") from e
        except ValueError as e:
            raise BillingError(f"invalid JSON from {method}") from e
        if not data.get("Success"):
            raise BillingError(f"{method} rejected: code={data.get('ErrorCode')}, msg={data.get('Message')}")
        return data

    def create_payment(self, order_id, amount_kop, description, customer_key=None, recurrent=False):
        order_id = self._validate_order_id(order_id)
        params = {"Amount": int(amount_kop), "OrderId": order_id, "Description": description, "Currency": "RUB"}
        if self._notification_url:
            params["NotificationURL"] = self._notification_url
        if recurrent:
            params["Recurrent"] = "Y"
        if customer_key:
            params["CustomerKey"] = customer_key
        data = self._post("Init", params)
        payment_url = data.get("PaymentURL")
        payment_id = data.get("PaymentId")
        if not payment_url or not payment_id:
            raise BillingError("Init response missing PaymentURL or PaymentId")
        return payment_url, str(payment_id)

    def create_recurrent_payment(self, order_id, amount_kop, rebill_id, description):
        order_id = self._validate_order_id(order_id)
        params = {
            "Amount": int(amount_kop),
            "OrderId": order_id,
            "Description": description,
            "Currency": "RUB",
            "RebillId": str(rebill_id),
            "Recurrent": "Y",
        }
        data = self._post("Init", params)
        payment_id = data.get("PaymentId")
        if not payment_id:
            raise BillingError("recurrent Init missing PaymentId")
        return str(payment_id)

    def refund(self, payment_id, amount_kop=None):
        params = {"PaymentId": str(payment_id)}
        if amount_kop is not None:
            params["Amount"] = int(amount_kop)
        data = self._post("Cancel", params)
        return str(data.get("PaymentId"))


# ======================================================================
# Robokassa (активный шлюз для самозанятых)
# ======================================================================


class RobokassaGateway(PaymentGateway):
    """Robokassa: приём платежей для НПД/ИП/ООО.

    Init: редирект на auth.robokassa.ru, подпись MD5/SHA-256 от
          MerchantLogin:OutSum:InvId:Password1[:Shp_*].
    Webhook (ResultURL): подпись OutSum:InvId:Password2[:Shp_*].
    Recurring: POST /Merchant/Recurring с PreviousInvoiceID.
    Refund: JWT (Password3) → POST /RefundService/Refund/Create.

    IP вебхуков: 185.59.216.65, 185.59.217.65.
    Ответ на вебхук: текст OK{InvId}.
    """

    provider_name = "robokassa"

    def __init__(
        self,
        merchant_login=None,
        password1=None,
        password2=None,
        password3=None,
        is_test=None,
        hash_algo=None,
        test_password1=None,
        test_password2=None,
    ):
        self._login = merchant_login or (os.getenv("ROBOKASSA_MERCHANT_LOGIN") or "").strip()
        raw_test = is_test if is_test is not None else (os.getenv("ROBOKASSA_IS_TEST") or "1").strip()
        self._is_test = raw_test.lower() in ("1", "true", "yes")
        prod1 = password1 or (os.getenv("ROBOKASSA_PASSWORD1") or "").strip()
        prod2 = password2 or (os.getenv("ROBOKASSA_PASSWORD2") or "").strip()
        test1 = test_password1 or (os.getenv("ROBOKASSA_TEST_PASSWORD1") or "").strip()
        test2 = test_password2 or (os.getenv("ROBOKASSA_TEST_PASSWORD2") or "").strip()
        # В тестовом режиме Robokassa подписывает тестовыми паролями.
        self._pass1 = (test1 or prod1) if self._is_test else prod1
        self._pass2 = (test2 or prod2) if self._is_test else prod2
        self._pass3 = password3 or (os.getenv("ROBOKASSA_PASSWORD3") or "").strip()
        self._hash_algo = (hash_algo or (os.getenv("ROBOKASSA_HASH_ALGO") or "md5").strip()).lower()
        if self._hash_algo not in ("md5", "sha256"):
            raise BillingError(f"unsupported hash algo: {self._hash_algo}")

    def is_configured(self) -> bool:
        return bool(self._login and self._pass1 and self._pass2)

    # ------------------------------------------------------------------
    # Подпись
    # ------------------------------------------------------------------
    def _hash(self, data: str) -> str:
        raw = data.encode("utf-8")
        if self._hash_algo == "sha256":
            return hashlib.sha256(raw).hexdigest()
        return hashlib.md5(raw).hexdigest()

    def _shp_suffix(self, shp_params: dict) -> str:
        if not shp_params:
            return ""
        return "".join(f":{k}={shp_params[k]}" for k in sorted(shp_params))

    def _sign_init(self, out_sum: str, inv_id, shp_params=None) -> str:
        base = f"{self._login}:{out_sum}:{inv_id}:{self._pass1}"
        return self._hash(base + self._shp_suffix(shp_params or {}))

    def _sign_result(self, out_sum: str, inv_id, shp_params=None) -> str:
        base = f"{out_sum}:{inv_id}:{self._pass2}"
        return self._hash(base + self._shp_suffix(shp_params or {}))

    def verify_webhook_signature(self, payload) -> bool:
        if not isinstance(payload, dict):
            return False
        sig = payload.get("SignatureValue")
        if not sig:
            return False
        out_sum = payload.get("OutSum", "")
        inv_id = payload.get("InvId", "")
        shp = {k: v for k, v in payload.items() if k.startswith("Shp_")}
        expected = self._sign_result(out_sum, inv_id, shp)
        return hmac.compare_digest(expected.lower(), str(sig).lower())

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _format_sum(amount_kop: int) -> str:
        """Копейки - рубли строкой без float: 99000 - '990.00'."""
        return f"{amount_kop // 100}.{amount_kop % 100:02d}"

    @staticmethod
    def _validate_inv_id(inv_id):
        inv_id = int(inv_id)
        if inv_id < 1 or inv_id > 9223372036854775807:
            raise BillingError(f"InvId must be 1..2^63-1, got {inv_id}")
        return inv_id

    # ------------------------------------------------------------------
    # Платежи
    # ------------------------------------------------------------------
    def create_payment(self, order_id, amount_kop, description, customer_key=None, recurrent=False):
        inv_id = self._validate_inv_id(order_id)
        out_sum = self._format_sum(int(amount_kop))
        shp = {}
        if customer_key:
            shp["Shp_uid"] = str(customer_key)
        sig = self._sign_init(out_sum, inv_id, shp)
        params = {
            "MerchantLogin": self._login,
            "OutSum": out_sum,
            "InvId": inv_id,
            "Description": description[:100],
            "SignatureValue": sig,
            "Culture": "ru",
            "Encoding": "utf-8",
        }
        if self._is_test:
            params["IsTest"] = "1"
        if recurrent:
            params["Recurring"] = "true"
        params.update(shp)
        url = f"{ROBOKASSA_INIT_URL}?{urlencode(params)}"
        return url, str(inv_id)

    def create_recurrent_payment(self, order_id, amount_kop, rebill_id, description):
        inv_id = self._validate_inv_id(order_id)
        prev_id = self._validate_inv_id(rebill_id)
        out_sum = self._format_sum(int(amount_kop))
        sig = self._sign_init(out_sum, inv_id)
        params = {
            "MerchantLogin": self._login,
            "OutSum": out_sum,
            "InvoiceID": inv_id,
            "PreviousInvoiceID": prev_id,
            "Description": description[:100],
            "SignatureValue": sig,
            "Encoding": "utf-8",
        }
        if self._is_test:
            params["IsTest"] = "1"
        try:
            resp = requests.post(ROBOKASSA_RECURRING_URL, data=params, timeout=REQUEST_TIMEOUT)
            resp.raise_for_status()
        except requests.exceptions.RequestException as e:
            raise BillingError(f"recurring network error: {type(e).__name__}") from e
        body = resp.text.strip()
        if not body.startswith("OK"):
            raise BillingError(f"recurring rejected: {body[:200]}")
        return str(inv_id)

    def refund(self, payment_id, amount_kop=None):
        if not self._pass3:
            raise BillingError("Password3 not configured, cannot refund")
        payload = {"OpKey": str(payment_id)}
        if amount_kop is not None:
            payload["RefundSum"] = amount_kop / 100
        header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=")
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=")
        signing_input = header + b"." + body
        signature = hmac.new(self._pass3.encode(), signing_input, hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=")
        token = (signing_input + b"." + sig_b64).decode()
        try:
            resp = requests.post(
                ROBOKASSA_REFUND_URL,
                data=token,
                headers={"Content-Type": "application/json"},
                timeout=REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
        except requests.exceptions.RequestException as e:
            raise BillingError(f"refund network error: {type(e).__name__}") from e
        return resp.text.strip()[:200]
