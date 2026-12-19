import hashlib
import os
from abc import ABC, abstractmethod

import requests

TBANK_API_BASE = "https://securepay.tinkoff.ru/v2"
REQUEST_TIMEOUT = (5, 10)
MAX_ORDER_ID_LENGTH = 40


class BillingError(RuntimeError):
    """Ошибка платёжного шлюза: сеть, отказ по ErrorCode, неверный ответ."""


class PaymentGateway(ABC):
    """Абстракция платёжного провайдера.

    Сейчас реализация одна (Т-Касса). Интерфейс позволяет добавить
    ЮKassa или другой шлюз без изменения бизнес-логики (#54.3.3+).
    """

    @abstractmethod
    def is_configured(self) -> bool:
        """Есть ли креды для работы со шлюзом."""

    @abstractmethod
    def create_payment(self, order_id, amount_kop, description, customer_key=None, recurrent=False):
        """Инициация одноразового платежа.

        Возвращает (payment_url, payment_id). Бросает BillingError при отказе.
        """

    @abstractmethod
    def create_recurrent_payment(self, order_id, amount_kop, rebill_id, description):
        """Списание по сохранённому способу оплаты (рекуррент)."""

    @abstractmethod
    def refund(self, payment_id, amount_kop=None):
        """Возврат средств. amount_kop=None — полный возврат."""

    @abstractmethod
    def verify_webhook_signature(self, payload) -> bool:
        """Проверка подписи входящего уведомления от шлюза."""


class TBankGateway(PaymentGateway):
    """Реализация эквайринга Т-Банка (Т-Касса).

    Подпись исходящих запросов (Init, Cancel): все поля кроме Token и Receipt,
    + Password, сортировка по ключам, конкатенация ЗНАЧЕНИЙ, SHA-256 hex.
    TerminalKey ВХОДИТ в подпись.

    Подпись вебхуков (Notification): то же самое, но БЕЗ TerminalKey
    (не участвует в токене уведомления).

    TODO #54.3.2: IP-allowlist вебхуков Т-Кассы (доп. защита от спама/DoS).
    P2: вложенные Data-поля (формат ключ=значение;...) если появятся.
    """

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
            code = data.get("ErrorCode")
            msg = data.get("Message")
            raise BillingError(f"{method} rejected: code={code}, message={msg}")
        return data

    def create_payment(self, order_id, amount_kop, description, customer_key=None, recurrent=False):
        order_id = self._validate_order_id(order_id)
        params = {
            "Amount": int(amount_kop),
            "OrderId": order_id,
            "Description": description,
            "Currency": "RUB",
        }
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
