import os
from contextlib import contextmanager

import psycopg2
from flask_login import UserMixin


class User(UserMixin):
    def __init__(self, id, username, plan="free"):
        self.id = id
        self.username = username
        self.plan = plan


def get_db_connection():
    return psycopg2.connect(
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        host="psqldatabases",
        port="5432",
        connect_timeout=3,
    )


@contextmanager
def db_session():
    conn = get_db_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


PLAN_LIMITS = {
    "free": 1,
    "pro": 10,
    "business": None,
}


def get_monitor_limit(plan: str):
    return PLAN_LIMITS.get(plan, PLAN_LIMITS["free"])


PUBLIC_STATUS_PLANS = frozenset({"business"})


def can_publish_status_page(plan: str) -> bool:
    return plan in PUBLIC_STATUS_PLANS
