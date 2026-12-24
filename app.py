import os
import secrets
import time

from dotenv import load_dotenv
from flask import Flask, flash, make_response, redirect, render_template, request, url_for
from flask_login import LoginManager, current_user
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from auth import auth_bp
from billing_routes import billing_bp, webhook
from dashboard import dashboard_bp
from extensions import limiter
from legal import legal_bp
from models import User, db_session, get_db_connection
from public import public_bp

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise ValueError("Критическая ошибка: SECRET_KEY не задан в .env!")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

csrf = CSRFProtect(app)

limiter.init_app(app)

app.register_blueprint(auth_bp)
app.register_blueprint(dashboard_bp)
app.register_blueprint(public_bp)
app.register_blueprint(legal_bp)
app.register_blueprint(billing_bp)
csrf.exempt(webhook)


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    flash("Форма устарела или открыта слишком долго. Обновите страницу и попробуйте снова.", "error")
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index")), 400
    return redirect(url_for("public.index")), 400


@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404


@app.errorhandler(429)
def ratelimit_handler(e):
    flash("Слишком много запросов. Подождите минуту и попробуйте снова.", "error")
    if request.path.startswith("/s/"):
        body = (
            "<!doctype html><html lang='ru'><head><meta charset='utf-8'>"
            "<title>Слишком много запросов</title></head>"
            "<body style='font-family: sans-serif; padding: 40px; text-align: center;'>"
            "<h1>Слишком много запросов</h1>"
            "<p>Попробуйте через минуту.</p></body></html>"
        )
    else:
        body = render_template("index.html")
    resp = make_response(body, 429)
    resp.headers["Retry-After"] = "60"
    return resp


app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "auth.login"
login_manager.session_protection = "strong"


@login_manager.user_loader
def load_user(user_id):
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id, username, plan FROM users WHERE id = %s;", (int(user_id),))
                row = cur.fetchone()
                if row:
                    return User(id=row[0], username=row[1], plan=row[2])
                return None
    except Exception as e:
        print(f"DB load_user error: {e}")
        return None


def init_db():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(64) UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                plan VARCHAR(16) NOT NULL DEFAULT 'free',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS plan VARCHAR(16) NOT NULL DEFAULT 'free';")

        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(254);")
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;")
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verify_token_hash VARCHAR(64);")
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verify_expires_at TIMESTAMPTZ;")
        cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_lower ON users (lower(email));")
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ;")
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_version VARCHAR(32);")
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS email_consent_at TIMESTAMPTZ;")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS monitors (
                id SERIAL PRIMARY KEY,
                url TEXT NOT NULL UNIQUE,
                telegram_chat_id TEXT NOT NULL,
                is_active BOOLEAN DEFAULT TRUE,
                last_check TIMESTAMPTZ
            );
        """)
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS user_id INTEGER;")
        cursor.execute("""
            DO $$
            BEGIN
                ALTER TABLE monitors ADD CONSTRAINT fk_monitors_user
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
            EXCEPTION WHEN duplicate_object THEN NULL;
            END $$;
        """)
        cursor.execute("ALTER TABLE monitors DROP CONSTRAINT IF EXISTS monitors_url_key;")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS ssl_days_left INTEGER;")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS expected_keyword TEXT;")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS last_is_up BOOLEAN;")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS last_alert_at TIMESTAMPTZ;")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS ssl_alert_date DATE;")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS down_streak INTEGER NOT NULL DEFAULT 0;")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS up_streak INTEGER NOT NULL DEFAULT 0;")

        cursor.execute("""
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name = 'monitors'
                      AND column_name = 'last_check'
                      AND data_type = 'timestamp without time zone'
                ) THEN
                    ALTER TABLE monitors
                        ALTER COLUMN last_check TYPE TIMESTAMPTZ
                        USING last_check AT TIME ZONE 'UTC';
                END IF;
            END $$;
        """)

        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS public_token VARCHAR(64);")
        cursor.execute("ALTER TABLE monitors ADD COLUMN IF NOT EXISTS is_public BOOLEAN NOT NULL DEFAULT FALSE;")
        cursor.execute("""
            DO $$
            BEGIN
                ALTER TABLE monitors ADD CONSTRAINT uq_monitors_public_token UNIQUE (public_token);
            EXCEPTION WHEN duplicate_object OR duplicate_table THEN NULL;
            END $$;
        """)

        cursor.execute("SELECT id FROM monitors WHERE public_token IS NULL;")
        for (row_id,) in cursor.fetchall():
            cursor.execute(
                "UPDATE monitors SET public_token = %s WHERE id = %s;",
                (secrets.token_urlsafe(16), row_id),
            )

        cursor.execute("ALTER TABLE monitors ALTER COLUMN public_token SET NOT NULL;")

        cursor.execute("""
            DO $$
            BEGIN
                ALTER TABLE monitors ADD CONSTRAINT uq_monitors_user_url UNIQUE (user_id, url);
            EXCEPTION WHEN duplicate_object OR duplicate_table THEN NULL;
            END $$;
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS checks (
                id SERIAL PRIMARY KEY,
                monitor_id INTEGER REFERENCES monitors(id) ON DELETE CASCADE,
                url TEXT NOT NULL,
                status_code INTEGER,
                is_up BOOLEAN NOT NULL,
                failure_reason TEXT,
                ip_address VARCHAR(45),
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
        """)
        cursor.execute(
            "ALTER TABLE checks ADD COLUMN IF NOT EXISTS monitor_id INTEGER REFERENCES monitors(id) ON DELETE CASCADE;"
        )
        cursor.execute("ALTER TABLE checks ADD COLUMN IF NOT EXISTS failure_reason TEXT;")

        cursor.execute("""
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND table_name = 'checks'
                      AND column_name = 'created_at'
                      AND data_type = 'timestamp without time zone'
                ) THEN
                    ALTER TABLE checks
                        ALTER COLUMN created_at TYPE TIMESTAMPTZ
                        USING created_at AT TIME ZONE 'UTC';
                END IF;
            END $$;
        """)

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_checks_monitor_created ON checks (monitor_id, created_at DESC);")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_checks_created ON checks (created_at);")

        cursor.execute("ALTER TABLE monitors ALTER COLUMN telegram_chat_id DROP NOT NULL;")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS notification_log (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                monitor_id INTEGER REFERENCES monitors(id) ON DELETE SET NULL,
                channel VARCHAR(16) NOT NULL,
                kind VARCHAR(24) NOT NULL,
                status VARCHAR(16) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """)
        cursor.execute("""
            DO $$
            BEGIN
                ALTER TABLE notification_log
                    DROP CONSTRAINT IF EXISTS notification_log_monitor_id_fkey;
                ALTER TABLE notification_log
                    ADD CONSTRAINT notification_log_monitor_id_fkey
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE SET NULL;
            EXCEPTION WHEN duplicate_object THEN NULL;
            END $$;
        """)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_notification_log_channel_created ON notification_log (channel, created_at);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_notification_log_user_created "
            "ON notification_log (user_id, channel, created_at);"
        )

        cursor.execute("""
            CREATE OR REPLACE FUNCTION calc_uptime(p_monitor_id INT, p_hours INT DEFAULT 24)
            RETURNS NUMERIC AS $$
            DECLARE
                v_uptime NUMERIC;
            BEGIN
                WITH bounds AS (
                    SELECT NOW() - (p_hours || ' hours')::INTERVAL AS w_start,
                           NOW() AS w_end
                ),
                window_checks AS (
                    SELECT 1
                    FROM checks c
                    CROSS JOIN bounds b
                    WHERE c.monitor_id = p_monitor_id
                      AND c.created_at >= b.w_start
                      AND c.created_at <= b.w_end
                    LIMIT 1
                ),
                raw AS (
                    SELECT
                        c.is_up,
                        GREATEST(c.created_at, b.w_start) AS s,
                        LEAST(
                            COALESCE(
                                LEAD(c.created_at) OVER (
                                    PARTITION BY c.monitor_id
                                    ORDER BY c.created_at
                                ),
                                b.w_end
                            ),
                            b.w_end
                        ) AS e
                    FROM checks c
                    CROSS JOIN bounds b
                    WHERE c.monitor_id = p_monitor_id
                      AND c.created_at > b.w_start - INTERVAL '1 hour'
                      AND c.created_at < b.w_end
                ),
                agg AS (
                    SELECT
                        GREATEST(EXTRACT(EPOCH FROM (e - s)), 0) AS sec,
                        is_up
                    FROM raw
                )
                SELECT
                    CASE
                        WHEN NOT EXISTS (SELECT 1 FROM window_checks) THEN NULL
                        ELSE ROUND(
                            (1 - COALESCE(SUM(sec) FILTER (WHERE NOT is_up), 0)
                                 / GREATEST(SUM(sec), 1)) * 100,
                            2
                        )
                    END
                INTO v_uptime
                FROM agg;

                RETURN v_uptime;
            END;
            $$ LANGUAGE plpgsql STABLE;
        """)

        # === Billing (Этап 2) ===
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS subscription_end TIMESTAMPTZ;")
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS billing_status VARCHAR(16) NOT NULL DEFAULT 'free';")
        cursor.execute("""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM information_schema.columns
                           WHERE table_name = 'users' AND column_name = 'tbank_rebill_id') THEN
                    ALTER TABLE users RENAME COLUMN tbank_rebill_id TO provider_rebill_id;
                END IF;
            END $$;
        """)
        cursor.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS provider_rebill_id TEXT;")
        cursor.execute("ALTER INDEX IF EXISTS uq_users_tbank_rebill RENAME TO uq_users_provider_rebill;")
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_users_provider_rebill
                ON users (provider_rebill_id)
                WHERE provider_rebill_id IS NOT NULL;
        """)
        cursor.execute("""
            UPDATE users
            SET billing_status = 'internal'
            WHERE plan IN ('pro', 'business')
              AND billing_status = 'free'
              AND subscription_end IS NULL;
        """)

        cursor.execute("CREATE SEQUENCE IF NOT EXISTS billing_inv_seq START 100000;")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS payments (
                id BIGSERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                provider VARCHAR(16) NOT NULL DEFAULT 'robokassa',
                amount_kop INTEGER NOT NULL,
                currency VARCHAR(3) NOT NULL DEFAULT 'RUB',
                status VARCHAR(24) NOT NULL,
                provider_payment_id VARCHAR(64) UNIQUE,
                provider_order_id VARCHAR(64) NOT NULL UNIQUE,
                provider_rebill_id TEXT,
                plan_paid VARCHAR(16) NOT NULL,
                receipt_url TEXT,
                description TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                paid_at TIMESTAMPTZ,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
        """)
        cursor.execute(
            "ALTER TABLE payments ADD COLUMN IF NOT EXISTS provider VARCHAR(16) NOT NULL DEFAULT 'robokassa';"
        )
        cursor.execute("""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM information_schema.columns
                           WHERE table_name = 'payments' AND column_name = 'tbank_payment_id') THEN
                    ALTER TABLE payments RENAME COLUMN tbank_payment_id TO provider_payment_id;
                END IF;
                IF EXISTS (SELECT 1 FROM information_schema.columns
                           WHERE table_name = 'payments' AND column_name = 'tbank_order_id') THEN
                    ALTER TABLE payments RENAME COLUMN tbank_order_id TO provider_order_id;
                END IF;
                IF EXISTS (SELECT 1 FROM information_schema.columns
                           WHERE table_name = 'payments' AND column_name = 'tbank_rebill_id') THEN
                    ALTER TABLE payments RENAME COLUMN tbank_rebill_id TO provider_rebill_id;
                END IF;
            END $$;
        """)
        cursor.execute("ALTER INDEX IF EXISTS idx_payments_rebill RENAME TO idx_payments_provider_rebill;")
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_payments_provider_rebill
                ON payments (provider_rebill_id)
                WHERE provider_rebill_id IS NOT NULL;
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_payments_user_created ON payments (user_id, created_at DESC);")
        cursor.execute("""
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'payments_tbank_payment_id_key') THEN
                    ALTER TABLE payments RENAME CONSTRAINT payments_tbank_payment_id_key
                        TO payments_provider_payment_id_key;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'payments_tbank_order_id_key') THEN
                    ALTER TABLE payments RENAME CONSTRAINT payments_tbank_order_id_key
                        TO payments_provider_order_id_key;
                END IF;
            END $$;
        """)

        cursor.execute("""
            CREATE OR REPLACE FUNCTION payments_set_updated_at()
            RETURNS TRIGGER AS $$
            BEGIN
                NEW.updated_at = NOW();
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
        """)
        cursor.execute("""
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_trigger
                    WHERE tgname = 'trg_payments_updated_at'
                      AND tgrelid = 'payments'::regclass
                ) THEN
                    CREATE TRIGGER trg_payments_updated_at
                    BEFORE UPDATE ON payments
                    FOR EACH ROW
                    EXECUTE FUNCTION payments_set_updated_at();
                END IF;
            END $$;
        """)

        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Database error: {e}")
        raise


for attempt in range(1, 11):
    try:
        init_db()
        break
    except Exception as e:
        print(f"DB not ready, attempt {attempt}/10: {e}")
        time.sleep(3)
else:
    raise RuntimeError("PostgreSQL недоступна после 10 попыток, выходим.")


@app.route("/ping", methods=["GET"])
def ping():
    return "ok\n", 200, {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"}
