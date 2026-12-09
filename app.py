import os, psycopg2, requests, time
from urllib.parse import urlparse
from dotenv import load_dotenv
from contextlib import contextmanager
from flask import Flask, flash, session, jsonify, redirect, render_template, request, url_for
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
from utils import is_safe_url, check_site_availability
from flask_wtf.csrf import CSRFProtect, CSRFError


load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
if not app.secret_key:
    raise ValueError("Критическая ошибка: SECRET_KEY не задан в .env!")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

csrf = CSRFProtect(app)


PLAN_LIMITS = {
    "free": 1,
    "pro": 10,
    "business": None,
}


def get_monitor_limit(plan: str):
    return PLAN_LIMITS.get(plan, PLAN_LIMITS["free"])


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    flash("Форма устарела или открыта слишком долго. Обновите страницу и попробуйте снова.", "error")
    if current_user.is_authenticated:
        return redirect(url_for("dashboard")), 400
    return redirect(url_for("index")), 400


app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.session_protection = "strong"


class User(UserMixin):
    def __init__(self, id, username, plan="free"):
        self.id = id
        self.username = username
        self.plan = plan


@login_manager.user_loader
def load_user(user_id):
    conn = None
    cur = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, username, plan FROM users WHERE id = %s;", (int(user_id),))
        row = cur.fetchone()
        if row:
            return User(id=row[0], username=row[1], plan=row[2])
        return None
    except Exception as e:
        print(f"DB load_user error: {e}")
        return None
    finally:
        if cur:
            cur.close()
        if conn:
            conn.close()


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


def if_safe_next(target):
    if not target:
        return False
    if "\\" in target or any(ord(c) < 32 for c in target):
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/") and not target.startswith("//")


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

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS checks (
                id SERIAL PRIMARY KEY,
                url TEXT NOT NULL,
                status_code INTEGER,
                is_up BOOLEAN NOT NULL,
                ip_address VARCHAR(45),
                created_at TIMESTAMP DEFAULT NOW()
            );
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS monitors (
                id SERIAL PRIMARY KEY,
                url TEXT NOT NULL UNIQUE,
                telegram_chat_id TEXT NOT NULL,
                is_active BOOLEAN DEFAULT TRUE,
                last_check TIMESTAMP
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

        cursor.execute("""
            DO $$
            BEGIN
                ALTER TABLE monitors ADD CONSTRAINT uq_monitors_user_url UNIQUE (user_id, url);
            EXCEPTION WHEN duplicate_object OR duplicate_table THEN NULL;
            END $$;
        """)

        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"Database error: {e}")
        raise e


for attempt in range(1, 11):
    try:
        init_db()
        break
    except Exception as e:
        print(f"DB not ready, attempt {attempt}/10: {e}")
        time.sleep(3)
else:
    raise RuntimeError("PostgreSQL недоступна после 10 попыток, выходим.")


def send_telegram_alert(url, status_code):
    token = os.getenv("TG_BOT_TOKEN")
    chat_id = os.getenv("TG_CHAT_ID")

    if not token or not chat_id:
        return

    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    text = f"🚨 {url} is down! HTTP status: {status_code or 'No response'}"

    try:
        requests.post(api_url, json={"chat_id": chat_id, "text": text}, timeout=5)
    except Exception as e:
        print(f"Telegram error: {e}")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not (3 <= len(username) <= 32):
            flash("Логин должен быть от 3 до 32 символов.", "error")
            return render_template("register.html")

        if not (6 <= len(password) <= 128):
            flash("Пароль должен быть от 6 до 128 символов.", "error")
            return render_template("register.html")

        if not (any(char.isalpha() for char in password) and any(char.isdigit() for char in password)):
            flash("Пароль должен содержать хотя бы одну букву и одну цифру.", "error")
            return render_template("register.html")

        password_hash = generate_password_hash(password)
        conn = get_db_connection()
        cursor = conn.cursor()

        try:
            cursor.execute(
                "INSERT INTO users (username, password_hash) VALUES (%s, %s);",
                (username, password_hash),
            )
            conn.commit()
            flash("Регистрация успешна! Теперь войдите.", "success")
            return redirect(url_for("login"))

        except psycopg2.errors.UniqueViolation:
            conn.rollback()
            flash("Такой логин уже занят", "error")
            return render_template("register.html")

        finally:
            cursor.close()
            conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        next_page = request.args.get("next") or request.form.get("next")
        try:
            with db_session() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, username, password_hash, plan FROM users WHERE username = %s;",
                        (username,),
                    )
                    row = cur.fetchone()
        except Exception as e:
            print(f"DB login error: {e}")
            flash("Сервис временно недоступен. Попробуйте позже.", "error")
            return render_template("login.html")

        if row and check_password_hash(row[2], password):
            session.clear()
            login_user(User(id=row[0], username=row[1], plan=row[3]))

            if if_safe_next(next_page):
                return redirect(next_page)

            return redirect(url_for("dashboard"))

        flash("Неверный логин или пароль", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("Вы вышли из системы.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    monitors = []
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, url, telegram_chat_id, is_active, last_check, ssl_days_left, expected_keyword FROM monitors WHERE user_id = %s ORDER BY id DESC",
            (current_user.id,),
        )
        monitors = cursor.fetchall()
    except Exception as e:
        print(f"DB dashboard select error: {e}")
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()

    return render_template("dashboard.html", monitors=monitors)


@app.route("/add_monitor", methods=["POST"])
@login_required
def add_monitor():
    url = request.form.get("url", "").strip()

    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    telegram_chat_id = request.form.get("telegram_chat_id", "").strip()
    expected_keyword = request.form.get("expected_keyword", "").strip() or None

    if expected_keyword and len(expected_keyword) > 255:
        flash("Ошибка: ключевое слово не должно превышать 255 символов.", "error")
        return redirect(url_for("dashboard"))

    if url and telegram_chat_id:
        try:
            with db_session() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT COUNT(*) FROM monitors WHERE user_id = %s;",
                        (current_user.id,),
                    )
                    current_count = cur.fetchone()[0]
        except Exception as e:
            print(f"DB count_monitors error: {e}")
            flash("Ошибка базы данных. Попробуйте позже.", "error")
            return redirect(url_for("dashboard"))

        limit = get_monitor_limit(current_user.plan)
        if limit is not None and current_count >= limit:
            flash(
                f"Лимит тарифа «{current_user.plan}» — {limit} монитор(ов). Обновите тариф, чтобы добавить больше.",
                "error",
            )
            return redirect(url_for("dashboard"))

    if url:
        is_safe, error_msg = is_safe_url(url)
        if not is_safe:
            flash(f"Ошибка: {error_msg}", "error")
            return redirect(url_for("dashboard"))
    if url and telegram_chat_id:
        conn = None
        cursor = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO monitors (user_id, url, telegram_chat_id, expected_keyword) VALUES (%s, %s, %s, %s)",
                (current_user.id, url, telegram_chat_id, expected_keyword),
            )
            conn.commit()
            flash(f"Сайт {url} успешно добавлен в мониторинг!", "success")

        except psycopg2.errors.UniqueViolation:
            if conn:
                conn.rollback()
            flash(f"Ошибка: сайт {url} уже есть в вашем списке.", "error")

        except Exception as e:
            if conn:
                conn.rollback()
            print(f"DB add_monitor error: {e}")
            flash("Произошла ошибка при добавлении сайта.", "error")

        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    return redirect(url_for("dashboard"))


@app.route("/delete_monitor/<int:monitor_id>", methods=["POST"])
@login_required
def delete_monitor(monitor_id):
    try:
        conn = get_db_connection()
    except Exception as e:
        print(f"DB connection error in delete_monitor: {e}")
        flash("Ошибка базы данных", "error")
        return redirect(url_for("dashboard"))
    cursor = conn.cursor()
    try:
        cursor.execute(
            "DELETE FROM monitors WHERE id = %s and user_id = %s;",
            (monitor_id, current_user.id),
        )
        conn.commit()
        flash("Монитор удалён.", "success")
    except Exception as e:
        conn.rollback()
        print(f"DB delete_monitor error: {e}")
        flash("Ошибка при удалении.", "error")
    finally:
        cursor.close()
        conn.close()

    return redirect(url_for("dashboard"))


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        user_ip = request.headers.get("X-Real-IP", request.remote_addr)
        url = request.form.get("url", "").strip()
        if url and not url.startswith(("http://", "https://")):
            url = "https://" + url

        if url:
            is_safe, result_data = is_safe_url(url)
            if not is_safe:
                flash(result_data, "error")
                return redirect(url_for("index"))

            checked_ip = result_data
            status_code = None
            is_up = False

            response, error_msg = check_site_availability(url, checked_ip)

            if response is not None:
                status_code = response.status_code
                if status_code < 400:
                    is_up = True
                    result = f"Сайт {url} доступен (Код: {status_code})"
                    flash(result, "success")
                else:
                    result = f"Сайт {url} вернул ошибку (Код: {status_code})"
                    send_telegram_alert(url, status_code)
                    flash(result, "error")
            else:
                result = f"Ошибка: сайт {url} недоступен или не отвечает."
                send_telegram_alert(url, None)
                flash(result, "error")

            try:
                with db_session() as conn:
                    with conn.cursor() as cur:
                        cur.execute(
                            "INSERT INTO checks (url, status_code, is_up, ip_address) VALUES (%s, %s, %s, %s)",
                            (url, status_code, is_up, user_ip),
                        )
            except Exception as e:
                print(f"DB insert error: {e}")

        return redirect(url_for("index"))

    return render_template("index.html")


@app.route("/db-test", methods=["GET"])
@login_required
def dtbase():
    try:
        with db_session() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1;")
                cur.fetchone()
        return jsonify({"database": "connected"})
    except Exception:
        return jsonify({"database": "error"}), 500


@app.route("/ping", methods=["GET"])
def ping():
    return "ok\n", 200, {"Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store"}
