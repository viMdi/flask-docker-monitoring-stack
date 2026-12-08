==> ./.vscode/settings.json <==
{
	"files.autoSave": "onFocusChange",
	"workbench.colorTheme": "One Dark Pro Monokai Darker",
	"workbench.iconTheme": "material-icon-theme",
	"material-icon-theme.hidesExplorerArrows": true,
	"workbench.sideBar.location": "left",
	"terminal.integrated.tabs.enabled": false,
	"terminal.integrated.smoothScrolling": true,
	"terminal.integrated.cursorBlinking": true,
	"terminal.integrated.cursorStyle": "line",
	"terminal.integrated.fontSize": 13,
	"terminal.integrated.scrollback": 10000,
	"terminal.integrated.fontFamily": "monospace",
	"terminal.integrated.lineHeight": 1.4,
	"breadcrumbs.enabled": false,
	"explorer.confirmDragAndDrop": false,
	"files.trimFinalNewlines": true,
	"files.trimTrailingWhitespace": true,
	"files.insertFinalNewline": true,

	"files.watcherExclude": {
		"**/.git/objects/**": true,
		"**/.venv/**": true,
		"**/__pycache__/**": true
	},
	"search.exclude": {
		"**/.venv": true,
		"**/__pycache__": true
	},
	"python.analysis.exclude": [
		"**/.venv/**"
	],

	"ruff.lint.enable": true,
	"ruff.lint.ignore": ["I001"],
	"ruff.lineLength": 120,

	// внешка рабочей области
	"editor.glyphMargin": false,
	"editor.scrollbar.horizontal": "hidden",
	"editor.suggestSelection": "first",
	"editor.minimap.enabled": false,
	"editor.scrollbar.vertical": "hidden",
	"editor.tabSize": 4,
	"editor.insertSpaces": true,
	"editor.detectIndentation": false,
	"editor.smoothScrolling": true,
	"editor.formatOnSave": true,
	"editor.defaultFormatter": "charliermarsh.ruff",
	"editor.fontSize": 14,
	"editor.renderWhitespace": "none",
	"editor.wordWrap": "off",
	"editor.scrollBeyondLastLine": true,
	"editor.renderLineHighlight": "none",
	"editor.hover.enabled": "on",
	"editor.cursorSmoothCaretAnimation": "off",
	"editor.lineHeight": 1.4,
	"window.zoomLevel": 0.12,
	"python.languageServer": "Pylance",

	"[python]": {
		"editor.tabSize": 4,
		"editor.formatOnSave": true,
		"editor.defaultFormatter": "charliermarsh.ruff",
		"editor.codeActionsOnSave": {
			"source.fixAll.ruff": "never",
			"source.organizeImports": "never"
		}
	}
}

==> ./app.py <==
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
    def __init__(self, id, username):
        self.id = id
        self.username = username


@login_manager.user_loader
def load_user(user_id):
    conn = None
    cur = None
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, username FROM users WHERE id = %s;", (int(user_id),))
        row = cur.fetchone()
        if row:
            return User(id=row[0], username=row[1])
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
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """)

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
                        "SELECT id, username, password_hash FROM users WHERE username = %s;",
                        (username,),
                    )
                    row = cur.fetchone()
        except Exception as e:
            print(f"DB login error: {e}")
            flash("Сервис временно недоступен. Попробуйте позже.", "error")
            return render_template("login.html")

        if row and check_password_hash(row[2], password):
            session.clear()
            login_user(User(id=row[0], username=row[1]))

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

==> ./requirements.txt <==
blinker==1.9.0
certifi==2026.10.23
charset-normalizer==3.5.2
click==8.5.0
Flask==3.1.3
Flask-Login==0.6.3
gunicorn==26.2.0
idna==3.20
itsdangerous==2.2.0
Jinja2==3.1.6
MarkupSafe==3.0.4
psycopg2-binary==2.9.13
python-dotenv==1.2.4
requests==2.34.2
urllib3==2.8.0
Werkzeug==3.1.9
requests-toolbelt
Flask-WTF==1.2.2

==> ./nginx.conf <==
limit_req_zone $binary_remote_addr zone=api_limit:10m rate=2r/s;
limit_req_zone $binary_remote_addr zone=auth_limit:10m rate=1r/s;

server {
    listen 80;
    server_name uptimeguard.ru www.uptimeguard.ru;

    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    http2 on;
    server_name uptimeguard.ru www.uptimeguard.ru;

    ssl_certificate /etc/letsencrypt/live/uptimeguard.ru/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/uptimeguard.ru/privkey.pem;

    server_tokens off;
    resolver 127.0.0.11 valid=10s ipv6=off;
    limit_req_status 429;

    add_header Strict-Transport-Security "max-age=31536000" always;

    location = /login {
        limit_req zone=auth_limit burst=3 nodelay;
        set $backend "http://web:5000";
        proxy_pass $backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location = /register {
        limit_req zone=auth_limit burst=3 nodelay;
        set $backend "http://web:5000";
        proxy_pass $backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        limit_req zone=api_limit burst=5 nodelay;
        set $backend "http://web:5000";
        proxy_pass $backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

==> ./docker-compose.yml <==
services:
  psqldatabases:
    image: postgres:15
    restart: unless-stopped
    mem_limit: 512m
    environment:
      POSTGRES_USER: ${DB_USER}
      POSTGRES_PASSWORD: ${DB_PASSWORD}
      POSTGRES_DB: ${DB_NAME}
    ports:
      - "127.0.0.1:5432:5432"
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${DB_USER} -d ${DB_NAME}"]
      interval: 5s
      timeout: 3s
      retries: 10
      start_period: 10s

  web:
    image: ghcr.io/vimdi/flask_hlab:latest
    restart: unless-stopped
    mem_limit: 384m
    ports:
      - "127.0.0.1:5000:5000"
    dns:
      - 1.1.1.1
      - 8.8.8.8
    depends_on:
      psqldatabases:
        condition: service_healthy
    environment:
      DB_HOST: psqldatabases
      DB_NAME: ${DB_NAME}
      DB_USER: ${DB_USER}
      DB_PASSWORD: ${DB_PASSWORD}
      TG_BOT_TOKEN: ${TG_BOT_TOKEN}
      TG_CHAT_ID: ${TG_CHAT_ID}
      SECRET_KEY: ${SECRET_KEY}

  worker:
    image: ghcr.io/vimdi/flask_hlab:latest
    restart: unless-stopped
    mem_limit: 384m
    command: ["python", "-u", "checker.py"]
    dns:
      - 1.1.1.1
      - 8.8.8.8
    depends_on:
      psqldatabases:
        condition: service_healthy
    environment:
      PYTHONUNBUFFERED: 1
      DB_HOST: psqldatabases
      DB_NAME: ${DB_NAME}
      DB_USER: ${DB_USER}
      DB_PASSWORD: ${DB_PASSWORD}
      TG_BOT_TOKEN: ${TG_BOT_TOKEN}
      TG_CHAT_ID: ${TG_CHAT_ID}
      SECRET_KEY: ${SECRET_KEY}


  nginx:
    image: nginx:latest
    restart: unless-stopped
    mem_limit: 128m
    ports:
      - "80:80"
      - "443:443"
    depends_on:
      - web
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - /etc/letsencrypt:/etc/letsencrypt:ro
      - /var/lib/letsencrypt:/var/lib/letsencrypt
      - /var/www/certbot:/var/www/certbot:ro

volumes:
  pgdata:

==> ./templates/login.html <==
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>get200 — Вход</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Fira+Code:wght@700&display=swap" rel="stylesheet">
    <style>
        :root { --bg: #FAFAFA; --text: #1a1a1a; --text-muted: #737373; --border: #e5e5e5; --accent: #FF9913; --accent-dark: #8B4513; --gradient: linear-gradient(135deg, var(--accent), var(--accent-dark)); }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Inter', sans-serif; background-color: var(--bg); color: var(--text); height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; }
        .nav { position: absolute; top: 20px; left: 20px; font-family: 'Fira Code', monospace; font-size: 14px; font-weight: 700; display: flex; align-items: center; }
        .logo-text .get { color: var(--text-muted); font-weight: 500; }
        .logo-text .code { color: var(--accent); }
        .logo-text .ok { color: #10B981; }
        .card { background: #ffffff; padding: 40px; border-radius: 12px; border: 1px solid var(--border); width: 100%; max-width: 400px; box-shadow: 0 4px 12px rgba(0,0,0,0.02); }
        h2 { margin-bottom: 24px; font-size: 24px; text-align: center; }
        form { display: flex; flex-direction: column; gap: 16px; }
        input { padding: 12px 16px; border: 1px solid var(--border); border-radius: 8px; font-size: 14px; outline: none; background: var(--bg); }
        input:focus { border-color: var(--accent); }
        .btn-submit { background: var(--gradient); color: white; border: none; padding: 12px; border-radius: 8px; font-weight: 600; cursor: pointer; transition: opacity 0.2s; font-size: 15px; }
        .btn-submit:hover { opacity: 0.9; }
        .links { margin-top: 24px; text-align: center; font-size: 14px; display: flex; flex-direction: column; gap: 12px; }
        .links a { color: var(--text-muted); text-decoration: none; }
        .links a:hover { color: var(--accent-dark); }
        .flash { padding: 12px; margin-bottom: 20px; border-radius: 8px; font-size: 14px; text-align: center; }
        .flash-error { background: rgba(239, 68, 68, 0.1); color: #ef4444; }
        .flash-success { background: rgba(16, 185, 129, 0.1); color: #10B981; }
    </style>
</head>
<body>
    <div class="nav">
        <a href="/" style="text-decoration:none;" class="logo-text"><span class="get">GET / </span><span class="code">200</span><span class="ok">&nbsp;OK</span></a>
    </div>

    <div class="card">
        <h2>Вход в систему</h2>

        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="flash {% if category == 'error' %}flash-error{% else %}flash-success{% endif %}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}

        <form action="/login" method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input type="hidden" name="next" value="{{ request.args.get('next', '') }}">
            <input type="text" name="username" placeholder="Логин" required autocomplete="off">
            <input type="password" name="password" placeholder="Пароль" required>
            <button type="submit" class="btn-submit">Войти</button>
        </form>

        <div class="links">
            <span style="color: var(--text-muted);">Нет аккаунта? <a href="/register" style="color: var(--accent); font-weight: 500;">Зарегистрироваться</a></span>
            <a href="/">← На главную</a>
        </div>
    </div>
</body>
</html>

==> ./templates/index.html <==
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>get200 — Мониторинг сайтов</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='20' fill='%23FAFAFA'/><text x='50' y='68' font-family='monospace' font-size='40' font-weight='bold' text-anchor='middle' fill='%23FF9913'>200</text></svg>">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Fira+Code:wght@500;700&display=swap" rel="stylesheet">
<style>
:root {
  --bg: #FAFAFA;
  --text: #1a1a1a;
  --text-muted: #737373;
  --border: #e5e5e5;
  --accent: #FF9913;
  --accent-dark: #8B4513;
  --gradient: linear-gradient(135deg, var(--accent), var(--accent-dark));
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Inter', sans-serif; background-color: var(--bg); color: var(--text); line-height: 1.6; overflow-x: hidden; }
h1, h2, h3 { font-family: 'Inter', sans-serif; letter-spacing: -0.02em; }
a { text-decoration: none; color: inherit; }

.bg-shape { position: absolute; border-radius: 50%; filter: blur(80px); z-index: -1; pointer-events: none; }
.shape-1 { width: 400px; height: 400px; background: rgba(255, 153, 19, 0.12); top: 5%; left: -10%; }
.shape-2 { width: 500px; height: 500px; background: rgba(139, 69, 19, 0.06); top: 40%; right: -10%; }

nav { height: 64px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border); background: rgba(250, 250, 250, 0.9); backdrop-filter: blur(10px); position: sticky; top: 0; z-index: 100; padding: 0 40px; }
.nav-links a { color: var(--text-muted); font-size: 14px; font-weight: 500; margin-left: 32px; transition: color 0.2s; }
.nav-links a:hover { color: var(--text); }

.logo-text { font-family: 'Fira Code', monospace; font-size: 14px; font-weight: 700; display: flex; align-items: center; }
.logo-text .get { color: var(--text-muted); font-weight: 500; }
.logo-text .code { color: var(--accent); }
.logo-text .ok { color: #10B981; }
.cursor { display: inline-block; width: 2px; height: 14px; background-color: var(--accent); margin-left: 4px; animation: blink 1s step-end infinite; }
@keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: 0; } }

.btn-gradient { display: inline-flex; align-items: center; justify-content: center; padding: 8px 20px; border-radius: 6px; font-weight: 600; font-size: 13px; color: var(--text); background: transparent; border: 1px solid transparent; background-image: linear-gradient(var(--bg), var(--bg)), var(--gradient); background-origin: border-box; background-clip: padding-box, border-box; transition: all 0.3s ease; }
.btn-gradient:hover { background-image: linear-gradient(#f0f0f0, #f0f0f0), var(--gradient); box-shadow: 0 4px 15px rgba(255, 153, 19, 0.15); }

.hero { padding: 100px 24px 80px; text-align: center; position: relative; max-width: 1200px; margin: 0 auto; }
.hero-svg-bg { position: absolute; top: 50%; left: 50%; transform: translate(-50%, -50%); width: 600px; height: 600px; z-index: 0; opacity: 0.06; pointer-events: none; }
.hero-content { position: relative; z-index: 1; }
.hero h1 { font-size: 56px; font-weight: 800; line-height: 1.1; margin-bottom: 24px; }
.hero h1 span { background: var(--gradient); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.hero p { font-size: 18px; color: var(--text-muted); max-width: 600px; margin: 0 auto 40px; }

.search-form { max-width: 520px; margin: 0 auto; position: relative; display: flex; align-items: center; background: #ffffff; border: 1px solid var(--border); border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.02); transition: border-color 0.2s, box-shadow 0.2s; }
.search-form:focus-within { border-color: var(--accent); box-shadow: 0 0 0 3px rgba(255, 153, 19, 0.1); }
.search-icon { position: absolute; left: 14px; color: var(--text-muted); width: 18px; height: 18px; }
.search-form input { width: 100%; padding: 10px 80px 10px 42px; border: none; background: transparent; outline: none; font-size: 15px; color: var(--text); font-family: inherit; }
.search-form input::placeholder { color: #a3a3a3; }
.search-shortcut { position: absolute; right: 12px; background: var(--bg); border: 1px solid var(--border); padding: 4px 8px; border-radius: 6px; font-size: 12px; color: var(--text-muted); font-family: 'Fira Code', monospace; pointer-events: none; }

.container { max-width: 1200px; margin: 0 auto; padding: 0 24px; }
.section-title { text-align: center; font-size: 36px; font-weight: 800; margin-bottom: 16px; }
.section-sub { text-align: center; color: var(--text-muted); font-size: 18px; margin-bottom: 56px; }

.features { display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; padding: 60px 0; }
.card { background: #ffffff; border: 1px solid var(--border); padding: 40px 32px; border-radius: 16px; transition: transform 0.3s, box-shadow 0.3s; }
.card:hover { transform: translateY(-5px); box-shadow: 0 15px 30px -10px rgba(0,0,0,0.05); border-color: var(--accent); }
.card-icon { width: 48px; height: 48px; background: var(--bg); border-radius: 12px; display: flex; align-items: center; justify-content: center; margin-bottom: 24px; font-size: 24px; }
.card h3 { font-size: 20px; margin-bottom: 12px; }
.card p { color: var(--text-muted); font-size: 15px; }

.faq-section { padding: 80px 0; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); }
.faq-layout { display: grid; grid-template-columns: 1fr 2fr; gap: 40px; margin-top: 40px; }
.faq-categories { display: flex; flex-direction: column; gap: 12px; }
.faq-cat-btn { display: flex; align-items: center; gap: 16px; padding: 20px; background: #ffffff; border: 1px solid var(--border); border-radius: 12px; cursor: pointer; transition: all 0.2s; text-align: left; }
.faq-cat-btn.active, .faq-cat-btn:hover { border-color: var(--accent); box-shadow: 0 4px 12px rgba(255, 153, 19, 0.08); }
.faq-cat-icon { width: 40px; height: 40px; background: var(--bg); border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 20px; }
.faq-cat-btn h4 { font-size: 16px; margin-bottom: 4px; }
.faq-cat-btn p { font-size: 13px; color: var(--text-muted); }
.faq-list { display: flex; flex-direction: column; gap: 12px; }
details { background: #ffffff; border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }
summary { padding: 20px 24px; font-weight: 600; font-size: 16px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; list-style: none; }
summary::-webkit-details-marker { display: none; }
summary::after { content: '+'; font-size: 20px; color: var(--text-muted); transition: transform 0.3s; }
details[open] summary::after { transform: rotate(45deg); color: var(--accent); }
details[open] summary { color: var(--accent-dark); border-bottom: 1px solid var(--border); }
.faq-answer { padding: 20px 24px; color: var(--text-muted); font-size: 15px; }

.pricing-section { padding: 80px 0; }
.pricing { display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; }
.price-card { background: #ffffff; border: 1px solid var(--border); padding: 40px 32px; border-radius: 16px; text-align: left; position: relative; }
.price-card.featured { border: 2px solid var(--accent); box-shadow: 0 20px 40px -15px rgba(255, 153, 19, 0.15); }
.price-card.featured::before { content: 'ПОПУЛЯРНЫЙ'; position: absolute; top: -12px; left: 50%; transform: translateX(-50%); background: var(--gradient); color: white; padding: 4px 16px; border-radius: 20px; font-size: 11px; font-weight: 800; letter-spacing: 0.05em; }
.price-plan { font-size: 18px; font-weight: 600; margin-bottom: 16px; color: var(--text-muted); }
.price-amount { font-size: 40px; font-weight: 800; margin-bottom: 24px; color: var(--text); }
.price-amount span { font-size: 16px; color: var(--text-muted); font-weight: 500; }
.price-features { list-style: none; margin-bottom: 32px; }
.price-features li { display: flex; align-items: center; gap: 10px; color: var(--text-muted); font-size: 14px; margin-bottom: 12px; }
.price-features li::before { content: '✓'; color: var(--accent); font-weight: bold; }
.price-btn { display: block; width: 100%; text-align: center; padding: 14px; border-radius: 8px; border: 1px solid var(--border); background: transparent; color: var(--text); font-weight: 600; cursor: pointer; transition: all 0.2s; }
.price-btn.primary { background: var(--text); color: white; border: none; }
.price-btn:hover { border-color: var(--accent-dark); }
footer { border-top: 1px solid var(--border); padding: 40px 0; text-align: center; color: var(--text-muted); font-size: 14px; }

@media (max-width: 900px) {
  nav { padding: 0 20px; }
  .hero h1 { font-size: 36px; }
  .features, .pricing, .faq-layout { grid-template-columns: 1fr; }
  .nav-links { display: none; }
}
</style>
</head>
<body>

<div class="bg-shape shape-1"></div>
<div class="bg-shape shape-2"></div>

<nav>
    <a href="/" class="logo-text"><span class="get">GET / </span><span class="code">200</span><span class="ok">&nbsp;OK</span><span class="cursor"></span></a>
    <div class="nav-links">
      <a href="#features">Возможности</a>
      <a href="#faq">FAQ</a>
      <a href="#pricing">Тарифы</a>
    </div>
    <a href="/dashboard" class="btn-gradient">Личный кабинет</a>
</nav>

<section class="hero">
  <svg class="hero-svg-bg" viewBox="0 0 600 600" xmlns="http://www.w3.org/2000/svg">
    <g stroke="#8B4513" stroke-width="2" fill="none">
      <path d="M300 100 L500 200 L500 400 L300 500 L100 400 L100 200 Z"/>
      <path d="M300 100 L300 300 M300 500 L300 300 M100 200 L300 300 L500 200"/>
      <path d="M300 300 L100 200 M300 300 L500 200"/>
    </g>
  </svg>

  <div class="hero-content">
    <h1>Узнайте о сбое<br>раньше <span>клиентов</span></h1>
    <p>Мониторинг доступности сайтов и SSL-сертификатов для бизнеса. Получайте мгновенные алерты в Telegram.</p>

    <form action="/" method="POST" class="search-form">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <svg class="search-icon" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
        <path stroke-linecap="round" stroke-linejoin="round" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
      </svg>
      <input type="text" name="url" required autocomplete="off" placeholder="Введите адрес сайта (например, google.com)">
      <span class="search-shortcut">Enter ↵</span>
    </form>

    {% with messages = get_flashed_messages(with_categories=true) %}
        {% if messages %}
            {% for category, message in messages %}
                <div style="margin-top: 20px; font-weight: 600; color: {% if category == 'error' %}#ef4444{% else %}#10B981{% endif %};">
                    {{ message }}
                </div>
            {% endfor %}
        {% endif %}
    {% endwith %}
  </div>
</section>

<div class="container">
  <section class="features" id="features">
    <div class="card"><div class="card-icon">⚡</div><h3>Мгновенные алерты</h3><p>Получайте уведомления в Telegram, когда ваш сайт падает. Никаких задержек.</p></div>
    <div class="card"><div class="card-icon">🔒</div><h3>Контроль SSL</h3><p>Мы предупредим вас за 10 дней до истечения сертификата.</p></div>
    <div class="card"><div class="card-icon">📊</div><h3>История проверок</h3><p>Смотрите графики падений и время ответа сервера за последние 30 дней.</p></div>
  </section>
</div>

<section class="faq-section" id="faq">
  <div class="container">
    <h2 class="section-title">Частые вопросы</h2>
    <p class="section-sub">Ответы на вопросы, которые возникают у наших клиентов.</p>
    <div class="faq-layout">
      <div class="faq-categories">
        <div class="faq-cat-btn active"><div class="faq-cat-icon">🚀</div><div><h4>Начало работы</h4><p>Как добавить первый сайт.</p></div></div>
        <div class="faq-cat-btn"><div class="faq-cat-icon">⚙️</div><div><h4>Настройки</h4><p>Тарифы и лимиты проверок.</p></div></div>
        <div class="faq-cat-btn"><div class="faq-cat-icon">🎧</div><div><h4>Поддержка</h4><p>Как связаться с нами.</p></div></div>
      </div>
      <div class="faq-list">
        <details open><summary>Как работает мониторинг?</summary><div class="faq-answer">Наша система отправляет HTTP-запросы на ваш сайт с заданным интервалом. Если код ответа не 200, мы фиксируем сбой и отправляем вам уведомление в Telegram.</div></details>
        <details><summary>Куда приходят алерты?</summary><div class="faq-answer">На тарифе Pro и Business мы отправляем уведомления в Telegram. На бесплатном тарифе — на email.</div></details>
        <details><summary>Что такое проверка SSL?</summary><div class="faq-answer">Мы проверяем срок действия SSL-сертификата вашего сайта и предупреждаем вас за 10 дней до его истечения, чтобы ваш сайт не стал "Небезопасным".</div></details>
        <details><summary>Можно ли отслеживать API?</summary><div class="faq-answer">Да, на тарифе Business мы проверяем не только доступность сайта, но и то, возвращает ли ваш API нужный код ответа (например, 200 OK) и корректный JSON.</div></details>
      </div>
    </div>
  </div>
</section>

<div class="pricing-section" id="pricing">
  <div class="container">
    <h2 class="section-title">Тарифы</h2>
    <p class="section-sub">Простые и прозрачные цены без скрытых платежей.</p>
    <div class="pricing">
      <div class="price-card"><div class="price-plan">Free</div><div class="price-amount">0 <span>₽/мес</span></div><ul class="price-features"><li>1 сайт</li><li>Проверка раз в 5 минут</li><li>Email-уведомления</li></ul><button class="price-btn">Начать</button></div>
      <div class="price-card featured"><div class="price-plan">Pro</div><div class="price-amount">990 <span>₽/мес</span></div><ul class="price-features"><li>10 сайтов</li><li>Проверка раз в минуту</li><li>Алерты в Telegram</li><li>История за 30 дней</li></ul><button class="price-btn primary">Подключить</button></div>
      <div class="price-card"><div class="price-plan">Business</div><div class="price-amount">2 990 <span>₽/мес</span></div><ul class="price-features"><li>Безлимит сайтов</li><li>Публичная статус-страница</li><li>Проверка API и SSL</li><li>Приоритетная поддержка</li></ul><button class="price-btn">Связаться</button></div>
    </div>
  </div>
</div>

<footer><div class="container">© 2026 get200. Все права защищены.</div></footer>
</body>
</html>

==> ./templates/register.html <==
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>get200 — Регистрация</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Fira+Code:wght@700&display=swap" rel="stylesheet">
    <style>
        :root { --bg: #FAFAFA; --text: #1a1a1a; --text-muted: #737373; --border: #e5e5e5; --accent: #FF9913; --accent-dark: #8B4513; --gradient: linear-gradient(135deg, var(--accent), var(--accent-dark)); }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Inter', sans-serif; background-color: var(--bg); color: var(--text); height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; }
        .nav { position: absolute; top: 20px; left: 20px; font-family: 'Fira Code', monospace; font-size: 14px; font-weight: 700; display: flex; align-items: center; }
        .logo-text .get { color: var(--text-muted); font-weight: 500; }
        .logo-text .code { color: var(--accent); }
        .logo-text .ok { color: #10B981; }
        .card { background: #ffffff; padding: 40px; border-radius: 12px; border: 1px solid var(--border); width: 100%; max-width: 400px; box-shadow: 0 4px 12px rgba(0,0,0,0.02); }
        h2 { margin-bottom: 24px; font-size: 24px; text-align: center; }
        form { display: flex; flex-direction: column; gap: 16px; }
        input { padding: 12px 16px; border: 1px solid var(--border); border-radius: 8px; font-size: 14px; outline: none; background: var(--bg); }
        input:focus { border-color: var(--accent); }
        .btn-submit { background: var(--gradient); color: white; border: none; padding: 12px; border-radius: 8px; font-weight: 600; cursor: pointer; transition: opacity 0.2s; font-size: 15px; }
        .btn-submit:hover { opacity: 0.9; }
        .links { margin-top: 24px; text-align: center; font-size: 14px; display: flex; flex-direction: column; gap: 12px; }
        .links a { color: var(--text-muted); text-decoration: none; }
        .links a:hover { color: var(--accent-dark); }
        .flash { padding: 12px; margin-bottom: 20px; border-radius: 8px; font-size: 14px; text-align: center; }
        .flash-error { background: rgba(239, 68, 68, 0.1); color: #ef4444; }
        .flash-success { background: rgba(16, 185, 129, 0.1); color: #10B981; }
    </style>
</head>
<body>
    <div class="nav">
        <a href="/" style="text-decoration:none;" class="logo-text"><span class="get">GET / </span><span class="code">200</span><span class="ok">&nbsp;OK</span></a>
    </div>

    <div class="card">
        <h2>Регистрация</h2>

        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="flash {% if category == 'error' %}flash-error{% else %}flash-success{% endif %}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}

        <form action="/register" method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <input type="text" name="username" placeholder="Логин (3–32 символа)" required minlength="3" maxlength="32" autocomplete="username">
            <input type="password" name="password" placeholder="Пароль (от 6 символов, буква и цифра)" required minlength="6" maxlength="128" pattern="(?=.*[A-Za-zА-Яа-яЁё])(?=.*\d).{6,128}" title="Минимум 6 символов, хотя бы одна буква и одна цифра" autocomplete="new-password">
            <button type="submit" class="btn-submit">Создать аккаунт</button>
        </form>

        <div class="links">
            <span style="color: var(--text-muted);">Уже есть аккаунт? <a href="/login" style="color: var(--accent); font-weight: 500;">Войти</a></span>
            <a href="/">← На главную</a>
        </div>
    </div>
</body>
</html>

==> ./templates/dashboard.html <==
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>get200 — Панель управления</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Fira+Code:wght@500;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #FAFAFA;
            --text: #1a1a1a;
            --text-muted: #737373;
            --border: #e5e5e5;
            --accent: #FF9913;
            --accent-dark: #8B4513;
            --gradient: linear-gradient(135deg, var(--accent), var(--accent-dark));
            --success: #10B981;
            --error: #ef4444;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Inter', sans-serif; background-color: var(--bg); color: var(--text); line-height: 1.6; }
        a { text-decoration: none; color: inherit; }

        nav { height: 64px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border); background: rgba(250, 250, 250, 0.9); backdrop-filter: blur(10px); position: sticky; top: 0; z-index: 100; padding: 0 40px; }
        .container { max-width: 900px; margin: 40px auto; padding: 0 24px; }

        .logo-text { font-family: 'Fira Code', monospace; font-size: 14px; font-weight: 700; display: flex; align-items: center; }
        .logo-text .get { color: var(--text-muted); font-weight: 500; }
        .logo-text .code { color: var(--accent); }
        .logo-text .ok { color: var(--success); }

        .nav-links a { color: var(--text-muted); font-size: 14px; font-weight: 500; transition: color 0.2s; display: flex; align-items: center; gap: 8px; }
        .nav-links a:hover { color: var(--text); }

        h1, h3 { font-family: 'Inter', sans-serif; letter-spacing: -0.02em; }
        h1 { margin-bottom: 24px; font-size: 28px; }

        .card { background: #ffffff; padding: 32px; border-radius: 12px; border: 1px solid var(--border); margin-bottom: 24px; box-shadow: 0 4px 12px -4px rgba(0,0,0,0.02); }

        form { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; }
        input { padding: 10px 16px; border: 1px solid var(--border); border-radius: 8px; font-size: 14px; flex: 1; outline: none; transition: border-color 0.2s; font-family: inherit; background: var(--bg); color: var(--text); }
        input:focus { border-color: var(--accent); }
        input::placeholder { color: var(--text-muted); }

        .btn-submit { background: var(--gradient); color: white; border: none; padding: 10px 24px; border-radius: 8px; cursor: pointer; font-weight: 600; font-size: 14px; font-family: inherit; display: flex; align-items: center; gap: 8px; transition: opacity 0.2s; }
        .btn-submit::after { content: '→'; font-size: 16px; }
        .btn-submit:hover { opacity: 0.9; box-shadow: 0 4px 12px rgba(255, 153, 19, 0.25); }

        table { width: 100%; border-collapse: collapse; margin-top: 16px; }
        th, td { text-align: left; padding: 16px 12px; border-bottom: 1px solid var(--border); font-size: 14px; }
        th { background-color: var(--bg); font-weight: 600; color: var(--text-muted); font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; }

        .badge { padding: 4px 10px; border-radius: 20px; font-size: 12px; font-weight: 600; }
        .badge-active { background: rgba(16, 185, 129, 0.1); color: var(--success); }
        .badge-paused { background: rgba(239, 68, 68, 0.1); color: var(--error); }

        .flash-msg { padding: 12px; margin-bottom: 20px; border-radius: 8px; font-weight: 500; font-size: 14px; }
        .flash-error { background: rgba(239, 68, 68, 0.1); color: var(--error); border: 1px solid rgba(239, 68, 68, 0.2); }
        .flash-success { background: rgba(16, 185, 129, 0.1); color: var(--success); border: 1px solid rgba(16, 185, 129, 0.2); }
        .btn-delete { background: transparent; color: var(--text-muted); border: 1px solid var(--border); border-radius: 6px; padding: 4px 8px; cursor: pointer; transition: all 0.2s; }
        .btn-delete:hover { background: rgba(239, 68, 68, 0.1); color: var(--error); border-color: var(--error); }
    </style>
</head>
<body>
    <nav>
        <a href="/" class="logo-text"><span class="get">GET / </span><span class="code">200</span><span class="ok">&nbsp;OK</span></a>
        <div class="nav-links">
            <a href="/"><span>&larr;</span> На главную</a>
            <form action="/logout" method="POST" style="display:inline;">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <button type="submit" style="background:none; border:none; color:var(--error); font-weight:600; cursor:pointer; font-size:14px; font-family:inherit;">Выйти</button>
            </form>
        </div>
    </nav>

    <div class="container">
        <h1>Панель управления</h1>

        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="flash-msg {% if category == 'error' %}flash-error{% else %}flash-success{% endif %}">
                        {{ message }}
                    </div>
                {% endfor %}
            {% endif %}
        {% endwith %}

        <div class="card">
            <h3>Добавить сайт на мониторинг</h3>
            <p style="color: var(--text-muted); font-size: 14px; margin-bottom: 20px;">Введите URL и ваш Telegram ID (узнать можно у бота @userinfobot).</p>
            <form action="/add_monitor" method="post">
                <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                <input type="text" name="url" placeholder="Например, google.com" autocomplete="off" required>
                <input type="text" name="telegram_chat_id" placeholder="Telegram Chat ID" autocomplete="off" required>
                <input type="text" name="expected_keyword" placeholder="Ключевое слово (опционально)">
                <button type="submit" class="btn-submit">Добавить</button>
            </form>
        </div>

        <div class="card">
            <h3>Отслеживаемые сайты</h3>
            {% if monitors %}
                <table>
                    <thead>
                        <tr>
                            <th>Сайт (URL)</th>
                            <th>Telegram ID</th>
                            <th>Статус</th>
                            <th>Последняя проверка</th>
                            <th>SSL</th>
                            <th>Keyword</th>
                            <th>Действие</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for monitor in monitors %}
                            <tr>
                                <td><strong>{{ monitor[1] }}</strong></td>
                                <td style="color: var(--text-muted);">{{ monitor[2] }}</td>
                                <td>
                                    {% if monitor[3] %}
                                        <span class="badge badge-active">Активен</span>
                                    {% else %}
                                        <span class="badge badge-paused">Пауза</span>
                                    {% endif %}
                                </td>
                                <td style="color: var(--text-muted);">{{ monitor[4].strftime('%d.%m.%Y %H:%M') if monitor[4] else 'Ожидает' }}</td>
                                <td>
                                    {% if monitor[5] is not none %}
                                        {% if monitor[5] < 0 %}
                                            <span style="color: #ef4444; font-weight: bold;">❌ Истёк</span>
                                        {% elif monitor[5] <= 10 %}
                                            <span style="color: #ef4444; font-weight: bold;">⚠️ {{ monitor[5] }} дн.</span>
                                        {% else %}
                                            <span style="color: #10B981;">✓ {{ monitor[5] }} дн.</span>
                                        {% endif %}
                                    {% else %}
                                        <span style="color: var(--text-muted);">—</span>
                                    {% endif %}
                                </td>
                                <td>{{ monitor[6] if monitor[6] else '—' }}</td>
                                <td>
                                    <form action="/delete_monitor/{{ monitor[0] }}" method="POST" style="display:inline;"
                                            onsubmit="return confirm('Вы уверены, что хотите удалить этот монитор?');">
                                        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
                                        <button type="submit" class="btn-delete" title="Удалить монитор">✕</button>
                                    </form>
                                </td>
                            </tr>
                        {% endfor %}
                    </tbody>
                </table>
            {% else %}
                <p style="color: var(--text-muted); margin-top: 16px;">Список пуст. Добавьте первый сайт выше.</p>
            {% endif %}
        </div>
    </div>
</body>
</html>

==> ./utils.py <==
import ipaddress
import socket
import ssl
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

MAX_BODY_BYTES = 512_000
MAX_BODY_SECONDS = 10
ALLOWED_PORTS = {80, 443, 8080, 8443}


def is_safe_url(url):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        return False, "Некорректный адрес сайта."
    try:
        port = parsed.port
    except ValueError:
        return False, "Некорректный порт в адресе."
    if port is not None and port not in ALLOWED_PORTS:
        return False, "Разрешены только порты 80, 443, 8080, 8443."
    try:
        addr_info = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError):
        return False, "Домен не найден."
    valid_ips = []
    for family, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        # ::ffff:127.0.0.1 -> проверяем как обычный IPv4
        if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        is_cgnat = ip_obj.version == 4 and ip_obj in ipaddress.ip_network("100.64.0.0/10")
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or is_cgnat
        ):
            return False, "Запросы к локальной/приватной сети запрещены."
        valid_ips.append(ip_str)
    if not valid_ips:
        return False, "Не удалось определить IP-адрес."
    ipv4_ips = [ip for ip in valid_ips if ":" not in ip]
    chosen_ip = ipv4_ips[0] if ipv4_ips else valid_ips[0]
    return True, chosen_ip


@contextmanager
def _pinned_dns(hostname, ip):
    original = socket.getaddrinfo
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    def pinned(host, port, *args, **kwargs):
        if host == hostname:
            resolved_port = port or 0
            sockaddr = (ip, resolved_port, 0, 0) if family == socket.AF_INET6 else (ip, resolved_port)
            return [(family, socket.SOCK_STREAM, 6, "", sockaddr)]
        return original(host, port, *args, **kwargs)

    socket.getaddrinfo = pinned
    try:
        yield
    finally:
        socket.getaddrinfo = original


def _read_limited_body(response):
    """Качаем не больше MAX_BODY_BYTES и не дольше MAX_BODY_SECONDS."""
    chunks = []
    total = 0
    deadline = time.monotonic() + MAX_BODY_SECONDS
    try:
        for chunk in response.iter_content(chunk_size=16_384):
            chunks.append(chunk)
            total += len(chunk)
            if total >= MAX_BODY_BYTES or time.monotonic() >= deadline:
                break
    finally:
        response.close()
    response._content = b"".join(chunks)[:MAX_BODY_BYTES]
    response._content_consumed = True


def check_site_availability(url, checked_ip):
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    hostname = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        return None, "Некорректный порт в адресе."
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    netloc = hostname if port is None else f"{hostname}:{port}"
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) UptimeGuard/1.0",
        "Host": netloc,
    }
    with _pinned_dns(hostname, checked_ip):
        with requests.Session() as session:
            try:
                response = session.get(
                    f"https://{netloc}{path}{query}",
                    headers=headers,
                    timeout=(3, 5),
                    allow_redirects=False,
                    stream=True,
                )
                _read_limited_body(response)
                return response, None
            except requests.exceptions.SSLError as e:
                return None, f"SSL Error: {str(e)}"
            except requests.exceptions.RequestException:
                try:
                    response = session.get(
                        f"http://{netloc}{path}{query}",
                        headers=headers,
                        timeout=(3, 5),
                        allow_redirects=False,
                        stream=True,
                    )
                    _read_limited_body(response)
                    return response, None
                except Exception as e:
                    return None, str(e)


def check_ssl_expiry(checked_ip, hostname, port=443):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((checked_ip, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert["notAfter"]
                expiry_date = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry_date - datetime.now(timezone.utc)).days
                return days_left, None
    except ssl.SSLCertVerificationError as e:
        return None, f"Certificate invalid: {str(e)}"
    except Exception as e:
        return None, str(e)


def check_keyword_in_response(response, keyword):
    if not keyword:
        return True
    if response is None:
        return False
    content_type = response.headers.get("Content-Type", "").lower()
    binary_types = ("image/", "video/", "audio/", "application/pdf", "application/zip", "application/octet-stream")
    if any(t in content_type for t in binary_types):
        return False
    raw = response.content[:MAX_BODY_BYTES]
    encoding = response.encoding or "utf-8"
    try:
        text = raw.decode(encoding, errors="replace")
    except LookupError:
        text = raw.decode("utf-8", errors="replace")
    return keyword.strip().casefold() in text.casefold()

==> ./checker.py <==
import os
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import psycopg2
import requests

from utils import is_safe_url, check_site_availability, check_ssl_expiry, check_keyword_in_response

ALERT_REPEAT_SECONDS = 1800  # напоминание, пока сайт лежит — раз в 30 минут


def get_db_connection():
    return psycopg2.connect(
        dbname=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        host="psqldatabases",
        port="5432",
        connect_timeout=3,
    )


def send_alert(url, status_code, chat_id, custom_text=None):
    token = os.getenv("TG_BOT_TOKEN")
    if not token or not chat_id:
        return
    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    text = custom_text if custom_text else f"🚨 {url} is down! HTTP status: {status_code or 'No response'}"
    try:
        requests.post(api_url, json={"chat_id": chat_id, "text": text}, timeout=5)
    except Exception as e:
        safe_msg = str(e).replace(token, "***") if token else str(e)
        print(f"Telegram alert error: {safe_msg}")


def check_all():
    conn = None
    cursor = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, url, telegram_chat_id, expected_keyword, last_is_up, last_alert_at, ssl_alert_date "
            "FROM monitors WHERE is_active = TRUE;"
        )
        monitors = cursor.fetchall()
        for monitor_id, url, chat_id, expected_keyword, prev_up, last_alert_at, ssl_alert_date in monitors:
            try:
                is_safe, result_data = is_safe_url(url)
                if not is_safe:
                    print(f"[BLOCKED] {url} - {result_data}")
                    continue
                checked_ip = result_data

                response, error_msg = check_site_availability(url, checked_ip)
                status_code = response.status_code if response is not None else None
                is_up = False
                failure_text = None

                if response is None:
                    failure_text = f"🚨 {url} недоступен: {error_msg}"
                elif status_code >= 400:
                    failure_text = f"🚨 {url} вернул HTTP {status_code}"
                elif (
                    expected_keyword
                    and 200 <= status_code < 300
                    and not check_keyword_in_response(response, expected_keyword)
                ):
                    failure_text = (
                        f"⚠️ {url} доступен ({status_code}), но ключевое слово '{expected_keyword}' не найдено!"
                    )
                else:
                    is_up = True

                now = datetime.now(timezone.utc)
                alert_sent = False

                if not is_up:
                    if prev_up is not False or last_alert_at is None:
                        need_alert = True
                    else:
                        need_alert = (now - last_alert_at).total_seconds() >= ALERT_REPEAT_SECONDS
                    if need_alert:
                        send_alert(url, status_code, chat_id, custom_text=failure_text)
                        alert_sent = True
                    print(f"[DOWN] {url} (Status: {status_code}, alert_sent={alert_sent})")
                else:
                    if prev_up is False:
                        send_alert(
                            url, status_code, chat_id, custom_text=f"✅ {url} снова работает (HTTP {status_code})."
                        )
                    print(f"[OK] {url} (Status: {status_code})")

                cursor.execute(
                    "INSERT INTO checks (url, status_code, is_up) VALUES (%s, %s, %s);",
                    (url, status_code, is_up),
                )
                cursor.execute(
                    "UPDATE monitors SET last_check = NOW(), last_is_up = %s, "
                    "last_alert_at = CASE WHEN %s THEN NOW() ELSE last_alert_at END "
                    "WHERE id = %s;",
                    (is_up, alert_sent, monitor_id),
                )
                conn.commit()

                parsed_url = urlparse(url)
                if parsed_url.scheme == "https":
                    hostname = parsed_url.hostname
                    port = parsed_url.port or 443
                    days_left, ssl_error = check_ssl_expiry(checked_ip, hostname, port)
                    if days_left is not None:
                        print(f"[SSL] {url} expires in {days_left} days")
                        cursor.execute(
                            "UPDATE monitors SET ssl_days_left = %s WHERE id = %s;",
                            (days_left, monitor_id),
                        )
                        conn.commit()
                        if days_left <= 10 and ssl_alert_date != now.date():
                            send_alert(
                                url,
                                200,
                                chat_id,
                                custom_text=f"⚠️ SSL-сертификат {url} истекает через {days_left} дн.!",
                            )
                            cursor.execute(
                                "UPDATE monitors SET ssl_alert_date = %s WHERE id = %s;",
                                (now.date(), monitor_id),
                            )
                            conn.commit()
                    elif ssl_error:
                        print(f"[SSL ERROR] {url}: {ssl_error}")
            except Exception as e:
                print(f"[FATAL ERROR] Skipping monitor {url}: {e}")
                if conn:
                    conn.rollback()
                continue
    except Exception as e:
        print(f"Worker DB error: {e}")
        if conn:
            conn.rollback()
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


if __name__ == "__main__":
    print("Background checker started...")
    while True:
        started = time.monotonic()
        check_all()
        elapsed = time.monotonic() - started
        time.sleep(max(5, 60 - elapsed))

==> ./Dockerfile <==
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
COPY checker.py .
COPY utils.py .
COPY templates ./templates
EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "app:app"]

==> ./README.md <==
# mylab: Веб-сервис с автоматизацией и мониторингом

Проект представляет собой личную лабораторию (homelab) для отработки практик Infrastructure as Code, контейнеризации и мониторинга. Включает в себя развертывание веб-приложения, настройку пайплайна CI/CD, системы мониторинга с алертингом и автоматического резервного копирования.

## Архитектура проекта

Вся инфраструктура запускается с помощью Docker Compose:
- Web-приложение: Python (Flask) + Gunicorn
- Веб-сервер: Nginx (выступает в роли reverse proxy)
- База данных: PostgreSQL (используется Volume для сохранения данных)
- Мониторинг: Prometheus, Node Exporter, Nginx Exporter
- Визуализация: Grafana
- Оповещения: Alertmanager (интеграция с Telegram)

## Реализованный функционал

- [x] Контейнеризация: Все компоненты изолированы в Docker.
- [x] CI/CD: Настроен GitHub Actions (сборка Docker-образа и пуш в GitHub Container Registry).
- [x] Мониторинг: Сбор метрик с хоста и Nginx, построение дашбордов в Grafana, отправка алертов в Telegram.
- [x] Резервное копирование: Автоматический дамп базы данных (pg_dump) по расписанию (Cron) с очисткой старых архивов.
- [x] Безопасность: Защита SSH от брутфорса с помощью fail2ban.

## Стек технологий

- ОС: Debian 12 (VirtualBox)
- Контейнеризация: Docker, Docker Compose
- CI/CD: GitHub Actions
- Веб: Nginx, Python (Flask, Gunicorn)
- Базы данных: PostgreSQL
- Мониторинг: Prometheus, Grafana, Alertmanager
- Скрипты: Bash, Python

## Запуск проекта

1. Клонировать репозиторий:
   git clone https://github.com/viMdi/flask_hlab.git
2. Создать файл .env на основе .env.example и указать свои значения (секреты не хранятся в репозитории).
3. Запустить инфраструктуру:
   docker compose up -d --build
4. Проверить статус контейнеров:
   docker compose ps

## Проверка работы

- Главная страница: GET http://localhost/
- Проверка связи с базой данных: GET http://localhost/db-test
