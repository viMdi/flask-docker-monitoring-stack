import re
import secrets
from urllib.parse import urlparse

import psycopg2
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_user, logout_user
from werkzeug.security import check_password_hash, generate_password_hash

from legal import TERMS_VERSION
from models import User, db_session

auth_bp = Blueprint("auth", __name__)

EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}")


def _username_from_email(cur, email):
    local = email.split("@", 1)[0].lower()
    base = re.sub(r"[^a-z0-9_]", "", local)[:24]
    if len(base) < 3:
        base = (base + "user")[:24]
    candidate = base
    for n in range(2, 200):
        cur.execute("SELECT 1 FROM users WHERE lower(username) = %s;", (candidate,))
        if cur.fetchone() is None:
            return candidate
        candidate = f"{base[:20]}{n}"
    return f"{base[:16]}{secrets.token_hex(4)}"


def if_safe_next(target):
    if not target:
        return False
    if "\\" in target or any(ord(c) < 32 for c in target):
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/") and not target.startswith("//")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")
        if request.form.get("terms_accepted") != "1":
            flash("Нужно принять оферту и политику обработки персональных данных.", "error")
            return render_template("register.html")
        if not (6 <= len(password) <= 128):
            flash("Пароль должен быть от 6 до 128 символов.", "error")
            return render_template("register.html")
        if not (any(char.isalpha() for char in password) and any(char.isdigit() for char in password)):
            flash("Пароль должен содержать хотя бы одну букву и одну цифру.", "error")
            return render_template("register.html")
        is_email = "@" in identity
        if is_email:
            email = identity.lower()
            if len(email) > 254 or not EMAIL_RE.fullmatch(email):
                flash("Похоже, в адресе опечатка. Проверьте написание.", "error")
                return render_template("register.html")
        else:
            email = None
            if not (3 <= len(identity) <= 32):
                flash("Логин должен быть от 3 до 32 символов.", "error")
                return render_template("register.html")
        password_hash = generate_password_hash(password)
        try:
            with db_session() as conn, conn.cursor() as cur:
                username = _username_from_email(cur, email) if is_email else identity
                if is_email:
                    cur.execute(
                        "INSERT INTO users (username, password_hash, email, email_consent_at, "
                        "terms_accepted_at, terms_version) VALUES (%s, %s, %s, NOW(), NOW(), %s);",
                        (username, password_hash, email, TERMS_VERSION),
                    )
                else:
                    cur.execute(
                        "INSERT INTO users (username, password_hash, terms_accepted_at, terms_version) "
                        "VALUES (%s, %s, NOW(), %s);",
                        (username, password_hash, TERMS_VERSION),
                    )
        except psycopg2.errors.UniqueViolation as e:
            constraint = getattr(e.diag, "constraint_name", "") or ""
            if constraint == "uq_users_email_lower":
                flash("Этот email уже привязан к другому аккаунту.", "error")
            else:
                flash("Такой логин уже занят.", "error")
            return render_template("register.html")
        except Exception as e:
            print(f"DB register error: {e}")
            flash("Ошибка базы данных. Попробуйте позже.", "error")
            return render_template("register.html")
        if is_email:
            flash("Регистрация успешна! Войдите и подтвердите адрес в личном кабинете.", "success")
        else:
            flash("Регистрация успешна! Теперь войдите.", "success")
        return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")
        next_page = request.args.get("next") or request.form.get("next")
        try:
            with db_session() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT id, username, password_hash, plan FROM users "
                        "WHERE lower(username) = lower(%s) OR lower(email) = lower(%s);",
                        (identity, identity),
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
            return redirect(url_for("dashboard.index"))
        flash("Неверный логин или пароль", "error")
        return render_template("login.html")
    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    logout_user()
    session.clear()
    flash("Вы вышли из системы.", "success")
    return redirect(url_for("auth.login"))
