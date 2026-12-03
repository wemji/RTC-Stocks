"""
Inventory Management System
Flask + SQLite backend, Bootstrap 5 frontend.

Run with:  python app.py
Default login:  admin / admin123  (Admin)
                staff / staff123  (Staff)
"""
import os
import io
import re
import time
import secrets
import sqlite3
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from functools import wraps

import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from flask import (Flask, render_template, request, redirect, url_for,
                    session, flash, g, jsonify, send_file)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "inventory.db")

# The server this runs on may have its system clock set to UTC (common on
# cloud hosts) even though the office is in the Philippines (UTC+8, no DST).
# Every timestamp in the app -- logins, requests, voids, slips -- goes
# through these two helpers instead of datetime.now()/date.today(), so they
# always reflect the office's actual wall-clock time regardless of what
# timezone the host itself is set to. They return plain naive values on
# purpose, so stored strings and existing comparisons/filters elsewhere are
# unaffected -- only the moment in time they represent changes.
PH_OFFSET = timedelta(hours=8)


def _now_ph():
    # Shift to PH wall-clock time, then drop the tzinfo entirely so the
    # result is a plain naive datetime -- same shape as the old
    # datetime.now() calls, just the correct hour.
    return (datetime.now(timezone.utc) + PH_OFFSET).replace(tzinfo=None)


def _today_ph():
    return _now_ph().date()

# Office staff roster, offered as suggestions on the Stock Out "Requisitioner"
# field. It's a plain list rather than a database table, so to add, remove or
# rename someone, just edit this list and restart the app.
EMPLOYEES = [
    "Milkha Papio", "Jayson Mendoza", "Hazel Castillo", "Christian Alvarez",
    "Rona Geron", "Reniel Javillo", "Roxanne Virtucio", "Edann Delos Reyes",
    "Lina Antonio", "Vera Escalona", "Elvin Celeste", "Susan Faltado",
    "Clarissa Espeleta", "Jovert Cabaces", "Eunice Macaraig", "William Sanchez",
    "Benjamin Dela Rosa", "Jeffrey Maputi", "Maiko Gil Hiwatig", "Jujit Antenor",
    "Christine Magboo",
]

# Division / Office / Designation per employee, for the RIS Register export.
# Reconstructed from the office's old RIS_2026.xlsx (the most recent entry found
# for each name). Three staff had no usable record in that file (every row for
# them was a failed lookup there too) -- fill these in once and they'll stick:
#   Elvin Celeste, Eunice Macaraig, Christine Magboo
EMPLOYEE_INFO = {
    "Milkha Papio":       {"division": "Admin",    "office": "Admin",       "designation": "ADAS III"},
    "Jayson Mendoza":     {"division": "Training",  "office": "Welding",     "designation": "Trainer - Welding"},
    "Hazel Castillo":     {"division": "Admin",    "office": "Admin",       "designation": "Admin Staff"},
    "Christian Alvarez":  {"division": "Training",  "office": "Training",    "designation": "TESD II"},
    "Rona Geron":         {"division": "Admin",    "office": "Admin",       "designation": "IT-Officer"},
    "Reniel Javillo":     {"division": "Training",  "office": "EPAS",        "designation": "TESD II"},
    "Roxanne Virtucio":   {"division": "Admin",    "office": "Finance",     "designation": "Admin Officer IV"},
    "Edann Delos Reyes":  {"division": "Admin",    "office": "Assessment",  "designation": "Assessment Process"},
    "Lina Antonio":       {"division": "Training",  "office": "Training",    "designation": "Sr. TESD Specialist"},
    "Vera Escalona":      {"division": "Admin",    "office": "Registrar",   "designation": "UTPRAS"},
    "Elvin Celeste":      {"division": "",          "office": "",            "designation": ""},
    "Susan Faltado":      {"division": "Admin",    "office": "Admin",       "designation": "Admin Officer V"},
    "Clarissa Espeleta":  {"division": "COA",       "office": "COA",         "designation": "COA Staff"},
    "Jovert Cabaces":     {"division": "Training",  "office": "Automotive",  "designation": "Supvg TESD Specialist"},
    "Eunice Macaraig":    {"division": "",          "office": "",            "designation": ""},
    "William Sanchez":    {"division": "Training",  "office": "Welding",     "designation": "Trainer"},
    "Benjamin Dela Rosa": {"division": "Admin",    "office": "Assessment",  "designation": "Sr. TESD Specialist"},
    "Jeffrey Maputi":     {"division": "Admin",    "office": "Admin",       "designation": "Maintenance"},
    "Maiko Gil Hiwatig":  {"division": "Training",  "office": "OAP",         "designation": "TESD Specialist II"},
    "Jujit Antenor":      {"division": "Admin",    "office": "EIM",         "designation": "TESD Specialist II"},
    "Christine Magboo":   {"division": "",          "office": "",            "designation": ""},
}

SCHEMA_PATH = os.path.join(BASE_DIR, "schema.sql")
SECRET_KEY_PATH = os.path.join(BASE_DIR, "secret_key.txt")


def _get_or_create_secret_key():
    """Use a real, unpredictable secret key instead of a hardcoded string.
    Prefers an env var (SECRET_KEY) if set; otherwise generates one once and
    persists it to a local file so login sessions survive app restarts."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    if os.path.exists(SECRET_KEY_PATH):
        with open(SECRET_KEY_PATH) as f:
            existing = f.read().strip()
            if existing:
                return existing
    new_key = secrets.token_hex(32)
    with open(SECRET_KEY_PATH, "w") as f:
        f.write(new_key)
    return new_key


app = Flask(__name__)
app.secret_key = _get_or_create_secret_key()

# Harden session cookies. Set FLASK_ENV=development in your environment if
# you need to test over plain http (e.g. localhost without https).
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("FLASK_ENV") != "development",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

# --------------------------------------------------------------------------
# Login attempt limiting (in-memory; resets on app restart, which is fine
# for a small single-process app like this one)
# --------------------------------------------------------------------------
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 15 * 60
_login_attempts = defaultdict(list)


def _login_attempt_key():
    username = request.form.get("username", "").strip().lower()
    return f"{request.remote_addr}:{username}"


def _is_login_locked_out(key):
    now = time.time()
    recent = [t for t in _login_attempts[key] if now - t < LOGIN_LOCKOUT_SECONDS]
    _login_attempts[key] = recent
    return len(recent) >= MAX_LOGIN_ATTEMPTS


def _record_failed_login(key):
    _login_attempts[key].append(time.time())


def _clear_login_attempts(key):
    _login_attempts.pop(key, None)


# --------------------------------------------------------------------------
# CSRF protection (lightweight, no extra dependency)
# --------------------------------------------------------------------------
def _get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]


@app.context_processor
def inject_csrf_token():
    return dict(csrf_token=_get_csrf_token)


@app.before_request
def _csrf_protect():
    if request.method == "POST":
        token = session.get("_csrf_token")
        form_token = request.form.get("_csrf_token")
        if not token or not form_token or not secrets.compare_digest(token, form_token):
            flash("Your session expired or the form was out of date. Please try again.", "danger")
            return redirect(request.referrer or url_for("dashboard"))


# --------------------------------------------------------------------------
# Database helpers
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        # Journal mode is deliberately left at SQLite's default (DELETE).
        # WAL needs shared memory and does not work reliably on network
        # filesystems such as PythonAnywhere's, so it is NOT enabled here.
        # busy_timeout makes a write that arrives at the exact same instant
        # as another one wait and retry, instead of immediately failing with
        # "database is locked".
        g.db.execute("PRAGMA busy_timeout = 10000")
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def log_activity(db, action, description):
    """Record one entry in the activity log. action is a short machine tag
    (e.g. 'product_add'); description is the human-readable detail shown on
    the Activity Log page.

    This commits the connection, which also commits any change the caller made
    just before it. Callers therefore do NOT need their own db.commit() right
    before this call: the change and its log entry are saved together in one
    commit (one disk sync instead of two, and they succeed or fail as a unit)."""
    db.execute(
        "INSERT INTO activity_log (user_id, username, action, description, created_at) VALUES (?, ?, ?, ?, ?)",
        (
            session.get("user_id"),
            session.get("username", "system"),
            action,
            description,
            _now_ph().isoformat(timespec="seconds"),
        ),
    )
    db.commit()


def init_db():
    first_time = not os.path.exists(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout = 10000")
    with open(SCHEMA_PATH) as f:
        db.executescript(f.read())
    if first_time:
        db.execute(
            "INSERT INTO users (username, password, role, must_change_password) VALUES (?, ?, ?, 1)",
            ("admin", generate_password_hash("admin123"), "Admin"),
        )
        db.execute(
            "INSERT INTO users (username, password, role, must_change_password) VALUES (?, ?, ?, 1)",
            ("staff", generate_password_hash("staff123"), "Staff"),
        )
        for c in ["Electronics", "Food", "Office Supplies", "Clothing", "Others"]:
            db.execute("INSERT INTO categories (category_name) VALUES (?)", (c,))
        db.commit()

    # Migration: older databases won't have request_id yet (added to support
    # multi-item stock-out requests). Add it and backfill existing rows so
    # every stock_out row still has a valid request_id going forward.
    columns = [row[1] for row in db.execute("PRAGMA table_info(stock_out)").fetchall()]
    if "request_id" not in columns:
        db.execute("ALTER TABLE stock_out ADD COLUMN request_id INTEGER")
        db.execute("UPDATE stock_out SET request_id = stockout_id WHERE request_id IS NULL")
        db.commit()

    # Same migration, for stock_in (multi-item stock-in batches).
    columns = [row[1] for row in db.execute("PRAGMA table_info(stock_in)").fetchall()]
    if "request_id" not in columns:
        db.execute("ALTER TABLE stock_in ADD COLUMN request_id INTEGER")
        db.execute("UPDATE stock_in SET request_id = stockin_id WHERE request_id IS NULL")
        db.commit()

    # Migration: older databases won't have must_change_password yet. Add it,
    # then flag any account still sitting on the known default password so
    # they're prompted to change it on next login.
    user_columns = [row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()]
    if "must_change_password" not in user_columns:
        db.execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0")
        db.commit()
        default_passwords = {"admin": "admin123", "staff": "staff123"}
        for row in db.execute("SELECT user_id, username, password FROM users").fetchall():
            default_pw = default_passwords.get(row["username"])
            if default_pw and check_password_hash(row["password"], default_pw):
                db.execute(
                    "UPDATE users SET must_change_password = 1 WHERE user_id = ?",
                    (row["user_id"],),
                )
    # Migration: void/correct support. Entries are never deleted; a voided
    # entry keeps its row (for the audit trail) but is flagged and excluded
    # from balances, reports and printed slips.
    for table in ("stock_in", "stock_out"):
        cols = [row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()]
        if "voided" not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN voided INTEGER NOT NULL DEFAULT 0")
            db.execute(f"ALTER TABLE {table} ADD COLUMN void_reason TEXT")
            db.execute(f"ALTER TABLE {table} ADD COLUMN voided_at TEXT")
            db.execute(f"ALTER TABLE {table} ADD COLUMN voided_by INTEGER")
            db.commit()

    # Migration: user management. Accounts are never deleted (stock movements
    # and the activity log point at them); they are deactivated instead.
    user_columns = [row[1] for row in db.execute("PRAGMA table_info(users)").fetchall()]
    if "is_active" not in user_columns:
        db.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
        db.commit()

    # Migration: older databases won't have a unit-of-measurement column
    # (added to support Stock Card exports).
    product_columns = [row[1] for row in db.execute("PRAGMA table_info(products)").fetchall()]
    if "unit" not in product_columns:
        db.execute("ALTER TABLE products ADD COLUMN unit VARCHAR(30)")
        db.commit()

    # Migration: notifications gained addressing + wording columns (needed for
    # approval replies). Older copies of the table are topped up in place.
    notif_cols = [row[1] for row in db.execute("PRAGMA table_info(notifications)").fetchall()]
    for col, ddl in (("recipient_user_id", "INTEGER"), ("stock_request_id", "INTEGER"),
                     ("title", "TEXT"), ("link_label", "TEXT")):
        if col not in notif_cols:
            db.execute(f"ALTER TABLE notifications ADD COLUMN {col} {ddl}")
    db.commit()

    # Migration: receipt confirmation. Approval already issues the items (the
    # Stock Out row exists and quantity is deducted) -- this just lets the
    # requester say "I actually got it", as a separate, later step.
    req_cols = [row[1] for row in db.execute("PRAGMA table_info(stock_requests)").fetchall()]
    if "received_at" not in req_cols:
        db.execute("ALTER TABLE stock_requests ADD COLUMN received_at TEXT")
        db.commit()

    # Migration: store who recorded / voided a Stock In or Stock Out as text,
    # not just a user_id. Without this, deleting an account (rather than
    # deactivating it) blanks out "Recorded By" on every transaction that
    # account ever made, because the display depended on a live lookup.
    # Backfills from the current username for existing rows, so history
    # already in the database is covered too, not just new entries.
    for table in ("stock_in", "stock_out"):
        cols = [row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()]
        if "recorded_by_name" not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN recorded_by_name VARCHAR(50)")
            db.execute(
                f"UPDATE {table} SET recorded_by_name = "
                f"(SELECT username FROM users WHERE users.user_id = {table}.user_id) "
                f"WHERE recorded_by_name IS NULL AND user_id IS NOT NULL"
            )
            db.commit()
        if "voided_by_name" not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN voided_by_name VARCHAR(50)")
            db.execute(
                f"UPDATE {table} SET voided_by_name = "
                f"(SELECT username FROM users WHERE users.user_id = {table}.voided_by) "
                f"WHERE voided_by_name IS NULL AND voided_by IS NOT NULL"
            )
            db.commit()
    ph_cols = [row[1] for row in db.execute("PRAGMA table_info(price_history)").fetchall()]
    if "recorded_by_name" not in ph_cols:
        db.execute("ALTER TABLE price_history ADD COLUMN recorded_by_name VARCHAR(50)")
        db.execute(
            "UPDATE price_history SET recorded_by_name = "
            "(SELECT username FROM users WHERE users.user_id = price_history.user_id) "
            "WHERE recorded_by_name IS NULL AND user_id IS NOT NULL"
        )
        db.commit()

    # Migration: a lightweight in-between status Staff/Admin can set on an
    # approved request before the requester confirms receipt (e.g. "On the
    # Way" while someone walks it over). Purely informational -- it has no
    # effect on stock or on the Approved/Received status itself.
    if "fulfillment_status" not in req_cols:
        db.execute("ALTER TABLE stock_requests ADD COLUMN fulfillment_status TEXT")
        db.commit()

    # Migration: the 'User' role (stock-out only). SQLite can't alter a CHECK
    # constraint in place, so an older database's users table is rebuilt with
    # the new rule. Foreign keys stay OFF during the swap so nothing that
    # points at a user (stock movements, the activity log) is cascaded away.
    users_sql = db.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
    ).fetchone()[0]
    if "'User'" not in users_sql:
        db.commit()
        db.execute("PRAGMA foreign_keys = OFF")
        db.executescript(
            """
            BEGIN;
            CREATE TABLE users_new (
                user_id             INTEGER PRIMARY KEY AUTOINCREMENT,
                username            VARCHAR(50) UNIQUE NOT NULL,
                password            VARCHAR(255) NOT NULL,
                role                VARCHAR(20) NOT NULL CHECK(role IN ('Admin','Staff','User')),
                must_change_password INTEGER NOT NULL DEFAULT 0,
                is_active           INTEGER NOT NULL DEFAULT 1
            );
            INSERT INTO users_new (user_id, username, password, role, must_change_password, is_active)
                SELECT user_id, username, password, role, must_change_password, is_active FROM users;
            DROP TABLE users;
            ALTER TABLE users_new RENAME TO users;
            COMMIT;
            """
        )

    # Indexes: speed up the history, report, search and notification pages as
    # the tables grow. IF NOT EXISTS makes this safe to run on every start.
    db.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_products_category   ON products(category_id);
        CREATE INDEX IF NOT EXISTS idx_products_supplier   ON products(supplier_id);
        CREATE INDEX IF NOT EXISTS idx_products_barcode    ON products(barcode);
        CREATE INDEX IF NOT EXISTS idx_products_name       ON products(product_name);
        CREATE INDEX IF NOT EXISTS idx_stock_in_product    ON stock_in(product_id);
        CREATE INDEX IF NOT EXISTS idx_stock_in_date       ON stock_in(date_received);
        CREATE INDEX IF NOT EXISTS idx_stock_in_request    ON stock_in(request_id);
        CREATE INDEX IF NOT EXISTS idx_stock_out_product   ON stock_out(product_id);
        CREATE INDEX IF NOT EXISTS idx_stock_out_date      ON stock_out(date_out);
        CREATE INDEX IF NOT EXISTS idx_stock_out_request   ON stock_out(request_id);
        CREATE INDEX IF NOT EXISTS idx_price_hist_product  ON price_history(product_id);
        CREATE INDEX IF NOT EXISTS idx_activity_created    ON activity_log(created_at);
        CREATE INDEX IF NOT EXISTS idx_req_status          ON stock_requests(status);
        CREATE INDEX IF NOT EXISTS idx_req_requester       ON stock_requests(requester_id);
        CREATE INDEX IF NOT EXISTS idx_req_items_request   ON stock_request_items(request_id);
        CREATE INDEX IF NOT EXISTS idx_notif_recipient     ON notifications(recipient_user_id);
        CREATE INDEX IF NOT EXISTS idx_notif_reads_user    ON notification_reads(user_id);
        """
    )

    db.close()


# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------
EXEMPT_FROM_PASSWORD_CHECK = {"change_password", "logout"}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("must_change_password") and view.__name__ not in EXEMPT_FROM_PASSWORD_CHECK:
            flash("Please set a new password before continuing.", "warning")
            return redirect(url_for("change_password"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("must_change_password") and view.__name__ not in EXEMPT_FROM_PASSWORD_CHECK:
            flash("Please set a new password before continuing.", "warning")
            return redirect(url_for("change_password"))
        if session.get("role") != "Admin":
            flash("This action requires Administrator access.", "danger")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


@app.before_request
def _sync_session_with_db():
    """Re-check the logged-in account on every request so that deactivating a
    user, changing their role, or resetting their password takes effect right
    away instead of waiting for their session cookie to expire."""
    if "user_id" not in session or request.endpoint in ("static", "logout"):
        return
    row = get_db().execute(
        "SELECT username, role, must_change_password, is_active FROM users WHERE user_id = ?",
        (session["user_id"],),
    ).fetchone()
    if row is None or not row["is_active"]:
        session.clear()
        flash("Your account is no longer active. Please contact an administrator.", "danger")
        return redirect(url_for("login"))
    session["username"] = row["username"]
    session["role"] = row["role"]
    session["must_change_password"] = bool(row["must_change_password"])


def staff_required(view):
    """Admin or Staff only. A 'User' account (stock-out only) is turned away."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("must_change_password") and view.__name__ not in EXEMPT_FROM_PASSWORD_CHECK:
            flash("Please set a new password before continuing.", "warning")
            return redirect(url_for("change_password"))
        if session.get("role") not in ("Admin", "Staff"):
            flash("You don't have access to that page.", "danger")
            return redirect(url_for("stock_out"))
        return view(*args, **kwargs)
    return wrapped


# The 'User' role may only request stock. Everything not listed here is
# refused for them, so a new page added later is closed to Users by default.
USER_ROLE_ALLOWED_ENDPOINTS = {"stock_out", "change_password", "logout", "login", "static",
                               "notifications_poll", "notifications_mark_read",
                               "stock_out_ris",  # own approved requests only; checked in the view
                               "confirm_receipt"}  # own requests only; ownership checked in the view


@app.before_request
def _restrict_user_role():
    if session.get("role") != "User" or request.endpoint in USER_ROLE_ALLOWED_ENDPOINTS:
        return
    if request.endpoint in ("dashboard", "index"):
        return redirect(url_for("stock_out"))  # their home page, no scolding needed
    flash("You don't have access to that page. Your account can only record Stock Out.", "danger")
    return redirect(url_for("stock_out"))


@app.context_processor
def inject_user():
    return dict(current_user={"username": session.get("username"),
                               "role": session.get("role")})


# --------------------------------------------------------------------------
# Auth routes
# --------------------------------------------------------------------------
@app.route("/", methods=["GET"])
def index():
    return redirect(url_for("dashboard") if "user_id" in session else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        attempt_key = _login_attempt_key()

        if _is_login_locked_out(attempt_key):
            flash("Too many failed login attempts. Please wait 15 minutes and try again.", "danger")
            return render_template("login.html")

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password"], password) and not user["is_active"]:
            log_activity(db, "login_blocked", f'Deactivated account "{user["username"]}" tried to log in')
            flash("This account has been deactivated. Please contact an administrator.", "danger")
            return render_template("login.html")

        if user and check_password_hash(user["password"], password):
            _clear_login_attempts(attempt_key)
            session.clear()
            session.permanent = True
            session["user_id"] = user["user_id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["must_change_password"] = bool(user["must_change_password"])
            log_activity(db, "login", f'{user["username"]} logged in')
            flash(f"Welcome back, {user['username']}!", "success")
            if session["must_change_password"]:
                flash("You're using a default password. Please set a new one now.", "warning")
                return redirect(url_for("change_password"))
            return redirect(url_for("dashboard"))

        _record_failed_login(attempt_key)
        log_activity(db, "login_failed", f'Failed login attempt for username "{username}"')
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    if "username" in session:
        log_activity(get_db(), "logout", f'{session["username"]} logged out')
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/account/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    db = get_db()
    if request.method == "POST":
        current_pw = request.form.get("current_password", "")
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")
        user = db.execute("SELECT * FROM users WHERE user_id = ?", (session["user_id"],)).fetchone()

        if not user or not check_password_hash(user["password"], current_pw):
            flash("Current password is incorrect.", "danger")
        elif len(new_pw) < 8:
            flash("New password must be at least 8 characters.", "danger")
        elif new_pw != confirm_pw:
            flash("New password and confirmation don't match.", "danger")
        elif check_password_hash(user["password"], new_pw):
            flash("New password must be different from your current password.", "warning")
        else:
            db.execute(
                "UPDATE users SET password = ?, must_change_password = 0 WHERE user_id = ?",
                (generate_password_hash(new_pw), session["user_id"]),
            )
            log_activity(db, "password_change", f'{session["username"]} changed their password')
            session["must_change_password"] = False
            flash("Password updated successfully.", "success")
            return redirect(url_for("dashboard"))

    return render_template("change_password.html")


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    total_products = db.execute("SELECT COUNT(*) c FROM products").fetchone()["c"]
    total_categories = db.execute("SELECT COUNT(*) c FROM categories").fetchone()["c"]
    total_suppliers = db.execute("SELECT COUNT(*) c FROM suppliers").fetchone()["c"]
    low_stock = db.execute(
        "SELECT COUNT(*) c FROM products WHERE quantity > 0 AND quantity <= reorder_level"
    ).fetchone()["c"]
    out_of_stock = db.execute("SELECT COUNT(*) c FROM products WHERE quantity <= 0").fetchone()["c"]
    inventory_value = db.execute(
        "SELECT COALESCE(SUM(price * quantity), 0) v FROM products"
    ).fetchone()["v"]

    recent = db.execute(
        """
        SELECT 'in' AS type, si.quantity, p.product_name, si.date_received AS tdate
        FROM stock_in si JOIN products p ON p.product_id = si.product_id
        WHERE si.voided = 0
        UNION ALL
        SELECT 'out' AS type, so.quantity, p.product_name, so.date_out AS tdate
        FROM stock_out so JOIN products p ON p.product_id = so.product_id
        WHERE so.voided = 0
        ORDER BY tdate DESC
        LIMIT 8
        """
    ).fetchall()

    low_stock_items = db.execute(
        "SELECT product_name, quantity, reorder_level FROM products "
        "WHERE quantity <= reorder_level ORDER BY quantity ASC LIMIT 6"
    ).fetchall()

    all_stocks = db.execute(
        """SELECT p.*, c.category_name, s.supplier_name
           FROM products p
           LEFT JOIN categories c ON c.category_id = p.category_id
           LEFT JOIN suppliers s ON s.supplier_id = p.supplier_id
           ORDER BY p.product_name"""
    ).fetchall()

    return render_template(
        "dashboard.html",
        total_products=total_products,
        total_categories=total_categories,
        total_suppliers=total_suppliers,
        low_stock=low_stock,
        out_of_stock=out_of_stock,
        inventory_value=inventory_value,
        recent=recent,
        low_stock_items=low_stock_items,
        all_stocks=all_stocks,
    )


# --------------------------------------------------------------------------
# Category Management
# --------------------------------------------------------------------------
@app.route("/categories", methods=["GET", "POST"])
@login_required
def categories():
    db = get_db()
    if request.method == "POST":
        name = request.form["category_name"].strip()
        if name:
            try:
                db.execute("INSERT INTO categories (category_name) VALUES (?)", (name,))
                log_activity(db, "category_add", f'Added category "{name}"')
                flash("Category added.", "success")
            except sqlite3.IntegrityError:
                flash("That category already exists.", "warning")
        return redirect(url_for("categories"))

    rows = db.execute(
        """SELECT c.*, COUNT(p.product_id) product_count
           FROM categories c LEFT JOIN products p ON p.category_id = c.category_id
           GROUP BY c.category_id ORDER BY c.category_name"""
    ).fetchall()
    return render_template("categories.html", categories=rows)


@app.route("/categories/edit/<int:category_id>", methods=["POST"])
@login_required
def edit_category(category_id):
    name = request.form["category_name"].strip()
    db = get_db()
    db.execute("UPDATE categories SET category_name = ? WHERE category_id = ?", (name, category_id))
    log_activity(db, "category_edit", f'Renamed category #{category_id} to "{name}"')
    flash("Category updated.", "success")
    return redirect(url_for("categories"))


@app.route("/categories/delete/<int:category_id>", methods=["POST"])
@admin_required
def delete_category(category_id):
    db = get_db()
    row = db.execute("SELECT category_name FROM categories WHERE category_id = ?", (category_id,)).fetchone()
    db.execute("DELETE FROM categories WHERE category_id = ?", (category_id,))
    log_activity(db, "category_delete", f'Deleted category "{row["category_name"] if row else category_id}"')
    flash("Category deleted.", "info")
    return redirect(url_for("categories"))


# --------------------------------------------------------------------------
# Supplier Management
# --------------------------------------------------------------------------
@app.route("/suppliers", methods=["GET", "POST"])
@login_required
def suppliers():
    db = get_db()
    if request.method == "POST":
        db.execute(
            "INSERT INTO suppliers (supplier_name, phone, email, address) VALUES (?, ?, ?, ?)",
            (request.form["supplier_name"].strip(), request.form.get("phone", "").strip(),
             request.form.get("email", "").strip(), request.form.get("address", "").strip()),
        )
        log_activity(db, "supplier_add", f'Added supplier "{request.form["supplier_name"].strip()}"')
        flash("Supplier added.", "success")
        return redirect(url_for("suppliers"))

    rows = db.execute("SELECT * FROM suppliers ORDER BY supplier_name").fetchall()
    return render_template("suppliers.html", suppliers=rows)


@app.route("/suppliers/edit/<int:supplier_id>", methods=["POST"])
@login_required
def edit_supplier(supplier_id):
    db = get_db()
    db.execute(
        "UPDATE suppliers SET supplier_name=?, phone=?, email=?, address=? WHERE supplier_id=?",
        (request.form["supplier_name"].strip(), request.form.get("phone", "").strip(),
         request.form.get("email", "").strip(), request.form.get("address", "").strip(), supplier_id),
    )
    log_activity(db, "supplier_edit", f'Updated supplier "{request.form["supplier_name"].strip()}"')
    flash("Supplier updated.", "success")
    return redirect(url_for("suppliers"))


@app.route("/suppliers/delete/<int:supplier_id>", methods=["POST"])
@admin_required
def delete_supplier(supplier_id):
    db = get_db()
    row = db.execute("SELECT supplier_name FROM suppliers WHERE supplier_id = ?", (supplier_id,)).fetchone()
    db.execute("DELETE FROM suppliers WHERE supplier_id = ?", (supplier_id,))
    log_activity(db, "supplier_delete", f'Deleted supplier "{row["supplier_name"] if row else supplier_id}"')
    flash("Supplier deleted.", "info")
    return redirect(url_for("suppliers"))


# --------------------------------------------------------------------------
# Product Management
# --------------------------------------------------------------------------
@app.route("/products", methods=["GET"])
@login_required
def products():
    db = get_db()
    q = request.args.get("q", "").strip()
    base_select = """
        SELECT p.*, c.category_name, s.supplier_name,
               (SELECT old_price FROM price_history ph
                WHERE ph.product_id = p.product_id
                ORDER BY ph.changed_date DESC, ph.history_id DESC LIMIT 1) AS previous_price
        FROM products p
        LEFT JOIN categories c ON c.category_id = p.category_id
        LEFT JOIN suppliers s ON s.supplier_id = p.supplier_id
    """
    if q:
        rows = db.execute(
            base_select + " WHERE p.product_name LIKE ? OR p.barcode LIKE ? ORDER BY p.product_name",
            (f"%{q}%", f"%{q}%"),
        ).fetchall()
    else:
        rows = db.execute(base_select + " ORDER BY p.product_name").fetchall()

    cats = db.execute("SELECT * FROM categories ORDER BY category_name").fetchall()
    sups = db.execute("SELECT * FROM suppliers ORDER BY supplier_name").fetchall()
    return render_template("products.html", products=rows, categories=cats, suppliers=sups, q=q)


@app.route("/products/add", methods=["POST"])
@login_required
def add_product():
    db = get_db()
    db.execute(
        """INSERT INTO products (product_name, category_id, supplier_id, barcode, unit, price, quantity, reorder_level)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            request.form["product_name"].strip(),
            request.form.get("category_id") or None,
            request.form.get("supplier_id") or None,
            request.form.get("barcode", "").strip() or None,
            request.form.get("unit", "").strip() or None,
            float(request.form.get("price") or 0),
            int(request.form.get("quantity") or 0),
            int(request.form.get("reorder_level") or 5),
        ),
    )
    log_activity(db, "product_add", f'Added product "{request.form["product_name"].strip()}"')
    flash("Product added.", "success")
    return redirect(url_for("products"))


@app.route("/products/edit/<int:product_id>", methods=["POST"])
@login_required
def edit_product(product_id):
    db = get_db()
    new_price = float(request.form.get("price") or 0)

    current = db.execute(
        "SELECT price FROM products WHERE product_id = ?", (product_id,)
    ).fetchone()

    db.execute(
        """UPDATE products SET product_name=?, category_id=?, supplier_id=?, barcode=?, unit=?,
           price=?, quantity=?, reorder_level=? WHERE product_id=?""",
        (
            request.form["product_name"].strip(),
            request.form.get("category_id") or None,
            request.form.get("supplier_id") or None,
            request.form.get("barcode", "").strip() or None,
            request.form.get("unit", "").strip() or None,
            new_price,
            int(request.form.get("quantity") or 0),
            int(request.form.get("reorder_level") or 5),
            product_id,
        ),
    )

    if current and float(current["price"]) != new_price:
        db.execute(
            "INSERT INTO price_history (product_id, old_price, new_price, changed_date, user_id, recorded_by_name) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (product_id, current["price"], new_price, _today_ph().isoformat(),
             session["user_id"], session["username"]),
        )
        log_activity(db, "product_edit",
                     f'Updated "{request.form["product_name"].strip()}" '
                     f'(price ₱{current["price"]:.2f} → ₱{new_price:.2f})')
        if new_price > current["price"]:
            flash(f"Product updated. Price hike recorded: ₱{current['price']:.2f} → ₱{new_price:.2f}.", "warning")
        else:
            flash(f"Product updated. Price drop recorded: ₱{current['price']:.2f} → ₱{new_price:.2f}.", "info")
    else:
        log_activity(db, "product_edit", f'Updated "{request.form["product_name"].strip()}"')
        flash("Product updated.", "success")

    db.commit()
    return redirect(url_for("products"))


@app.route("/products/<int:product_id>/price-history")
@login_required
def price_history(product_id):
    db = get_db()
    product = db.execute("SELECT * FROM products WHERE product_id = ?", (product_id,)).fetchone()
    if not product:
        flash("Product not found.", "danger")
        return redirect(url_for("products"))

    history = db.execute(
        """SELECT ph.*, COALESCE(ph.recorded_by_name, u.username) AS username FROM price_history ph
           LEFT JOIN users u ON u.user_id = ph.user_id
           WHERE ph.product_id = ?
           ORDER BY ph.changed_date DESC, ph.history_id DESC""",
        (product_id,),
    ).fetchall()

    return render_template("price_history.html", product=product, history=history)


@app.route("/products/delete/<int:product_id>", methods=["POST"])
@admin_required
def delete_product(product_id):
    db = get_db()
    row = db.execute("SELECT product_name FROM products WHERE product_id = ?", (product_id,)).fetchone()
    db.execute("DELETE FROM products WHERE product_id = ?", (product_id,))
    log_activity(db, "product_delete", f'Deleted product "{row["product_name"] if row else product_id}"')
    flash("Product deleted.", "info")
    return redirect(url_for("products"))


# --------------------------------------------------------------------------
# Excel Import / Export
# --------------------------------------------------------------------------
EXCEL_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _get_or_create_category(db, name):
    if not name:
        return None
    row = db.execute("SELECT category_id FROM categories WHERE category_name = ?", (name,)).fetchone()
    if row:
        return row["category_id"]
    cur = db.execute("INSERT INTO categories (category_name) VALUES (?)", (name,))
    return cur.lastrowid


def _get_or_create_supplier(db, name):
    if not name:
        return None
    row = db.execute("SELECT supplier_id FROM suppliers WHERE supplier_name = ?", (name,)).fetchone()
    if row:
        return row["supplier_id"]
    cur = db.execute("INSERT INTO suppliers (supplier_name) VALUES (?)", (name,))
    return cur.lastrowid


@app.route("/products/import-template")
@login_required
def import_template():
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Products"
    headers = ["Product Name", "Category", "Supplier", "Barcode", "Price", "Quantity", "Reorder Level"]
    ws.append(headers)
    ws.append(["Bondpaper", "Office Supplies", "Batangas HUB", "", 20, 50, 10])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="14213D")
    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width = 20
    ws.freeze_panes = "A2"

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return send_file(buf, as_attachment=True, download_name="product_import_template.xlsx", mimetype=EXCEL_MIME)


@app.route("/products/export")
@login_required
def export_products():
    db = get_db()
    rows = db.execute(
        """SELECT p.product_name, p.barcode, c.category_name, s.supplier_name,
                  p.price, p.quantity, p.reorder_level
           FROM products p
           LEFT JOIN categories c ON c.category_id = p.category_id
           LEFT JOIN suppliers s ON s.supplier_id = p.supplier_id
           ORDER BY p.product_name"""
    ).fetchall()

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Products"
    headers = ["Product Name", "Barcode", "Category", "Supplier", "Price", "Quantity", "Reorder Level"]
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="14213D")

    for r in rows:
        ws.append([
            r["product_name"], r["barcode"] or "", r["category_name"] or "", r["supplier_name"] or "",
            float(r["price"]), r["quantity"], r["reorder_level"],
        ])

    for col in ws.columns:
        max_len = max((len(str(c.value)) if c.value is not None else 0) for c in col)
        ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 40)
    ws.freeze_panes = "A2"

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    filename = f"products_export_{_today_ph().isoformat()}.xlsx"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype=EXCEL_MIME)


def _safe_sheet_title(name, used_titles):
    """Excel sheet names: <=31 chars, no [ ] : * ? / \\ , and unique within the workbook."""
    clean = re.sub(r'[\[\]:*?/\\]', '', name or "Item").strip() or "Item"
    base = clean[:31]
    title = base
    i = 2
    while title in used_titles:
        suffix = f" ({i})"
        title = base[: 31 - len(suffix)] + suffix
        i += 1
    used_titles.add(title)
    return title


def _get_product_transactions(db, product):
    """All Stock In and Stock Out movements for one product, in chronological
    order, plus a reconciling Beginning Balance if the product's current
    quantity doesn't add up from recorded transactions alone (e.g. it was
    added directly with a starting quantity rather than through Stock In)."""
    ins = db.execute(
        """SELECT si.date_received AS txn_date, si.quantity AS qty, si.stockin_id AS seq,
                  s.supplier_name
           FROM stock_in si
           LEFT JOIN suppliers s ON s.supplier_id = si.supplier_id
           WHERE si.product_id = ? AND si.voided = 0""",
        (product["product_id"],),
    ).fetchall()
    outs = db.execute(
        """SELECT date_out AS txn_date, quantity AS qty, stockout_id AS seq, customer, request_id
           FROM stock_out WHERE product_id = ? AND voided = 0""",
        (product["product_id"],),
    ).fetchall()

    events = []
    for r in ins:
        events.append({
            "date": r["txn_date"], "kind": "in", "qty": r["qty"],
            "reference": r["supplier_name"] or "Stock In", "office": "", "seq": r["seq"],
        })
    for r in outs:
        events.append({
            "date": r["txn_date"], "kind": "out", "qty": r["qty"],
            "reference": f"SO-{r['request_id']:06d}" if r["request_id"] else "Stock Out",
            "office": r["customer"] or "", "seq": r["seq"],
        })
    # Same-day ordering: receipts before issues (can't issue what hasn't arrived),
    # then by the order they were actually recorded.
    events.sort(key=lambda e: (e["date"] or "", 0 if e["kind"] == "in" else 1, e["seq"]))

    total_in = sum(e["qty"] for e in events if e["kind"] == "in")
    total_out = sum(e["qty"] for e in events if e["kind"] == "out")
    beginning_balance = product["quantity"] - total_in + total_out

    return beginning_balance, events


def _build_stock_card_sheet(wb, product, beginning_balance, events, entity_name, fund_cluster):
    used_titles = {s.title for s in wb.worksheets}
    ws = wb.create_sheet(_safe_sheet_title(product["product_name"], used_titles))

    base_font = Font(name="Times New Roman", size=14)
    bold_font = Font(name="Times New Roman", size=14, bold=True)
    title_font = Font(name="Times New Roman", size=16, bold=True)
    center = Alignment(horizontal="center", vertical="center", wrap_text=True)
    thin = Side(style="thin")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    ws.column_dimensions["A"].width = 16.43
    ws.column_dimensions["B"].width = 15.14
    ws.column_dimensions["C"].width = 12.57
    ws.column_dimensions["D"].width = 10
    ws.column_dimensions["E"].width = 15.86
    ws.column_dimensions["F"].width = 16.71
    ws.column_dimensions["G"].width = 24.14

    ws.merge_cells("A4:G4")
    ws.merge_cells("A5:G5")

    ws["G1"] = "Appendix 58\n"
    ws["G1"].font = base_font

    ws["A4"] = "STOCK CARD"
    ws["A4"].font = title_font
    ws["A4"].alignment = center

    ws["A6"] = f"Entity Name:{entity_name}"
    ws["F6"] = f"Fund Cluster:{fund_cluster}"
    ws["A6"].font = base_font
    ws["F6"].font = base_font

    ws["A8"] = "Item : "
    ws["B8"] = product["product_name"]
    ws["F8"] = "Stock No. : "
    ws["G8"] = product["barcode"] or ""

    ws["A9"] = "Description : "
    ws["F9"] = "Re-order Point : "
    ws["G9"] = product["reorder_level"]

    ws["A10"] = "Unit of Measurement : "
    ws["B10"] = product["unit"] or ""

    for coord in ("A8", "F8", "A9", "F9", "A10"):
        ws[coord].font = base_font
    for coord in ("B8", "G8", "G9", "B10"):
        ws[coord].font = bold_font

    ws.merge_cells("A11:A12")
    ws.merge_cells("B11:B12")
    ws.merge_cells("D11:E11")
    ws.merge_cells("G11:G12")

    ws["A11"] = "Date"
    ws["B11"] = "Reference"
    ws["C11"] = "Receipt"
    ws["D11"] = "Issue"
    ws["F11"] = "Balance"
    ws["G11"] = "No. of Days to Consume"
    ws["C12"] = "Qty."
    ws["D12"] = "Qty."
    ws["E12"] = "Office"

    for row in (11, 12):
        for col in range(1, 8):
            cell = ws.cell(row=row, column=col)
            cell.font = bold_font
            cell.alignment = center
            cell.border = border

    # Build the actual rows: an optional reconciling Beginning Balance line,
    # then every real Stock In (Receipt) / Stock Out (Issue) event in order,
    # each with a running Balance — followed by extra blank rows for
    # whatever gets recorded next.
    data_rows = []
    running_balance = beginning_balance
    if beginning_balance != 0 or not events:
        first_date = events[0]["date"] if events else None
        data_rows.append({
            "date": first_date, "reference": "Beginning Balance",
            "receipt": "", "issue": "", "office": "", "balance": running_balance,
        })
    for e in events:
        if e["kind"] == "in":
            running_balance += e["qty"]
            data_rows.append({
                "date": e["date"], "reference": e["reference"],
                "receipt": e["qty"], "issue": "", "office": "", "balance": running_balance,
            })
        else:
            running_balance -= e["qty"]
            data_rows.append({
                "date": e["date"], "reference": e["reference"],
                "receipt": "", "issue": e["qty"], "office": e["office"], "balance": running_balance,
            })

    total_rows = max(30, len(data_rows) + 15)
    for i in range(total_rows):
        r = 13 + i
        if i < len(data_rows):
            d = data_rows[i]
            ws.cell(row=r, column=1, value=d["date"])
            ws.cell(row=r, column=2, value=d["reference"])
            ws.cell(row=r, column=3, value=d["receipt"])
            ws.cell(row=r, column=4, value=d["issue"])
            ws.cell(row=r, column=5, value=d["office"])
            ws.cell(row=r, column=6, value=d["balance"])
        for c in range(1, 8):
            cell = ws.cell(row=r, column=c)
            cell.border = border
            cell.font = base_font
        ws.cell(row=r, column=1).number_format = "mm-dd-yy"

    return ws


@app.route("/products/stock-cards")
@login_required
def export_stock_cards():
    db = get_db()
    rows = db.execute("SELECT * FROM products ORDER BY product_name").fetchall()
    if not rows:
        flash("No products to generate Stock Cards for yet.", "warning")
        return redirect(url_for("products"))

    wb = openpyxl.Workbook()
    wb.remove(wb.active)  # we add one real sheet per product below

    for p in rows:
        beginning_balance, events = _get_product_transactions(db, p)
        _build_stock_card_sheet(wb, p, beginning_balance, events,
                                 entity_name="TESDA RTC", fund_cluster="02-06207535")

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    filename = f"Stock_Cards_{_today_ph().isoformat()}.xlsx"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype=EXCEL_MIME)


def _month_bounds(year, month):
    """('YYYY-MM-DD', 'YYYY-MM-DD') for the first and last day of a month."""
    start = date(year, month, 1)
    end = (date(year + 1, 1, 1) if month == 12 else date(year, month + 1, 1)) - timedelta(days=1)
    return start.isoformat(), end.isoformat()


def _parse_period_args():
    """Reads ?year=&month= from the query string. Both present -> that
    month's bounds, label and filename suffix. Either missing -> all-time
    (None, None, "", "")."""
    y = request.args.get("year", type=int)
    m = request.args.get("month", type=int)
    if not y or not m or not (1 <= m <= 12):
        return None, None, "", ""
    month_start, month_end = _month_bounds(y, m)
    label = date(y, m, 1).strftime("%B %Y")
    suffix = f"_{y:04d}-{m:02d}"
    return month_start, month_end, label, suffix


@app.route("/stock-out/ris-register")
@login_required
def export_ris_register():
    """One consolidated register of Stock Out requests, in the same column
    layout as the office's old RIS_2026.xlsx (one sheet per month). With no
    ?year=&month=, this covers every request ever issued, like how Export
    Stock Cards covers every product in one workbook. With ?year=&month=,
    it's scoped to that month only -- nothing is ever deleted, so any past
    month can be re-exported the same way at any time."""
    db = get_db()
    month_start, month_end, period_label, suffix = _parse_period_args()

    query = """SELECT so.date_out, so.request_id, so.stockout_id, so.quantity, so.customer,
                      p.product_name, p.barcode, p.unit
               FROM stock_out so
               JOIN products p ON p.product_id = so.product_id
               WHERE so.voided = 0"""
    params = ()
    if month_start:
        query += " AND so.date_out >= ? AND so.date_out <= ?"
        params = (month_start, month_end)
    query += " ORDER BY so.date_out, so.request_id, so.stockout_id"
    rows = db.execute(query, params).fetchall()

    if not rows:
        msg = (f"No Stock Out requests for {period_label} yet." if period_label
               else "No Stock Out requests to include in the RIS Register yet.")
        flash(msg, "warning")
        return redirect(url_for("reports"))

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "RIS Register"

    base_font = Font(name="Times New Roman", size=11)
    header_font = Font(name="Times New Roman", size=11, bold=True, color="FFFFFF")
    header_fill = PatternFill(fill_type="solid", fgColor="1E2761")
    title_font = Font(name="Times New Roman", size=16, bold=True)
    center = Alignment(horizontal="center", vertical="center", wrap_text=True)
    thin = Side(style="thin")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    widths = {"A": 12, "B": 12, "C": 14, "D": 16, "E": 8, "F": 16, "G": 32, "H": 7, "I": 20, "J": 20}
    for col, w in widths.items():
        ws.column_dimensions[col].width = w

    ws.merge_cells("A1:J1")
    ws["A1"] = "REQUISITION AND ISSUE SLIP REGISTER"
    ws["A1"].font = title_font
    ws["A1"].alignment = center
    ws.merge_cells("A2:J2")
    scope = f"For the Month of {period_label}" if period_label else "All Stock Out requests"
    ws["A2"] = f"{scope} \u00b7 generated {_today_ph().strftime('%B %d, %Y')}"
    ws["A2"].font = Font(name="Times New Roman", size=10, italic=True)
    ws["A2"].alignment = center

    headers = ["DATE", "DIVISION", "OFFICE", "RIS NO.", "UNIT", "STOCK NUMBER",
               "ITEM/DESCRIPTION", "QTY", "REQUISITIONER", "DESIGNATION"]
    header_row = 4
    for col, h in enumerate(headers, start=1):
        cell = ws.cell(row=header_row, column=col, value=h)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = center
        cell.border = border
    ws.freeze_panes = f"A{header_row + 1}"

    r = header_row + 1
    for row in rows:
        name = (row["customer"] or "").strip()
        info = EMPLOYEE_INFO.get(name, {})
        ris_no = f"SO-{row['request_id']:06d}" if row["request_id"] else f"SO-{row['stockout_id']:06d}"
        values = [
            row["date_out"], info.get("division", ""), info.get("office", ""), ris_no,
            row["unit"] or "", row["barcode"] or "", row["product_name"], row["quantity"],
            name, info.get("designation", ""),
        ]
        for col, v in enumerate(values, start=1):
            cell = ws.cell(row=r, column=col, value=v)
            cell.font = base_font
            cell.border = border
            cell.alignment = Alignment(vertical="center", wrap_text=(col == 7))
        ws.cell(row=r, column=1).number_format = "mm/dd/yyyy"
        ws.cell(row=r, column=8).alignment = Alignment(horizontal="center", vertical="center")
        r += 1

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    filename = f"RIS_Register{suffix}_{_today_ph().isoformat()}.xlsx"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype=EXCEL_MIME)


@app.route("/products/import", methods=["POST"])
@login_required
def import_products():
    file = request.files.get("excel_file")
    if not file or file.filename == "":
        flash("Please choose an Excel file to import.", "warning")
        return redirect(url_for("products"))
    if not file.filename.lower().endswith((".xlsx", ".xlsm")):
        flash("Only .xlsx Excel files are supported.", "danger")
        return redirect(url_for("products"))

    try:
        wb = openpyxl.load_workbook(file, data_only=True)
        ws = wb.active
    except Exception:
        flash("Could not read that file. Make sure it's a valid .xlsx Excel file.", "danger")
        return redirect(url_for("products"))

    header_cells = next(ws.iter_rows(min_row=1, max_row=1), None)
    if header_cells is None:
        flash("That Excel file appears to be empty.", "danger")
        return redirect(url_for("products"))

    def normalize(s):
        s = str(s).strip().lower().replace("_", " ").replace("-", " ")
        return " ".join(s.split())  # collapse repeated spaces

    header_row = [normalize(c.value) if c.value is not None else "" for c in header_cells]

    def col_index(*names):
        for n in names:
            if n in header_row:
                return header_row.index(n)
        return None

    idx_name = col_index("product name", "name", "item name", "item", "product", "stock name", "description")
    idx_category = col_index("category", "cat", "type", "product category")
    idx_supplier = col_index("supplier", "vendor", "source", "supplier name")
    idx_barcode = col_index("barcode", "code", "unique code", "item code", "product code", "sku", "tag")
    idx_price = col_index("price", "unit price", "cost", "unit cost", "amount")
    idx_quantity = col_index("quantity", "qty", "stock", "stocks", "on hand", "quantity on hand", "current stock")
    idx_reorder = col_index("reorder level", "reorder point", "reorder", "reorder qty",
                             "min stock", "minimum stock", "min qty")

    if idx_name is None:
        found = ", ".join(f'"{h}"' for h in header_row if h) or "(no headers found)"
        flash(f"Couldn't find a Product Name column. Your file's column headers are: {found}. "
              f"Download the template to see the expected format, or rename your name column to "
              f"'Product Name' and try again.", "danger")
        return redirect(url_for("products"))

    db = get_db()
    added = updated = skipped = 0
    today = _today_ph().isoformat()

    def cell(row, idx):
        if idx is None or idx >= len(row):
            return None
        return row[idx]

    for row in ws.iter_rows(min_row=2, values_only=True):
        try:
            name_val = cell(row, idx_name)
            name = str(name_val).strip() if name_val is not None else ""
            if not name:
                continue  # blank row, not an error

            category_val = cell(row, idx_category)
            supplier_val = cell(row, idx_supplier)
            barcode_val = cell(row, idx_barcode)
            price_val = cell(row, idx_price)
            qty_val = cell(row, idx_quantity)
            reorder_val = cell(row, idx_reorder)

            category_name = str(category_val).strip() if category_val not in (None, "") else None
            supplier_name = str(supplier_val).strip() if supplier_val not in (None, "") else None
            barcode = str(barcode_val).strip() if barcode_val not in (None, "") else None
            price = float(price_val) if price_val not in (None, "") else 0.0
            quantity = int(qty_val) if qty_val not in (None, "") else 0
            reorder_level = int(reorder_val) if reorder_val not in (None, "") else 5

            category_id = _get_or_create_category(db, category_name)
            supplier_id = _get_or_create_supplier(db, supplier_name)

            existing = db.execute(
                "SELECT product_id, quantity FROM products WHERE product_name = ?", (name,)
            ).fetchone()

            if existing:
                new_quantity = existing["quantity"] + quantity
                db.execute(
                    """UPDATE products SET category_id=?, supplier_id=?,
                       barcode=COALESCE(?, barcode), price=?, quantity=?, reorder_level=?
                       WHERE product_id=?""",
                    (category_id, supplier_id, barcode, price, new_quantity, reorder_level, existing["product_id"]),
                )
                product_id = existing["product_id"]
                updated += 1
            else:
                cur = db.execute(
                    """INSERT INTO products (product_name, category_id, supplier_id, barcode, price, quantity, reorder_level)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (name, category_id, supplier_id, barcode, price, quantity, reorder_level),
                )
                product_id = cur.lastrowid
                added += 1

            # Log the incoming quantity as a Stock In entry, same as manual stock-in, for a full audit trail
            if quantity > 0:
                db.execute(
                    "INSERT INTO stock_in (product_id, quantity, date_received, supplier_id, user_id, recorded_by_name) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (product_id, quantity, today, supplier_id, session["user_id"], session["username"]),
                )
        except (ValueError, TypeError):
            skipped += 1
            continue

    log_activity(db, "product_import",
                 f'Imported Excel file: {added} added, {updated} updated, {skipped} skipped')
    flash(f"Import complete: {added} product(s) added, {updated} updated, "
          f"{skipped} row(s) skipped due to invalid data.", "success")
    return redirect(url_for("products"))


# --------------------------------------------------------------------------
# Stock In
# --------------------------------------------------------------------------
@app.route("/stock-in", methods=["GET", "POST"])
@login_required
def stock_in():
    db = get_db()
    if request.method == "POST":
        product_ids = request.form.getlist("product_id")
        quantities = request.form.getlist("quantity")
        date_received = request.form.get("date_received") or _today_ph().isoformat()
        supplier_id = request.form.get("supplier_id") or None

        # Build the list of line items, skipping any fully-blank rows
        lines = []
        for pid_raw, qty_raw in zip(product_ids, quantities):
            if not pid_raw or not qty_raw:
                continue
            try:
                pid = int(pid_raw)
                qty = int(qty_raw)
            except ValueError:
                flash("One of the rows has an invalid product or quantity.", "danger")
                return redirect(url_for("stock_in"))
            if qty <= 0:
                continue
            lines.append((pid, qty))

        if not lines:
            flash("Please add at least one item before recording stock in.", "warning")
            return redirect(url_for("stock_in"))

        request_id = db.execute(
            "SELECT COALESCE(MAX(request_id), 0) + 1 AS n FROM stock_in"
        ).fetchone()["n"]

        for pid, qty in lines:
            db.execute(
                "INSERT INTO stock_in (product_id, quantity, date_received, supplier_id, user_id, request_id, recorded_by_name) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (pid, qty, date_received, supplier_id, session["user_id"], request_id, session["username"]),
            )
            db.execute("UPDATE products SET quantity = quantity + ? WHERE product_id = ?", (qty, pid))

        item_word = "item" if len(lines) == 1 else "items"
        log_activity(db, "stock_in", f'Recorded stock in ({len(lines)} {item_word}, request #{request_id})')
        flash(f"Stock in recorded ({len(lines)} {item_word}).", "success")
        return redirect(url_for("stock_in"))

    products_list = db.execute("SELECT * FROM products ORDER BY product_name").fetchall()
    suppliers_list = db.execute("SELECT * FROM suppliers ORDER BY supplier_name").fetchall()

    page, total_pages, total, offset = _paginate(
        db, "SELECT COUNT(*) FROM stock_in", (), _page_arg(), HISTORY_PAGE_SIZE)
    history = db.execute(
        """SELECT si.*, p.product_name, s.supplier_name,
                  COALESCE(si.recorded_by_name, u.username) AS username,
                  COALESCE(si.voided_by_name, vu.username) AS voided_by_display
           FROM stock_in si
           JOIN products p ON p.product_id = si.product_id
           LEFT JOIN suppliers s ON s.supplier_id = si.supplier_id
           LEFT JOIN users u ON u.user_id = si.user_id
           LEFT JOIN users vu ON vu.user_id = si.voided_by
           ORDER BY si.date_received DESC, si.request_id DESC, si.stockin_id DESC
           LIMIT ? OFFSET ?""",
        (HISTORY_PAGE_SIZE, offset),
    ).fetchall()
    products_json = [
        {"id": p["product_id"], "name": p["product_name"], "barcode": p["barcode"] or "", "qty": p["quantity"]}
        for p in products_list
    ]
    suppliers_json = [{"id": s["supplier_id"], "name": s["supplier_name"]} for s in suppliers_list]
    return render_template("stock_in.html", products=products_list, suppliers=suppliers_list,
                            history=history, today=_today_ph().isoformat(), products_json=products_json,
                            suppliers_json=suppliers_json,
                            page=page, total_pages=total_pages, total_history=total)


# --------------------------------------------------------------------------
# Stock Out
# --------------------------------------------------------------------------
@app.route("/stock-out", methods=["GET", "POST"])
@login_required
def stock_out():
    db = get_db()
    if request.method == "POST":
        product_ids = request.form.getlist("product_id")
        quantities = request.form.getlist("quantity")
        date_out = request.form.get("date_out") or _today_ph().isoformat()
        customer = request.form.get("customer", "").strip() or None
        is_user_role = session.get("role") == "User"
        if is_user_role:
            # A 'User' can't backdate an entry, and the request is always
            # attributed to them even if they leave the name blank.
            date_out = _today_ph().isoformat()
            customer = customer or session["username"]

        # Build the list of line items, skipping any fully-blank rows
        lines = []
        for pid_raw, qty_raw in zip(product_ids, quantities):
            if not pid_raw or not qty_raw:
                continue
            try:
                pid = int(pid_raw)
                qty = int(qty_raw)
            except ValueError:
                flash("One of the rows has an invalid product or quantity.", "danger")
                return redirect(url_for("stock_out"))
            if qty <= 0:
                continue
            lines.append((pid, qty))

        if not lines:
            flash("Please add at least one item before recording stock out.", "warning")
            return redirect(url_for("stock_out"))

        # Validate stock availability up front (also accounts for the same
        # product appearing more than once in a single request)
        running = {}
        errors = []
        names = {}
        for pid, qty in lines:
            product = db.execute("SELECT * FROM products WHERE product_id = ?", (pid,)).fetchone()
            if not product:
                errors.append("One of the selected products no longer exists.")
                continue
            names[pid] = product["product_name"]
            already = running.get(pid, 0)
            available = product["quantity"] - already
            if qty > available:
                errors.append(f"Not enough stock for {product['product_name']}. Only {available} unit(s) available.")
            running[pid] = already + qty

        if errors:
            for e in errors:
                flash(e, "danger")
            return redirect(url_for("stock_out"))

        if is_user_role:
            # A 'User' only raises a request. Nothing leaves inventory until
            # Staff/Admin approve it (see approve_stock_request).
            ref = _create_stock_request(db, lines, names, customer)
            flash(f"Request {ref} sent. The items are released once Staff or an Administrator "
                  f"approves it, and you'll be notified right here.", "success")
            return redirect(url_for("stock_out"))

        # All good: record every line item together under one shared request number
        request_id = db.execute(
            "SELECT COALESCE(MAX(request_id), 0) + 1 AS n FROM stock_out"
        ).fetchone()["n"]

        for pid, qty in lines:
            db.execute(
                "INSERT INTO stock_out (product_id, quantity, customer, date_out, user_id, request_id, recorded_by_name) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (pid, qty, customer, date_out, session["user_id"], request_id, session["username"]),
            )
            db.execute("UPDATE products SET quantity = quantity - ? WHERE product_id = ?", (qty, pid))

        item_word = "item" if len(lines) == 1 else "items"
        log_activity(db, "stock_out",
                     f'Recorded stock out ({len(lines)} {item_word}, request #{request_id}) '
                     f'for {customer or "walk-in"}')
        flash(f"Stock out recorded ({len(lines)} {item_word}). "
              f"Click the receipt icon (🧾) next to it below to view or print the client's slip.", "success")
        return redirect(url_for("stock_out"))

    products_list = db.execute("SELECT * FROM products ORDER BY product_name").fetchall()
    is_user_role = session.get("role") == "User"
    where = "WHERE so.user_id = ?" if is_user_role else ""
    count_params = (session["user_id"],) if is_user_role else ()
    page, total_pages, total, offset = _paginate(
        db, f"SELECT COUNT(*) FROM stock_out so {where}", count_params, _page_arg(), HISTORY_PAGE_SIZE)
    history = db.execute(
        f"""SELECT so.*, p.product_name,
                  COALESCE(so.recorded_by_name, u.username) AS username,
                  COALESCE(so.voided_by_name, vu.username) AS voided_by_display
           FROM stock_out so
           JOIN products p ON p.product_id = so.product_id
           LEFT JOIN users u ON u.user_id = so.user_id
           LEFT JOIN users vu ON vu.user_id = so.voided_by
           {where}
           ORDER BY so.date_out DESC, so.request_id DESC, so.stockout_id DESC
           LIMIT ? OFFSET ?""",
        count_params + (HISTORY_PAGE_SIZE, offset),
    ).fetchall()
    products_json = [
        {"id": p["product_id"], "name": p["product_name"], "barcode": p["barcode"] or "", "qty": p["quantity"]}
        for p in products_list
    ]
    my_requests = _requests_for_requester(db, session["user_id"]) if is_user_role else []
    customers = [] if is_user_role else [
        r["customer"] for r in db.execute(
            "SELECT DISTINCT customer FROM stock_out WHERE voided = 0 AND customer IS NOT NULL AND customer != '' ORDER BY customer"
        ).fetchall()
    ]
    return render_template("stock_out.html", products=products_list, history=history,
                            today=_today_ph().isoformat(), products_json=products_json,
                            customers=customers, employees=EMPLOYEES, my_requests=my_requests,
                            page=page, total_pages=total_pages, total_history=total)


# --------------------------------------------------------------------------
# Notifications and stock requests
#
# A 'User' account can only raise a *request*. Staff/Admin get a pop-up, then
# approve or reject it on the Requests page, and the requester is told the
# outcome by a pop-up of their own. Read state is kept per person, so one
# person dismissing an alert doesn't hide it from everyone else.
# --------------------------------------------------------------------------
def _add_notification(db, message, *, link=None, title=None, link_label=None,
                      recipient_user_id=None, stock_request_id=None):
    """Queue a pop-up. recipient_user_id=None means every Staff/Admin account.
    The caller commits, so an alert only exists if the action it reports does."""
    db.execute(
        "INSERT INTO notifications (message, link, created_by, created_at, recipient_user_id, "
        "stock_request_id, title, link_label) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (message, link, session.get("user_id"), _now_ph().isoformat(timespec="seconds"),
         recipient_user_id, stock_request_id, title, link_label),
    )


def _visible_to_me():
    """SQL condition (+ params) limiting notifications to the ones meant for the
    signed-in person. A 'User' only ever receives alerts addressed to them."""
    if session.get("role") in ("Admin", "Staff"):
        return "(n.recipient_user_id IS NULL OR n.recipient_user_id = ?)", (session["user_id"],)
    return "n.recipient_user_id = ?", (session["user_id"],)


FULFILLMENT_STATUSES = ("For Pick-up", "On the Way")


def _req_ref(request_id):
    return f"REQ-{request_id:06d}"


def _summarise_items(parts, limit=3):
    shown = ", ".join(parts[:limit])
    if len(parts) > limit:
        shown += f" and {len(parts) - limit} more"
    return shown


HISTORY_PAGE_SIZE = 20
LOG_PAGE_SIZE = 50


def _page_arg():
    """?page=N from the query string, clamped to a sane positive integer."""
    try:
        page = int(request.args.get("page", 1))
    except (TypeError, ValueError):
        page = 1
    return max(page, 1)


def _paginate(db, count_sql, count_params, page, page_size):
    """Runs the COUNT query and returns (page, total_pages, total, offset),
    with page clamped so it's never past the last real page. The caller
    still runs its own SELECT ... LIMIT page_size OFFSET offset."""
    total = db.execute(count_sql, count_params).fetchone()[0]
    total_pages = max(1, -(-total // page_size))  # ceiling division
    page = min(page, total_pages)
    offset = (page - 1) * page_size
    return page, total_pages, total, offset


def _pretty_time(iso_text):
    try:
        return datetime.fromisoformat(iso_text).strftime("%b %d, %I:%M %p").replace(" 0", " ")
    except (TypeError, ValueError):
        return iso_text or ""


def _create_stock_request(db, lines, names, requisitioner):
    cur = db.execute(
        "INSERT INTO stock_requests (requester_id, requester_name, requisitioner, status, created_at) "
        "VALUES (?, ?, ?, 'Pending', ?)",
        (session["user_id"], session["username"], requisitioner,
         _now_ph().isoformat(timespec="seconds")),
    )
    rid = cur.lastrowid
    for pid, qty in lines:
        db.execute("INSERT INTO stock_request_items (request_id, product_id, quantity) VALUES (?, ?, ?)",
                   (rid, pid, qty))
    ref = _req_ref(rid)
    parts = [f'{names.get(pid, "an item")} x{qty}' for pid, qty in lines]
    message = f'{session["username"]} requests {_summarise_items(parts)} ({ref})'
    if requisitioner and requisitioner != session["username"]:
        message += f" for {requisitioner}"
    _add_notification(db, message, link=url_for("stock_requests"), title="New stock request",
                      link_label="Review request", stock_request_id=rid)
    log_activity(db, "request_created", f"{ref}: {_summarise_items(parts, 10)}")  # also commits
    return ref


def _request_rows(db, where="", params=(), order="DESC", limit=100):
    rows = db.execute(
        f"""SELECT r.*, (SELECT group_concat(p.product_name || ' x' || i.quantity, ', ')
                         FROM stock_request_items i JOIN products p ON p.product_id = i.product_id
                         WHERE i.request_id = r.request_id) AS items_text
            FROM stock_requests r {where} ORDER BY r.request_id {order} LIMIT {int(limit)}""",
        params,
    ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["ref"] = _req_ref(r["request_id"])
        d["created_pretty"] = _pretty_time(r["created_at"])
        d["decided_pretty"] = _pretty_time(r["decided_at"]) if r["decided_at"] else ""
        d["received_pretty"] = _pretty_time(r["received_at"]) if r["received_at"] else ""
        d["so_ref"] = f'SO-{r["stockout_request_id"]:06d}' if r["stockout_request_id"] else None
        # Anything staff voided after approving this request, so the requester
        # (and staff) can see what was cancelled and why.
        d["voided_lines"] = []
        d["all_voided"] = False
        if r["stockout_request_id"]:
            total = db.execute("SELECT COUNT(*) FROM stock_out WHERE request_id = ?",
                               (r["stockout_request_id"],)).fetchone()[0]
            voided = db.execute(
                """SELECT so.quantity, p.product_name, so.void_reason, so.voided_at,
                          COALESCE(so.voided_by_name, vu.username) AS voided_by_name
                   FROM stock_out so
                   JOIN products p ON p.product_id = so.product_id
                   LEFT JOIN users vu ON vu.user_id = so.voided_by
                   WHERE so.request_id = ? AND so.voided = 1
                   ORDER BY so.voided_at, so.stockout_id""",
                (r["stockout_request_id"],),
            ).fetchall()
            d["voided_lines"] = [
                {"product": v["product_name"], "qty": v["quantity"], "reason": v["void_reason"],
                 "by": v["voided_by_name"], "when": _pretty_time(v["voided_at"])}
                for v in voided
            ]
            d["all_voided"] = bool(total) and len(voided) == total
        out.append(d)
    return out


def _requests_for_requester(db, user_id):
    return _request_rows(db, "WHERE r.requester_id = ?", (user_id,), limit=50)


@app.route("/requests")
@staff_required
def stock_requests():
    db = get_db()
    pending = _request_rows(db, "WHERE r.status = 'Pending'", order="ASC", limit=200)
    for r in pending:
        r["items"] = db.execute(
            """SELECT p.product_name, p.unit, i.quantity, p.quantity AS available
               FROM stock_request_items i JOIN products p ON p.product_id = i.product_id
               WHERE i.request_id = ? ORDER BY p.product_name""",
            (r["request_id"],),
        ).fetchall()
    decided = _request_rows(db, "WHERE r.status != 'Pending'", limit=50)
    return render_template("requests.html", pending=pending, decided=decided)


def _clear_staff_alerts_for(db, request_id):
    """Once a request is decided, its 'new request' alert is moot for every
    Staff/Admin, so mark it read for all of them."""
    db.execute(
        """INSERT OR IGNORE INTO notification_reads (notif_id, user_id)
           SELECT n.notif_id, u.user_id FROM notifications n
           JOIN users u ON u.role IN ('Admin', 'Staff')
           WHERE n.stock_request_id = ? AND n.recipient_user_id IS NULL""",
        (request_id,),
    )


@app.route("/requests/<int:request_id>/approve", methods=["POST"])
@staff_required
def approve_stock_request(request_id):
    db = get_db()
    now = _now_ph().isoformat(timespec="seconds")
    # Claim the request first. Only one person can win this UPDATE, so two
    # people clicking Approve at once can never issue the items twice.
    claimed = db.execute(
        "UPDATE stock_requests SET status = 'Approved', decided_by = ?, decided_by_name = ?, decided_at = ? "
        "WHERE request_id = ? AND status = 'Pending'",
        (session["user_id"], session["username"], now, request_id),
    ).rowcount
    if claimed != 1:
        db.rollback()
        flash("That request has already been handled.", "warning")
        return redirect(url_for("stock_requests"))

    req = db.execute("SELECT * FROM stock_requests WHERE request_id = ?", (request_id,)).fetchone()
    items = db.execute(
        """SELECT i.product_id, i.quantity, p.product_name, p.quantity AS available
           FROM stock_request_items i JOIN products p ON p.product_id = i.product_id
           WHERE i.request_id = ?""",
        (request_id,),
    ).fetchall()
    ref = _req_ref(request_id)
    if not items:
        db.rollback()
        flash(f"{ref} has no items left (a product was deleted). Please reject it.", "danger")
        return redirect(url_for("stock_requests"))

    need, available, names = {}, {}, {}
    for it in items:
        need[it["product_id"]] = need.get(it["product_id"], 0) + it["quantity"]
        available[it["product_id"]] = it["available"]
        names[it["product_id"]] = it["product_name"]
    short = [f'{names[pid]} (needs {n}, only {available[pid]} in stock)'
             for pid, n in need.items() if n > available[pid]]
    if short:
        db.rollback()  # nothing is released and the request stays Pending
        flash(f"Can't approve {ref} yet: not enough stock for " + "; ".join(short) + ".", "danger")
        return redirect(url_for("stock_requests"))

    so_id = db.execute("SELECT COALESCE(MAX(request_id), 0) + 1 FROM stock_out").fetchone()[0]
    for it in items:
        db.execute(
            "INSERT INTO stock_out (product_id, quantity, customer, date_out, user_id, request_id, recorded_by_name) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (it["product_id"], it["quantity"], req["requisitioner"], _today_ph().isoformat(),
             session["user_id"], so_id, session["username"]),
        )
        db.execute("UPDATE products SET quantity = quantity - ? WHERE product_id = ?",
                   (it["quantity"], it["product_id"]))
    db.execute("UPDATE stock_requests SET stockout_request_id = ? WHERE request_id = ?", (so_id, request_id))

    parts = [f'{it["product_name"]} x{it["quantity"]}' for it in items]
    if req["requester_id"]:
        _add_notification(
            db, f'Your request {ref} was approved by {session["username"]}. '
                f'You can collect: {_summarise_items(parts, 5)}.',
            title="Request approved", link=url_for("stock_out"), link_label="See my requests",
            recipient_user_id=req["requester_id"], stock_request_id=request_id)
    _clear_staff_alerts_for(db, request_id)
    log_activity(db, "request_approved",   # also commits everything above in one go
                 f'{ref} from {req["requester_name"]} approved; issued as SO-{so_id:06d} ({_summarise_items(parts, 10)})')
    flash(f"{ref} approved and issued as SO-{so_id:06d}. {req['requester_name']} has been notified.", "success")
    return redirect(url_for("stock_requests"))


@app.route("/requests/<int:request_id>/reject", methods=["POST"])
@staff_required
def reject_stock_request(request_id):
    db = get_db()
    reason = request.form.get("reason", "").strip()[:200]
    if not reason:
        flash("Please give a short reason so the requester knows why.", "warning")
        return redirect(url_for("stock_requests"))
    claimed = db.execute(
        "UPDATE stock_requests SET status = 'Rejected', decided_by = ?, decided_by_name = ?, "
        "decided_at = ?, decision_note = ? WHERE request_id = ? AND status = 'Pending'",
        (session["user_id"], session["username"], _now_ph().isoformat(timespec="seconds"),
         reason, request_id),
    ).rowcount
    if claimed != 1:
        db.rollback()
        flash("That request has already been handled.", "warning")
        return redirect(url_for("stock_requests"))
    req = db.execute("SELECT * FROM stock_requests WHERE request_id = ?", (request_id,)).fetchone()
    ref = _req_ref(request_id)
    if req["requester_id"]:
        _add_notification(
            db, f'Your request {ref} was declined by {session["username"]}: {reason}',
            title="Request declined", link=url_for("stock_out"), link_label="See my requests",
            recipient_user_id=req["requester_id"], stock_request_id=request_id)
    _clear_staff_alerts_for(db, request_id)
    log_activity(db, "request_rejected", f'{ref} from {req["requester_name"]} declined: {reason}')
    flash(f"{ref} declined. {req['requester_name']} has been notified.", "info")
    return redirect(url_for("stock_requests"))


@app.route("/requests/<int:request_id>/confirm-receipt", methods=["POST"])
@login_required
def confirm_receipt(request_id):
    """The requester's own acknowledgement that they actually got the items.
    Approval already deducted stock and created the Stock Out row; this adds
    nothing to inventory math, it's purely a paper trail -- so Staff/Admin
    and the requester both have a record of who picked up what, and when."""
    db = get_db()
    req = db.execute("SELECT * FROM stock_requests WHERE request_id = ?", (request_id,)).fetchone()
    ref = _req_ref(request_id)
    if not req:
        flash("Request not found.", "danger")
        return redirect(url_for("stock_out"))
    if req["requester_id"] != session["user_id"]:
        flash("You can only confirm receipt of your own requests.", "danger")
        return redirect(url_for("stock_out"))
    if req["status"] != "Approved" or not req["stockout_request_id"]:
        flash(f"{ref} isn't ready to be confirmed yet.", "warning")
        return redirect(url_for("stock_out"))

    total = db.execute("SELECT COUNT(*) FROM stock_out WHERE request_id = ?",
                       (req["stockout_request_id"],)).fetchone()[0]
    voided = db.execute("SELECT COUNT(*) FROM stock_out WHERE request_id = ? AND voided = 1",
                        (req["stockout_request_id"],)).fetchone()[0]
    if total and voided == total:
        flash(f"{ref} was cancelled after approval, so there's nothing to confirm.", "warning")
        return redirect(url_for("stock_out"))

    claimed = db.execute(
        "UPDATE stock_requests SET received_at = ? "
        "WHERE request_id = ? AND status = 'Approved' AND received_at IS NULL",
        (_now_ph().isoformat(timespec="seconds"), request_id),
    ).rowcount
    if claimed != 1:
        db.rollback()
        flash(f"{ref} was already marked received.", "info")
        return redirect(url_for("stock_out"))

    so_ref = f'SO-{req["stockout_request_id"]:06d}'
    _add_notification(
        db, f'{session["username"]} confirmed receipt of {ref} ({so_ref}).',
        title="Receipt confirmed", link=url_for("stock_requests"), link_label="View requests",
        stock_request_id=request_id)
    log_activity(db, "request_received", f'{ref} marked received by {session["username"]}')
    flash(f"Thanks! {ref} is marked as received.", "success")
    return redirect(url_for("stock_out"))


@app.route("/requests/<int:request_id>/fulfillment-status", methods=["POST"])
@staff_required
def set_fulfillment_status(request_id):
    """Staff/Admin can flag an approved-but-not-yet-received request as
    'For Pick-up' or 'On the Way', purely to keep the requester informed --
    it has no effect on stock and doesn't change the Approved/Received
    status itself."""
    db = get_db()
    value = request.form.get("fulfillment_status", "").strip()
    if value and value not in FULFILLMENT_STATUSES:
        flash("That's not a valid status.", "danger")
        return redirect(url_for("stock_requests"))

    req = db.execute("SELECT * FROM stock_requests WHERE request_id = ?", (request_id,)).fetchone()
    ref = _req_ref(request_id)
    if not req:
        flash("Request not found.", "danger")
        return redirect(url_for("stock_requests"))
    if req["status"] != "Approved" or req["received_at"]:
        flash(f"{ref} isn't in a state where that applies.", "warning")
        return redirect(url_for("stock_requests"))

    db.execute("UPDATE stock_requests SET fulfillment_status = ? WHERE request_id = ?",
               (value or None, request_id))
    if req["requester_id"] and value:
        _add_notification(
            db, f'{ref} is now: {value}.', title="Status update",
            link=url_for("stock_out"), link_label="See my requests",
            recipient_user_id=req["requester_id"], stock_request_id=request_id)
    log_activity(db, "request_status",
                 f'{ref} marked "{value or "(cleared)"}" by {session["username"]}')
    flash(f"{ref} updated.", "success")
    return redirect(url_for("stock_requests"))


@app.route("/notifications/poll")
@login_required
def notifications_poll():
    db = get_db()
    uid = session["user_id"]
    vis, vis_params = _visible_to_me()
    unread = "NOT EXISTS (SELECT 1 FROM notification_reads r WHERE r.notif_id = n.notif_id AND r.user_id = ?)"
    count = db.execute(f"SELECT COUNT(*) FROM notifications n WHERE {vis} AND {unread}",
                       (*vis_params, uid)).fetchone()[0]
    rows = db.execute(
        f"""SELECT n.notif_id, n.message, n.link, n.title, n.link_label, n.created_at
            FROM notifications n WHERE {vis} AND {unread}
            ORDER BY n.notif_id DESC LIMIT 20""",
        (*vis_params, uid),
    ).fetchall()
    pending = 0
    if session.get("role") in ("Admin", "Staff"):
        pending = db.execute("SELECT COUNT(*) FROM stock_requests WHERE status = 'Pending'").fetchone()[0]
    return jsonify(
        unread=count, pending=pending,
        items=[{"id": r["notif_id"], "message": r["message"], "link": r["link"],
                "title": r["title"], "link_label": r["link_label"],
                "when": _pretty_time(r["created_at"])} for r in rows],
    )


@app.route("/notifications")
@staff_required
def notifications():
    db = get_db()
    vis, vis_params = _visible_to_me()
    rows = db.execute(
        f"""SELECT n.*, u.username AS actor,
                   EXISTS (SELECT 1 FROM notification_reads r
                           WHERE r.notif_id = n.notif_id AND r.user_id = ?) AS is_read
            FROM notifications n LEFT JOIN users u ON u.user_id = n.created_by
            WHERE {vis} ORDER BY n.notif_id DESC LIMIT 100""",
        (session["user_id"], *vis_params),
    ).fetchall()
    items = [dict(r, when=_pretty_time(r["created_at"])) for r in rows]
    return render_template("notifications.html", items=items)


@app.route("/notifications/<int:notif_id>/view")
@login_required
def notification_view(notif_id):
    """The 'View' button on the Notifications list page. Marks that one
    notification read, then sends the person on to wherever it actually
    points. Without this, visiting the page or clicking View here never
    marked anything as read (only closing a pop-up toast did), so the
    same alert kept popping back up even after someone had already opened
    and dealt with it."""
    db = get_db()
    vis, vis_params = _visible_to_me()
    row = db.execute(f"SELECT link FROM notifications n WHERE n.notif_id = ? AND {vis}",
                     (notif_id, *vis_params)).fetchone()
    fallback = url_for("notifications") if session.get("role") in ("Admin", "Staff") else url_for("stock_out")
    if row is None:
        flash("That notification no longer applies to you.", "warning")
        return redirect(fallback)

    db.execute(
        f"INSERT OR IGNORE INTO notification_reads (notif_id, user_id) "
        f"SELECT n.notif_id, ? FROM notifications n WHERE n.notif_id = ? AND {vis}",
        (session["user_id"], notif_id, *vis_params),
    )
    db.commit()
    return redirect(row["link"] or fallback)


@app.route("/notifications/mark-read", methods=["POST"])
@login_required
def notifications_mark_read():
    db = get_db()
    vis, vis_params = _visible_to_me()
    ids = []
    for raw in request.form.getlist("ids"):
        try:
            ids.append(int(raw))
        except ValueError:
            pass
    if ids:
        db.executemany(
            f"INSERT OR IGNORE INTO notification_reads (notif_id, user_id) "
            f"SELECT n.notif_id, ? FROM notifications n WHERE n.notif_id = ? AND {vis}",
            [(session["user_id"], i, *vis_params) for i in ids],
        )
    else:  # no ids given = mark everything meant for me as read
        db.execute(
            f"INSERT OR IGNORE INTO notification_reads (notif_id, user_id) "
            f"SELECT n.notif_id, ? FROM notifications n WHERE {vis}",
            (session["user_id"], *vis_params),
        )
    db.commit()
    if request.headers.get("X-Requested-With") == "fetch":
        return jsonify(ok=True)
    return redirect(url_for("notifications") if session.get("role") in ("Admin", "Staff") else url_for("stock_out"))


# --------------------------------------------------------------------------
# Void / correct Stock In and Stock Out entries
#
# Nothing is ever deleted: a voided entry keeps its row, is flagged, and its
# effect on the product's quantity is reversed. It then drops out of balances,
# reports, Stock Cards and printed slips. To *correct* an entry, void it and
# record the right one.
# --------------------------------------------------------------------------
MIN_VOID_REASON_LEN = 3

# The Void dialog offers a fixed list of reasons, so the history stays
# consistent and easy to review. "Other" lets someone explain anything that
# isn't covered, and then the explanation is required. Edit these lists to
# add or rename reasons; they apply as soon as the app restarts.
VOID_OTHER = "Other"
VOID_REASONS = {
    "in": (
        "Wrong quantity", "Wrong product", "Wrong supplier", "Wrong date",
        "Duplicate entry", "Delivery cancelled or not received", "Returned to supplier",
        "Entered by mistake",
    ),
    "out": (
        "Wrong quantity", "Wrong product", "Wrong requisitioner", "Wrong date",
        "Duplicate entry", "Request cancelled", "Items returned by requisitioner",
        "Entered by mistake",
    ),
}


@app.context_processor
def inject_void_reasons():
    return dict(void_reasons=VOID_REASONS, void_other=VOID_OTHER)


def _read_void_reason(kind):
    """Read the dropdown choice (+ optional note) from the Void form and turn it
    into the single line stored with the entry, e.g. "Wrong quantity: typed 50,
    should be 5". Returns None, after flashing why, if the form isn't valid.
    The choice is checked against the list here too, not just in the browser."""
    choice = request.form.get("reason_choice", "").strip()
    note = " ".join(request.form.get("reason_note", "").split())[:200]
    if choice != VOID_OTHER and choice not in VOID_REASONS[kind]:
        flash("Please choose a reason for voiding this entry from the list.", "warning")
        return None
    if choice == VOID_OTHER:
        if len(note) < MIN_VOID_REASON_LEN:
            flash('Please explain the reason when you choose "Other".', "warning")
            return None
        return f"{VOID_OTHER}: {note}"
    return f"{choice}: {note}" if note else choice


@app.route("/stock-in/void/<int:stockin_id>", methods=["POST"])
@login_required
def void_stock_in(stockin_id):
    db = get_db()
    reason = _read_void_reason("in")
    if reason is None:
        return redirect(url_for("stock_in"))

    row = db.execute(
        """SELECT si.*, p.product_name, p.quantity AS on_hand
           FROM stock_in si JOIN products p ON p.product_id = si.product_id
           WHERE si.stockin_id = ?""",
        (stockin_id,),
    ).fetchone()
    if not row:
        flash("Stock in entry not found.", "danger")
        return redirect(url_for("stock_in"))
    if row["voided"]:
        flash("That entry has already been voided.", "info")
        return redirect(url_for("stock_in"))

    # Voiding a receipt removes stock. If some of it has already gone out, the
    # quantity on hand would go negative, so the user must void the related
    # Stock Out first.
    if row["on_hand"] < row["quantity"]:
        flash(f"Can't void this entry: it added {row['quantity']} of {row['product_name']} "
              f"but only {row['on_hand']} are on hand now. Some has already been issued. "
              f"Void the related Stock Out entry first.", "danger")
        return redirect(url_for("stock_in"))

    # "AND voided = 0" makes a double-click / second tab harmless.
    cur = db.execute(
        "UPDATE stock_in SET voided = 1, void_reason = ?, voided_at = ?, voided_by = ?, voided_by_name = ? "
        "WHERE stockin_id = ? AND voided = 0",
        (reason, _now_ph().isoformat(timespec="seconds"), session["user_id"], session["username"], stockin_id),
    )
    if cur.rowcount == 0:
        db.rollback()
        flash("That entry has already been voided.", "info")
        return redirect(url_for("stock_in"))
    db.execute("UPDATE products SET quantity = quantity - ? WHERE product_id = ?",
               (row["quantity"], row["product_id"]))

    log_activity(db, "stock_in_void",
                 f'Voided stock in SI-{(row["request_id"] or stockin_id):06d}: '
                 f'{row["product_name"]} +{row["quantity"]} reversed. Reason: {reason}')
    flash(f"Voided: {row['quantity']} × {row['product_name']} removed from stock.", "success")
    return redirect(url_for("stock_in"))


@app.route("/stock-out/void/<int:stockout_id>", methods=["POST"])
@login_required
def void_stock_out(stockout_id):
    db = get_db()
    reason = _read_void_reason("out")
    if reason is None:
        return redirect(url_for("stock_out"))

    row = db.execute(
        """SELECT so.*, p.product_name
           FROM stock_out so JOIN products p ON p.product_id = so.product_id
           WHERE so.stockout_id = ?""",
        (stockout_id,),
    ).fetchone()
    if not row:
        flash("Stock out entry not found.", "danger")
        return redirect(url_for("stock_out"))
    if row["voided"]:
        flash("That entry has already been voided.", "info")
        return redirect(url_for("stock_out"))

    cur = db.execute(
        "UPDATE stock_out SET voided = 1, void_reason = ?, voided_at = ?, voided_by = ?, voided_by_name = ? "
        "WHERE stockout_id = ? AND voided = 0",
        (reason, _now_ph().isoformat(timespec="seconds"), session["user_id"], session["username"], stockout_id),
    )
    if cur.rowcount == 0:
        db.rollback()
        flash("That entry has already been voided.", "info")
        return redirect(url_for("stock_out"))
    db.execute("UPDATE products SET quantity = quantity + ? WHERE product_id = ?",
               (row["quantity"], row["product_id"]))

    # If this stock-out was issued from a user's request, tell that person.
    # (Walk-in entries recorded by staff have no requester, so nobody is told.)
    notified_name = None
    req = None
    if row["request_id"]:
        req = db.execute(
            "SELECT request_id, requester_id, requester_name FROM stock_requests "
            "WHERE stockout_request_id = ?", (row["request_id"],),
        ).fetchone()
    if req and req["requester_id"]:
        _add_notification(
            db,
            f'Your request {_req_ref(req["request_id"])} was changed: {row["product_name"]} '
            f'x{row["quantity"]} was voided by {session["username"]}. Reason: {reason}. '
            f'It has been returned to stock, so there is nothing to collect for this item.',
            title="Request item voided", link=url_for("stock_out"), link_label="See my requests",
            recipient_user_id=req["requester_id"], stock_request_id=req["request_id"])
        notified_name = req["requester_name"]

    log_activity(db, "stock_out_void",
                 f'Voided stock out SO-{(row["request_id"] or stockout_id):06d}: '
                 f'{row["product_name"]} -{row["quantity"]} returned to stock '
                 f'(requisitioner: {row["customer"] or "walk-in"}). Reason: {reason}'
                 + (f'. Requester {notified_name} was notified.' if notified_name else ''))
    flash(f"Voided: {row['quantity']} × {row['product_name']} returned to stock."
          + (f" {notified_name} has been notified." if notified_name else ""), "success")
    return redirect(url_for("stock_out"))


def _flash_missing_or_voided_request(db, request_id):
    """Shared message for slip/RIS pages when a request has nothing printable."""
    voided = db.execute(
        "SELECT COUNT(*) c FROM stock_out WHERE request_id = ? AND voided = 1", (request_id,)
    ).fetchone()["c"]
    if voided:
        flash(f"Request SO-{request_id:06d} has been voided, so there is no slip or RIS to print.", "warning")
    else:
        flash("Stock out record not found.", "danger")


@app.route("/stock-out/request/<int:request_id>/slip")
@login_required
def stock_out_slip(request_id):
    db = get_db()
    lines = db.execute(
        """SELECT so.*, p.product_name, p.barcode, p.price
           FROM stock_out so
           JOIN products p ON p.product_id = so.product_id
           WHERE so.request_id = ? AND so.voided = 0
           ORDER BY so.stockout_id""",
        (request_id,),
    ).fetchall()
    if not lines:
        _flash_missing_or_voided_request(db, request_id)
        return redirect(url_for("stock_out"))

    first = lines[0]
    issued_by = db.execute(
        "SELECT username FROM users WHERE user_id = ?", (first["user_id"],)
    ).fetchone()
    grand_total = sum(l["price"] * l["quantity"] for l in lines)

    return render_template(
        "stock_out_slip.html",
        request_id=request_id,
        date_out=first["date_out"],
        customer=first["customer"],
        lines=lines,
        grand_total=grand_total,
        issued_by=issued_by["username"] if issued_by else "—",
    )


@app.route("/stock-out/request/<int:request_id>/ris")
@login_required
def stock_out_ris(request_id):
    db = get_db()
    if session.get("role") == "User":
        # A 'User' may only print the RIS for stock issued against a request
        # that they themselves sent and that was approved - never anyone else's.
        owns = db.execute(
            "SELECT 1 FROM stock_requests WHERE requester_id = ? AND stockout_request_id = ? AND status = 'Approved'",
            (session["user_id"], request_id),
        ).fetchone()
        if not owns:
            flash("You can only print the RIS for your own approved requests.", "danger")
            return redirect(url_for("stock_out"))
    # Voided lines are kept on the form (marked VOIDED in Remarks) rather than
    # hidden, so the RIS can still be printed as a record of what happened.
    lines = db.execute(
        """SELECT so.*, p.product_name, p.barcode, p.unit
           FROM stock_out so
           JOIN products p ON p.product_id = so.product_id
           WHERE so.request_id = ?
           ORDER BY so.stockout_id""",
        (request_id,),
    ).fetchall()
    if not lines:
        flash("Stock out record not found.", "danger")
        return redirect(url_for("stock_out"))

    first = lines[0]
    any_voided = any(l["voided"] for l in lines)
    all_voided = all(l["voided"] for l in lines)
    issued_by = db.execute(
        "SELECT username FROM users WHERE user_id = ?", (first["user_id"],)
    ).fetchone()

    return render_template(
        "stock_out_ris.html",
        any_voided=any_voided,
        all_voided=all_voided,
        request_id=request_id,
        ris_no=f"SO-{request_id:06d}",
        date_out=first["date_out"],
        customer=first["customer"],
        lines=lines,
        issued_by=issued_by["username"] if issued_by else "—",
        entity_name="TESDA RTC",
        fund_cluster="02-06207535",
    )


@app.route("/stock-out/customer-report")
@login_required
def stock_out_customer_report():
    db = get_db()
    customer = request.args.get("customer", "").strip()
    start_date = request.args.get("start_date") or None
    end_date = request.args.get("end_date") or None

    if not customer:
        flash("Please choose a customer to generate a report.", "warning")
        return redirect(url_for("stock_out"))

    query = """SELECT so.*, p.product_name, p.barcode, p.price
               FROM stock_out so
               JOIN products p ON p.product_id = so.product_id
               WHERE so.customer = ? AND so.voided = 0"""
    params = [customer]
    if start_date:
        query += " AND so.date_out >= ?"
        params.append(start_date)
    if end_date:
        query += " AND so.date_out <= ?"
        params.append(end_date)
    query += " ORDER BY so.request_id, so.stockout_id"
    lines = db.execute(query, params).fetchall()

    if not lines:
        flash(f'No stock-out records found for "{customer}" in that range.', "warning")
        return redirect(url_for("stock_out"))

    grouped = []
    current_request_id = None
    for line in lines:
        if line["request_id"] != current_request_id:
            grouped.append({
                "request_id": line["request_id"],
                "date_out": line["date_out"],
                "lines": [],
                "subtotal": 0,
            })
            current_request_id = line["request_id"]
        grouped[-1]["lines"].append(line)
        grouped[-1]["subtotal"] += line["price"] * line["quantity"]

    grand_total = sum(g["subtotal"] for g in grouped)
    total_qty = sum(l["quantity"] for l in lines)

    return render_template(
        "customer_report.html",
        customer=customer,
        grouped=grouped,
        grand_total=grand_total,
        total_qty=total_qty,
        start_date=start_date,
        end_date=end_date,
        generated_date=_today_ph().isoformat(),
    )


# --------------------------------------------------------------------------
# User management (admin only)
# --------------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,50}$")
VALID_ROLES = ("Admin", "Staff", "User")
MIN_PASSWORD_LEN = 8


def _active_admin_count(db, excluding_user_id=None):
    query = "SELECT COUNT(*) FROM users WHERE role = 'Admin' AND is_active = 1"
    params = []
    if excluding_user_id is not None:
        query += " AND user_id != ?"
        params.append(excluding_user_id)
    return db.execute(query, params).fetchone()[0]


def _load_user_or_flash(db, user_id):
    user = db.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    if user is None:
        flash("That user no longer exists.", "danger")
    return user


@app.route("/users")
@admin_required
def manage_users():
    db = get_db()
    rows = db.execute(
        """SELECT u.user_id, u.username, u.role, u.is_active, u.must_change_password,
                  (SELECT MAX(created_at) FROM activity_log a
                    WHERE a.user_id = u.user_id AND a.action = 'login') AS last_login,
                  (SELECT COUNT(*) FROM stock_in WHERE user_id = u.user_id)
                  + (SELECT COUNT(*) FROM stock_out WHERE user_id = u.user_id)
                  + (SELECT COUNT(*) FROM price_history WHERE user_id = u.user_id) AS history_count
           FROM users u
           ORDER BY u.is_active DESC, u.role, u.username COLLATE NOCASE"""
    ).fetchall()
    return render_template("users.html", users=rows, min_password_len=MIN_PASSWORD_LEN)


@app.route("/users/add", methods=["POST"])
@admin_required
def add_user():
    db = get_db()
    username = request.form.get("username", "").strip()
    role = request.form.get("role", "Staff")
    password = request.form.get("password", "")

    if not USERNAME_RE.match(username):
        flash("Username must be 3-50 characters: letters, numbers, dot, dash or underscore.", "danger")
    elif role not in VALID_ROLES:
        flash("Please choose a valid role.", "danger")
    elif len(password) < MIN_PASSWORD_LEN:
        flash(f"Temporary password must be at least {MIN_PASSWORD_LEN} characters.", "danger")
    elif db.execute("SELECT 1 FROM users WHERE LOWER(username) = LOWER(?)", (username,)).fetchone():
        flash(f'The username "{username}" is already taken.', "warning")
    else:
        try:
            db.execute(
                "INSERT INTO users (username, password, role, must_change_password, is_active) "
                "VALUES (?, ?, ?, 1, 1)",
                (username, generate_password_hash(password), role),
            )
        except sqlite3.IntegrityError:
            flash(f'The username "{username}" is already taken.', "warning")
        else:
            log_activity(db, "user_add", f'{session["username"]} created {role} account "{username}"')
            flash(f'Account "{username}" created. They will be asked to choose their own password '
                  f"when they first log in.", "success")
    return redirect(url_for("manage_users"))


@app.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def change_user_role(user_id):
    db = get_db()
    user = _load_user_or_flash(db, user_id)
    if user is None:
        return redirect(url_for("manage_users"))

    new_role = request.form.get("role", "")
    if user_id == session["user_id"]:
        flash("You can't change your own role. Ask another administrator.", "warning")
    elif new_role not in VALID_ROLES:
        flash("Please choose a valid role.", "danger")
    elif new_role == user["role"]:
        flash("No change made.", "info")
    elif (user["role"] == "Admin" and user["is_active"]
          and _active_admin_count(db, excluding_user_id=user_id) < 1):
        flash("There must always be at least one active Administrator.", "danger")
    else:
        db.execute("UPDATE users SET role = ? WHERE user_id = ?", (new_role, user_id))
        log_activity(db, "user_role_change",
                     f'{session["username"]} changed "{user["username"]}" from {user["role"]} to {new_role}')
        flash(f'"{user["username"]}" is now {new_role}.', "success")
    return redirect(url_for("manage_users"))


@app.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@admin_required
def toggle_user_active(user_id):
    db = get_db()
    user = _load_user_or_flash(db, user_id)
    if user is None:
        return redirect(url_for("manage_users"))

    if user_id == session["user_id"]:
        flash("You can't deactivate your own account.", "warning")
    elif user["is_active"]:
        if user["role"] == "Admin" and _active_admin_count(db, excluding_user_id=user_id) < 1:
            flash("There must always be at least one active Administrator.", "danger")
        else:
            db.execute("UPDATE users SET is_active = 0 WHERE user_id = ?", (user_id,))
            log_activity(db, "user_deactivate", f'{session["username"]} deactivated "{user["username"]}"')
            flash(f'"{user["username"]}" has been deactivated and can no longer log in.', "info")
    else:
        db.execute("UPDATE users SET is_active = 1 WHERE user_id = ?", (user_id,))
        log_activity(db, "user_reactivate", f'{session["username"]} reactivated "{user["username"]}"')
        flash(f'"{user["username"]}" has been reactivated.', "success")
    return redirect(url_for("manage_users"))


@app.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    """A real, permanent delete. Stock In, Stock Out and Price History each
    store the acting person's name directly on the row (recorded_by_name /
    voided_by_name) at the moment it's recorded, rather than only looking it
    up live through the account -- so deleting the account afterwards has no
    effect on what any past record shows. That's also backfilled for rows
    that existed before this was added. Requests and notifications already
    kept their own copy of the name the same way."""
    db = get_db()
    user = _load_user_or_flash(db, user_id)
    if user is None:
        return redirect(url_for("manage_users"))

    if user_id == session["user_id"]:
        flash("You can't delete your own account.", "warning")
        return redirect(url_for("manage_users"))
    if user["role"] == "Admin" and user["is_active"] and _active_admin_count(db, excluding_user_id=user_id) < 1:
        flash("There must always be at least one active Administrator.", "danger")
        return redirect(url_for("manage_users"))

    username = user["username"]
    db.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
    log_activity(db, "user_delete", f'{session["username"]} permanently deleted account "{username}"')
    flash(f'"{username}" has been permanently deleted.', "success")
    return redirect(url_for("manage_users"))


@app.route("/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def reset_user_password(user_id):
    db = get_db()
    user = _load_user_or_flash(db, user_id)
    if user is None:
        return redirect(url_for("manage_users"))

    new_password = request.form.get("new_password", "")
    if user_id == session["user_id"]:
        flash("Use Change Password (bottom of the menu) for your own account.", "warning")
    elif len(new_password) < MIN_PASSWORD_LEN:
        flash(f"Temporary password must be at least {MIN_PASSWORD_LEN} characters.", "danger")
    else:
        db.execute(
            "UPDATE users SET password = ?, must_change_password = 1 WHERE user_id = ?",
            (generate_password_hash(new_password), user_id),
        )
        db.commit()
        # If they were locked out after too many wrong guesses, let them in now.
        suffix = f":{user['username'].lower()}"
        for key in [k for k in _login_attempts if k.endswith(suffix)]:
            _clear_login_attempts(key)
        log_activity(db, "user_password_reset",
                     f'{session["username"]} reset the password for "{user["username"]}"')
        flash(f'Password reset for "{user["username"]}". Give them the temporary password; '
              f"they'll be asked to choose a new one at next login.", "success")
    return redirect(url_for("manage_users"))


# --------------------------------------------------------------------------
# Activity Log (admin only) + Database Backup
# --------------------------------------------------------------------------
@app.route("/activity-log")
@admin_required
def activity_log():
    db = get_db()
    action_filter = request.args.get("action", "").strip()
    user_filter = request.args.get("user", "").strip()
    date_filter = request.args.get("date", "").strip()

    where = " WHERE 1=1"
    params = []
    if action_filter:
        where += " AND action = ?"
        params.append(action_filter)
    if user_filter:
        where += " AND username = ?"
        params.append(user_filter)
    if date_filter:
        where += " AND substr(created_at, 1, 10) = ?"
        params.append(date_filter)

    page, total_pages, total, offset = _paginate(
        db, "SELECT COUNT(*) FROM activity_log" + where, params, _page_arg(), LOG_PAGE_SIZE)
    rows = db.execute(
        "SELECT * FROM activity_log" + where + " ORDER BY log_id DESC LIMIT ? OFFSET ?",
        params + [LOG_PAGE_SIZE, offset],
    ).fetchall()
    actions = [r["action"] for r in db.execute("SELECT DISTINCT action FROM activity_log ORDER BY action").fetchall()]
    users = [r["username"] for r in db.execute(
        "SELECT DISTINCT username FROM activity_log WHERE username IS NOT NULL ORDER BY username"
    ).fetchall()]

    return render_template("activity_log.html", logs=rows, actions=actions, users=users,
                            action_filter=action_filter, user_filter=user_filter, date_filter=date_filter,
                            page=page, total_pages=total_pages, total_logs=total)


@app.route("/admin/backup")
@admin_required
def backup_database():
    db = get_db()
    db.commit()  # flush anything pending before copying the file
    if not os.path.exists(DB_PATH):
        flash("No database file found to back up.", "danger")
        return redirect(url_for("activity_log"))

    log_activity(db, "backup", f'{session.get("username", "system")} downloaded a database backup')
    timestamp = _now_ph().strftime("%Y-%m-%d_%H%M%S")
    filename = f"inventory_backup_{timestamp}.db"
    return send_file(DB_PATH, as_attachment=True, download_name=filename, mimetype="application/octet-stream")


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
@app.route("/reports")
@login_required
def reports():
    db = get_db()
    report_type = request.args.get("type", "daily")
    target_date = request.args.get("date", _today_ph().isoformat())
    month = request.args.get("month", _today_ph().strftime("%Y-%m"))

    context = {"report_type": report_type, "target_date": target_date, "month": month}

    if report_type == "daily":
        ins = db.execute(
            """SELECT p.product_name, si.quantity FROM stock_in si
               JOIN products p ON p.product_id = si.product_id
               WHERE si.date_received = ? AND si.voided = 0""",
            (target_date,),
        ).fetchall()
        outs = db.execute(
            """SELECT p.product_name, so.quantity, so.customer FROM stock_out so
               JOIN products p ON p.product_id = so.product_id
               WHERE so.date_out = ? AND so.voided = 0""",
            (target_date,),
        ).fetchall()
        context.update(ins=ins, outs=outs)

    elif report_type == "monthly":
        ins = db.execute(
            """SELECT p.product_name, SUM(si.quantity) total FROM stock_in si
               JOIN products p ON p.product_id = si.product_id
               WHERE strftime('%Y-%m', si.date_received) = ? AND si.voided = 0
               GROUP BY p.product_name ORDER BY total DESC""",
            (month,),
        ).fetchall()
        outs = db.execute(
            """SELECT p.product_name, SUM(so.quantity) total FROM stock_out so
               JOIN products p ON p.product_id = so.product_id
               WHERE strftime('%Y-%m', so.date_out) = ? AND so.voided = 0
               GROUP BY p.product_name ORDER BY total DESC""",
            (month,),
        ).fetchall()
        context.update(ins=ins, outs=outs)

    elif report_type == "movement":
        movement = db.execute(
            """SELECT p.product_name,
                      COALESCE((SELECT SUM(quantity) FROM stock_in WHERE product_id = p.product_id AND voided = 0), 0) total_in,
                      COALESCE((SELECT SUM(quantity) FROM stock_out WHERE product_id = p.product_id AND voided = 0), 0) total_out,
                      p.quantity current_qty
               FROM products p ORDER BY p.product_name"""
        ).fetchall()
        context.update(movement=movement)

    elif report_type == "value":
        rows = db.execute(
            """SELECT p.product_name, c.category_name, p.quantity, p.price,
                      (p.quantity * p.price) AS total_value
               FROM products p LEFT JOIN categories c ON c.category_id = p.category_id
               ORDER BY total_value DESC"""
        ).fetchall()
        grand_total = sum(r["total_value"] for r in rows) if rows else 0
        context.update(rows=rows, grand_total=grand_total)

    elif report_type == "lowstock":
        rows = db.execute(
            """SELECT p.product_name, c.category_name, p.quantity, p.reorder_level, s.supplier_name
               FROM products p LEFT JOIN categories c ON c.category_id = p.category_id
               LEFT JOIN suppliers s ON s.supplier_id = p.supplier_id
               WHERE p.quantity <= p.reorder_level ORDER BY p.quantity ASC"""
        ).fetchall()
        context.update(rows=rows)

    return render_template("reports.html", **context)


# --------------------------------------------------------------------------
# Simple JSON API (optional, useful for barcode lookups etc.)
# --------------------------------------------------------------------------
@app.route("/api/products/lookup")
@login_required
def api_product_lookup():
    barcode = request.args.get("barcode", "").strip()
    db = get_db()
    row = db.execute("SELECT * FROM products WHERE barcode = ?", (barcode,)).fetchone()
    if row:
        return jsonify(dict(row))
    return jsonify({"error": "not found"}), 404


# Run once at import time so the schema (and any migrations, like the
# request_id column) is applied whether the app is started directly with
# `python app.py` OR loaded by a WSGI server (e.g. PythonAnywhere), which
# only imports this module and never hits the __main__ block below.
init_db()

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
