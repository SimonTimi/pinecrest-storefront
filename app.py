"""Pinecrest Supply Co. - an online storefront built with Flask and SQLite.

v1: security controls from the group's user stories have been added. Each
control is tagged with its story ID in comments; docs/v1-security-changes.md
maps every acceptance criterion to the code that implements it.
"""
import datetime
import hmac
import logging
import os
import re
import sqlite3
import sys
import time
import traceback
import uuid
from functools import wraps

import pyotp
import qrcode
import qrcode.image.svg
from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.exceptions import HTTPException
from werkzeug.serving import WSGIRequestHandler

import payments
from security import config as sec_config
from security import validation as v
from security.audit_log import AuditLog
from security.card_crypto import CardCipher, CardDecryptError
from security.passwords import burn_time, hash_password, needs_rehash, policy_error, verify_password
from security.sessions import DatabaseSessionInterface, csrf_token, csrf_valid

# --------------------------------------------------------------------------
# Configuration and secrets (US-08 AC-1, AC-4)
# --------------------------------------------------------------------------
try:
    if os.environ.get("FLASK_DEBUG", "0").lower() in ("1", "true", "yes"):
        raise sec_config.ConfigError("debug mode was requested; it is disabled in this application")
    CONFIG = sec_config.load_config()
except sec_config.ConfigError as exc:
    _log_path = os.environ.get("SECURITY_LOG", os.path.join(sec_config.BASE_DIR, "data", "security.log"))
    AuditLog(_log_path).write("startup", "refused", reason=str(exc))
    sys.stderr.write(f"[pinecrest] Refusing to start: {exc}\n"
                     "Run `python generate_secrets.py` to create a .env file with random secrets.\n")
    raise SystemExit(1)

app = Flask(__name__)
app.debug = False
app.config.update(
    SECRET_KEY=CONFIG["SECRET_KEY"],
    DATABASE=CONFIG["DATABASE"],
    MAX_CONTENT_LENGTH=64 * 1024,
    PROPAGATE_EXCEPTIONS=False,
    TEMPLATES_AUTO_RELOAD=False,
)

CATEGORIES = ["Outdoor", "Kitchen", "Home", "Garden", "Tools"]
ORDER_STATUSES = ["paid", "shipped", "delivered", "cancelled"]
ROLES = ["customer", "staff", "admin"]
SORTS = {  # US-07 AC-2: user picks a key; only these fixed SQL fragments are ever used
    "name": "name",
    "price_asc": "price_cents",
    "price_desc": "price_cents DESC",
    "newest": "created_at DESC",
}

audit = AuditLog(CONFIG["SECURITY_LOG"])
card_cipher = CardCipher(CONFIG["CARD_KEY"])

# Full error details (with stack traces) go to a server-side file only (Mark - errors AC-1).
os.makedirs(os.path.dirname(CONFIG["SECURITY_LOG"]), exist_ok=True)
error_log = logging.getLogger("pinecrest.errors")
error_log.setLevel(logging.ERROR)
if not error_log.handlers:
    _fh = logging.FileHandler(os.path.join(os.path.dirname(CONFIG["SECURITY_LOG"]), "app-errors.log"))
    _fh.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    error_log.addHandler(_fh)
error_log.propagate = False


# --------------------------------------------------------------------------
# Database helpers (all queries parameterised - US-07 AC-2)
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        if exc is not None:
            db.rollback()  # Mark - errors AC-2: partial operations are rolled back
        db.close()


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur.lastrowid


def init_db(path=None):
    path = path or app.config["DATABASE"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path)
    with app.open_resource("schema.sql") as f:
        conn.executescript(f.read().decode("utf8"))
    from seed import seed
    seed(conn, hash_password, card_cipher)
    conn.commit()
    conn.close()


if not os.path.exists(app.config["DATABASE"]):
    init_db()

app.session_interface = DatabaseSessionInterface(get_db, CONFIG["HTTPS"])


@app.cli.command("init-db")
def init_db_command():
    """Recreate the database and load sample data."""
    init_db()
    print("Database initialised with sample data.")


@app.cli.command("load-product-images")
def load_product_images_command():
    """Point existing products at their photos in static/products/ (keeps all other data)."""
    from seed import PRODUCT_IMAGES, image_path
    conn = sqlite3.connect(app.config["DATABASE"])
    updated = 0
    for name in PRODUCT_IMAGES:
        cur = conn.execute("UPDATE products SET image_url = ? WHERE name = ? AND (image_url IS NULL OR image_url = '')",
                           (image_path(name), name))
        updated += cur.rowcount
    conn.commit()
    conn.close()
    print(f"Updated {updated} product(s) with photos.")


@app.cli.command("verify-logs")
def verify_logs_command():
    """Check the security log's hash chain for tampering."""
    ok, count, problem = audit.verify_chain()
    print(f"{count} entries verified - chain intact." if ok else f"TAMPERING DETECTED: {problem}")
    sys.exit(0 if ok else 1)


# --------------------------------------------------------------------------
# Request context, security logging, CSRF (US-06 AC-4) and headers (US-08 AC-2)
# --------------------------------------------------------------------------
def client_ip():
    return request.remote_addr or "unknown"


def security_event(event, outcome, user_id=None, **details):
    """Write a structured security event (Mark - logging AC-1)."""
    try:
        uid = user_id if user_id is not None else session.get("user_id")
    except Exception:
        uid = user_id
    return audit.write(event, outcome, user_id=uid, ip=client_ip(),
                       endpoint=f"{request.method} {request.path}",
                       request_id=getattr(g, "request_id", None), **details)


CSRF_EXEMPT = {"csp_report"}


@app.before_request
def before_request():
    g.request_id = uuid.uuid4().hex
    if getattr(session, "expired", False):
        security_event("session", "expired")
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.endpoint not in CSRF_EXEMPT:
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not csrf_valid(session, submitted):
            security_event("csrf", "rejected")
            abort(403)


# v2 (ZAP 10055 "CSP: Wildcard Directive"): img-src no longer allows any https: host, since product
# images are now local files only. v2 (ZAP 10055 "CSP: Notices"): report-to added for current
# browsers; report-uri kept as the fallback for browsers without the Reporting API.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; "
       "form-action 'self'; frame-ancestors 'none'; report-uri /csp-report; report-to csp-endpoint")
REPORTING_ENDPOINTS = 'csp-endpoint="/csp-report"'
MAX_CSP_REPORTS = 10  # per request, so one POST can't flood the security log


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["Reporting-Endpoints"] = REPORTING_ENDPOINTS
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    if CONFIG["HTTPS"]:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Request-ID"] = getattr(g, "request_id", "")
    return resp


@app.route("/csp-report", methods=["POST"])
def csp_report():
    """Browsers post CSP violations here (US-08 AC-3)."""
    data = request.get_json(force=True, silent=True) or {}
    if isinstance(data, list):
        # report-to (Reporting API): a list of {"type": "csp-violation", "body": {...}} with camelCase keys
        reports = [r.get("body") for r in data[:MAX_CSP_REPORTS]
                   if isinstance(r, dict) and r.get("type") == "csp-violation"]
    elif isinstance(data, dict):
        reports = [data.get("csp-report", data)]  # report-uri: {"csp-report": {...}} with hyphenated keys
    else:
        reports = []
    for report in reports:
        if isinstance(report, dict):
            security_event("csp_violation", "blocked",
                           directive=report.get("violated-directive") or report.get("effective-directive")
                           or report.get("effectiveDirective"),
                           blocked=report.get("blocked-uri") or report.get("blockedURL"),
                           page=report.get("document-uri") or report.get("documentURL"))
    return "", 204


# --------------------------------------------------------------------------
# Authentication helpers (US-03 AC-2/AC-3: role always read from the database)
# --------------------------------------------------------------------------
def current_user():
    if "user" in g:
        return g.user
    uid = session.get("user_id")
    user = None
    if uid is not None:
        user = query("SELECT * FROM users WHERE id = ?", (uid,), one=True)
        if user is None:
            session.destroy()
    g.user = user
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        try:
            user = current_user()
        except Exception:  # Mark - errors AC-2: fail closed if the check itself breaks
            security_event("authz_check", "error_denied")
            abort(403)
        if user is None:
            flash("Please log in to continue.", "info")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            try:
                allowed = current_user()["role"] in roles
            except Exception:
                security_event("authz_check", "error_denied")
                allowed = False
            if not allowed:
                security_event("access_denied", "denied", reason="role", required=list(roles))
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


staff_required = role_required("staff", "admin")
admin_required = role_required("admin")


def is_staff(user):
    return user is not None and user["role"] in ("staff", "admin")


OWNED_TABLES = frozenset({"addresses", "cards", "cart_items", "reviews", "orders"})


def owned_or_404(table, object_id):
    """US-02: fetch a row only if it belongs to the logged-in user (ID + owner in one query)."""
    if table not in OWNED_TABLES:  # fixed allow-list: table names are never user input
        raise ValueError(f"unexpected table {table!r}")
    row = query(f"SELECT * FROM {table} WHERE id = ? AND user_id = ?",
                (object_id, current_user()["id"]), one=True)
    if row is None:
        security_event("access_denied", "denied", reason="not_owner_or_missing",
                       object=table, object_id=object_id)
        abort(404)
    return row


@app.context_processor
def inject_globals():
    try:
        user = current_user()
        count = 0
        if user:
            count = query("SELECT COALESCE(SUM(quantity), 0) AS n FROM cart_items WHERE user_id = ?",
                          (user["id"],), one=True)["n"]
    except Exception:
        user, count = None, 0
    return {"user": user, "cart_count": count, "categories": CATEGORIES,
            "csrf_token": lambda: csrf_token(session)}


@app.template_filter("money")
def money(cents):
    return "€{:,.2f}".format((cents or 0) / 100)


# --------------------------------------------------------------------------
# Catalogue
# --------------------------------------------------------------------------
@app.route("/")
def index():
    q = v.text(request.args.get("q", ""), "Search", 0, 100)
    category = request.args.get("category", "")
    if category:
        v.choice(category, "Category", CATEGORIES)
    sort = request.args.get("sort", "name")
    v.choice(sort, "Sort", SORTS)

    sql = "SELECT * FROM products WHERE active = 1"
    args = []
    if q:
        sql += " AND (name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\')"
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        args += [like, like]
    if category:
        sql += " AND category = ?"
        args.append(category)
    sql += " ORDER BY " + SORTS[sort]
    products = query(sql, args)
    return render_template("index.html", products=products, q=q, category=category, sort=sort)


@app.route("/product/<int:product_id>")
def product(product_id):
    p = query("SELECT * FROM products WHERE id = ?", (product_id,), one=True)
    if p is None or (not p["active"] and not is_staff(current_user())):
        abort(404)
    reviews = query("""SELECT r.*, u.name AS author FROM reviews r
                       JOIN users u ON u.id = r.user_id
                       WHERE r.product_id = ? ORDER BY r.created_at DESC""", (product_id,))
    avg = query("SELECT AVG(rating) AS a FROM reviews WHERE product_id = ?", (product_id,), one=True)["a"]
    return render_template("product.html", p=p, reviews=reviews, avg=avg)


def active_product_or_404(product_id):
    p = query("SELECT * FROM products WHERE id = ? AND active = 1", (product_id,), one=True)
    if p is None:
        abort(404)
    return p


@app.route("/product/<int:product_id>/review", methods=["POST"])
@login_required
def add_review(product_id):
    active_product_or_404(product_id)
    rating = v.integer(request.form.get("rating"), "Rating", 1, 5)
    body = v.free_text(request.form.get("body"), "Review", 1, 2000)
    execute("INSERT INTO reviews (product_id, user_id, rating, body) VALUES (?, ?, ?, ?)",
            (product_id, current_user()["id"], rating, body))
    flash("Thanks for your review!", "success")
    return redirect(url_for("product", product_id=product_id))


@app.route("/review/<int:review_id>/edit", methods=["GET", "POST"])
@login_required
def edit_review(review_id):
    r = owned_or_404("reviews", review_id)
    if request.method == "POST":
        rating = v.integer(request.form.get("rating"), "Rating", 1, 5)
        body = v.free_text(request.form.get("body"), "Review", 1, 2000)
        execute("UPDATE reviews SET rating = ?, body = ? WHERE id = ? AND user_id = ?",
                (rating, body, review_id, current_user()["id"]))
        flash("Review updated.", "success")
        return redirect(url_for("product", product_id=r["product_id"]))
    return render_template("review_edit.html", r=r)


@app.route("/review/<int:review_id>/delete", methods=["POST"])
@login_required
def delete_review(review_id):
    r = owned_or_404("reviews", review_id)
    execute("DELETE FROM reviews WHERE id = ? AND user_id = ?", (review_id, current_user()["id"]))
    flash("Review deleted.", "success")
    return redirect(url_for("product", product_id=r["product_id"]))


# --------------------------------------------------------------------------
# Authentication (US-05) and sessions (US-06)
# --------------------------------------------------------------------------
LOGIN_WINDOW = datetime.timedelta(minutes=15)
ACCOUNT_LIMIT = 5
IP_LIMIT = 20
MFA_PENDING_TTL = datetime.timedelta(minutes=5)


def _utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def _locked_until(column, value, limit):
    """Lock for 15 minutes after `limit` failures fall within any 15-minute window."""
    since = (_utcnow() - 2 * LOGIN_WINDOW).isoformat()
    times = [datetime.datetime.fromisoformat(r["created_at"]) for r in
             query(f"SELECT created_at FROM login_attempts WHERE {column} = ? AND created_at > ? "
                   "ORDER BY created_at", (value, since))]
    until = None
    for i in range(limit - 1, len(times)):
        if times[i] - times[i - limit + 1] <= LOGIN_WINDOW:
            candidate = times[i] + LOGIN_WINDOW
            until = candidate if until is None or candidate > until else until
    return until if until and until > _utcnow() else None


def login_throttled(account, ip):
    return _locked_until("account", account, ACCOUNT_LIMIT) or _locked_until("ip", ip, IP_LIMIT)


def record_login_failure(account, ip):
    execute("INSERT INTO login_attempts (account, ip, created_at) VALUES (?, ?, ?)",
            (account, ip, _utcnow().isoformat()))


def complete_login(user, next_url=None):
    session.clear()
    session.rotate()  # US-06 AC-1: new random session ID after login
    session["user_id"] = user["id"]
    execute("DELETE FROM login_attempts WHERE account = ?", (user["email"],))
    security_event("login", "success", user_id=user["id"])
    flash(f"Welcome back, {user['name']}!", "success")
    return redirect(next_url or url_for("index"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = v.text(request.form.get("name"), "Full name", 1, 100)
        email = v.email(request.form.get("email"))
        password = request.form.get("password", "")
        problem = policy_error(password, email=email)
        if problem:
            security_event("validation", "rejected", field="password", reason="policy")
            flash(problem, "error")
            return render_template("register.html"), 400
        if query("SELECT id FROM users WHERE email = ?", (email,), one=True):
            flash("An account with that email already exists.", "error")
            return render_template("register.html"), 400
        uid = execute("INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)",
                      (email, hash_password(password), name))
        security_event("register", "success", user_id=uid)
        return complete_login(query("SELECT * FROM users WHERE id = ?", (uid,), one=True))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    next_url = v.safe_next(request.args.get("next"))
    if request.method == "POST":
        account = (request.form.get("email") or "").strip().lower()[:254]
        password = request.form.get("password", "")
        ip = client_ip()

        if login_throttled(account, ip):  # US-05 AC-3
            security_event("login", "throttled", account=account)
            flash("Too many failed attempts. Please wait 15 minutes and try again.", "error")
            return render_template("login.html"), 429

        user = query("SELECT * FROM users WHERE email = ?", (account,), one=True) if account else None
        if user is not None and len(password) <= 1024:
            ok = verify_password(user["password_hash"], password)
        else:
            burn_time(password[:1024])  # US-05 AC-4: same work whether or not the email exists
            ok = False

        if not ok:
            record_login_failure(account, ip)
            security_event("login", "failure", account=account)
            flash("Invalid email or password.", "error")
            return render_template("login.html"), 401

        if needs_rehash(user["password_hash"]):
            execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), user["id"]))

        if user["role"] in ("staff", "admin"):  # US-05 AC-5: second factor required
            session.clear()
            session.rotate()
            session["mfa_pending"] = {"user_id": user["id"], "started": _utcnow().isoformat(),
                                      "next": next_url}
            security_event("login", "password_ok_mfa_required", user_id=user["id"])
            return redirect(url_for("mfa_verify" if user["mfa_secret"] else "mfa_enroll"))
        return complete_login(user, next_url)
    return render_template("login.html")


def pending_mfa_user():
    pending = session.get("mfa_pending")
    if not pending:
        return None
    started = datetime.datetime.fromisoformat(pending["started"])
    if _utcnow() - started > MFA_PENDING_TTL:
        session.pop("mfa_pending", None)
        session.pop("mfa_enroll_secret", None)
        return None
    return query("SELECT * FROM users WHERE id = ?", (pending["user_id"],), one=True)


def totp_matching_step(secret, code, last_step):
    """Return the accepted time-step, or None. Rejects reused codes (step <= last_step)."""
    if not re.fullmatch(r"\d{6}", code or ""):
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for step in (now_step - 1, now_step, now_step + 1):
        if step > last_step and hmac.compare_digest(totp.at(step * 30), code):
            return step
    return None


def _mfa_attempt(user, secret, last_step):
    """Shared code-check for enrol/verify; failures count towards the login limit."""
    ip = client_ip()
    if login_throttled(user["email"], ip):
        security_event("mfa", "throttled", user_id=user["id"])
        flash("Too many failed attempts. Please wait 15 minutes and try again.", "error")
        return None, 429
    step = totp_matching_step(secret, request.form.get("code", "").strip(), last_step)
    if step is None:
        record_login_failure(user["email"], ip)
        security_event("mfa", "failure", user_id=user["id"])
        flash("That code is invalid or has already been used.", "error")
        return None, 401
    return step, 200


@app.route("/mfa/verify", methods=["GET", "POST"])
def mfa_verify():
    user = pending_mfa_user()
    if user is None:
        flash("Please log in to continue.", "info")
        return redirect(url_for("login"))
    if not user["mfa_secret"]:
        return redirect(url_for("mfa_enroll"))
    if request.method == "POST":
        step, status = _mfa_attempt(user, user["mfa_secret"], user["mfa_last_step"])
        if step is None:
            return render_template("mfa_verify.html"), status
        execute("UPDATE users SET mfa_last_step = ? WHERE id = ?", (step, user["id"]))
        security_event("mfa", "success", user_id=user["id"])
        return complete_login(user, session.get("mfa_pending", {}).get("next"))
    return render_template("mfa_verify.html")


@app.route("/mfa/enroll", methods=["GET", "POST"])
def mfa_enroll():
    user = pending_mfa_user()
    if user is None:
        flash("Please log in to continue.", "info")
        return redirect(url_for("login"))
    if user["mfa_secret"]:
        return redirect(url_for("mfa_verify"))
    secret = session.get("mfa_enroll_secret")
    if not secret:
        secret = pyotp.random_base32()
        session["mfa_enroll_secret"] = secret
    if request.method == "POST":
        step, status = _mfa_attempt(user, secret, 0)
        if step is None:
            return render_template("mfa_enroll.html", secret=secret), status
        execute("UPDATE users SET mfa_secret = ?, mfa_last_step = ? WHERE id = ?", (secret, step, user["id"]))
        security_event("mfa", "enrolled", user_id=user["id"])
        return complete_login(user, session.get("mfa_pending", {}).get("next"))
    return render_template("mfa_enroll.html", secret=secret)


@app.route("/mfa/qr.svg")
def mfa_qr():
    user = pending_mfa_user()
    secret = session.get("mfa_enroll_secret")
    if user is None or not secret or user["mfa_secret"]:
        abort(404)
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="Pinecrest Supply Co.")
    svg = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).to_string()
    return Response(svg, mimetype="image/svg+xml")


@app.route("/logout", methods=["POST"])  # US-06 AC-4: GET never changes state
def logout():
    security_event("logout", "success")
    session.destroy()  # US-06 AC-3: invalidated on the server
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# --------------------------------------------------------------------------
# Cart
# --------------------------------------------------------------------------
MAX_QTY = 99


def cart_lines(user_id):
    return query("""SELECT c.id, c.quantity, p.id AS product_id, p.name, p.price_cents, p.stock,
                           p.category, p.image_url, c.quantity * p.price_cents AS line_cents
                    FROM cart_items c JOIN products p ON p.id = c.product_id
                    WHERE c.user_id = ? AND p.active = 1""", (user_id,))


@app.route("/cart")
@login_required
def cart():
    lines = cart_lines(current_user()["id"])
    total = sum(l["line_cents"] for l in lines)
    return render_template("cart.html", lines=lines, total=total)


@app.route("/cart/add", methods=["POST"])
@login_required
def cart_add():
    uid = current_user()["id"]
    product_id = v.integer(request.form.get("product_id"), "Product", 1, 10**9)
    qty = v.integer(request.form.get("quantity", "1"), "Quantity", 1, MAX_QTY)
    product = active_product_or_404(product_id)
    existing = query("SELECT * FROM cart_items WHERE user_id = ? AND product_id = ?",
                     (uid, product_id), one=True)
    # v2 (T-07-1l): the cart total for a product may not exceed the stock left
    in_cart = existing["quantity"] if existing else 0
    if in_cart + qty > product["stock"]:
        raise v.ValidationError("Quantity", f"Only {product['stock']} left in stock.")
    if existing:
        v.integer(str(existing["quantity"] + qty), "Quantity", 1, MAX_QTY)
        execute("UPDATE cart_items SET quantity = quantity + ? WHERE id = ? AND user_id = ?",
                (qty, existing["id"], uid))
    else:
        execute("INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?, ?, ?)",
                (uid, product_id, qty))
    flash("Added to cart.", "success")
    return redirect(v.safe_next(request.form.get("next")) or url_for("cart"))


@app.route("/cart/<int:item_id>/update", methods=["POST"])
@login_required
def cart_update(item_id):
    item = owned_or_404("cart_items", item_id)
    qty = v.integer(request.form.get("quantity"), "Quantity", 0, MAX_QTY)
    uid = current_user()["id"]
    # v2 (T-07-1l): a new cart quantity may not exceed the stock left
    stock = query("SELECT stock FROM products WHERE id = ?", (item["product_id"],), one=True)["stock"]
    if qty > stock:
        raise v.ValidationError("Quantity", f"Only {stock} left in stock.")
    if qty == 0:
        execute("DELETE FROM cart_items WHERE id = ? AND user_id = ?", (item_id, uid))
    else:
        execute("UPDATE cart_items SET quantity = ? WHERE id = ? AND user_id = ?", (qty, item_id, uid))
    return redirect(url_for("cart"))


@app.route("/cart/<int:item_id>/remove", methods=["POST"])
@login_required
def cart_remove(item_id):
    owned_or_404("cart_items", item_id)
    execute("DELETE FROM cart_items WHERE id = ? AND user_id = ?", (item_id, current_user()["id"]))
    return redirect(url_for("cart"))


# --------------------------------------------------------------------------
# Checkout & orders
# --------------------------------------------------------------------------
def format_address(a):
    parts = [a["line1"], a["line2"], a["city"], a["county"], a["postcode"], a["country"]]
    return ", ".join(p for p in parts if p)


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    user = current_user()
    lines = cart_lines(user["id"])
    if not lines:
        flash("Your cart is empty.", "info")
        return redirect(url_for("cart"))
    total = sum(l["line_cents"] for l in lines)
    addresses = query("SELECT * FROM addresses WHERE user_id = ?", (user["id"],))
    cards = query("SELECT id, brand, last4, exp_month, exp_year FROM cards WHERE user_id = ?", (user["id"],))

    if request.method == "POST":
        # v2 (T-07-1l): check stock before any payment is taken
        for l in lines:
            if l["quantity"] > l["stock"]:
                raise v.ValidationError("Quantity", f"Only {l['stock']} of {l['name']} left in stock.")
        # US-02 AC-2: address and saved card must belong to this user, before any payment
        address_id = v.integer(request.form.get("address_id"), "Shipping address", 1, 10**9)
        address = owned_or_404("addresses", address_id)

        this_year = datetime.date.today().year
        choice_ = request.form.get("card_id", "new")
        if choice_ == "new":
            holder = v.text(request.form.get("cardholder"), "Name on card", 1, 100)
            number = v.card_number(request.form.get("card_number"))
            exp_m = v.integer(request.form.get("exp_month"), "Expiry month", 1, 12)
            exp_y_raw = (request.form.get("exp_year") or "").strip()
            if re.fullmatch(r"\d{2}", exp_y_raw):
                exp_y_raw = "20" + exp_y_raw
            exp_y = v.integer(exp_y_raw, "Expiry year", this_year, this_year + 20)
            cvv = v.cvv(request.form.get("cvv"))
        else:
            card_id = v.integer(choice_, "Saved card", 1, 10**9)
            card = owned_or_404("cards", card_id)
            cvv = v.cvv(request.form.get("saved_cvv"))  # US-04 AC-1: CVV re-entered, never stored
            try:
                number = card_cipher.decrypt(card["number_enc"], user["id"])
            except CardDecryptError:
                security_event("card_decrypt", "integrity_failure", card_id=card_id)
                flash("That saved card can't be used. Please remove it and enter the card again.", "error")
                return redirect(url_for("checkout"))
            holder, exp_m, exp_y = card["cardholder"], card["exp_month"], card["exp_year"]

        result = payments.charge(number, exp_m, exp_y, cvv, total)
        if not result.approved:
            security_event("payment", "declined", reason=result.message, card_last4=number[-4:])
            flash(f"Payment failed: {result.message}", "error")
            return redirect(url_for("checkout"))

        db = get_db()
        try:  # single transaction: all of the order is saved, or none of it
            if choice_ == "new" and request.form.get("save_card"):
                db.execute("""INSERT INTO cards (user_id, cardholder, number_enc, last4, exp_month, exp_year, brand)
                              VALUES (?, ?, ?, ?, ?, ?, ?)""",
                           (user["id"], holder, card_cipher.encrypt(number, user["id"]), number[-4:],
                            exp_m, exp_y, payments.card_brand(number)))
            cur = db.execute("""INSERT INTO orders (user_id, shipping_address, total_cents, payment_ref, card_last4)
                                VALUES (?, ?, ?, ?, ?)""",
                             (user["id"], format_address(address), total, result.reference, number[-4:]))
            order_id = cur.lastrowid
            for l in lines:
                db.execute("""INSERT INTO order_items (order_id, product_id, name, unit_price_cents, quantity)
                              VALUES (?, ?, ?, ?, ?)""",
                           (order_id, l["product_id"], l["name"], l["price_cents"], l["quantity"]))
                # v2 (T-07-1l): only reduce stock if enough is left; otherwise cancel the whole order
                cur_stock = db.execute("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?",
                                       (l["quantity"], l["product_id"], l["quantity"]))
                if cur_stock.rowcount == 0:
                    raise v.ValidationError("Quantity", f"{l['name']} no longer has enough stock.")
            db.execute("DELETE FROM cart_items WHERE user_id = ?", (user["id"],))
            db.commit()
        except Exception:
            db.rollback()
            raise
        del number, cvv
        security_event("payment", "approved", order_id=order_id, amount_cents=total)
        flash("Payment approved - thank you for your order!", "success")
        return redirect(url_for("order_detail", order_id=order_id))

    return render_template("checkout.html", lines=lines, total=total, addresses=addresses, cards=cards)


def order_for_viewer(order_id):
    """Customers see only their own orders; staff/admin can see any (US-02 AC-1)."""
    user = current_user()
    order = query("""SELECT o.*, u.name AS customer, u.email AS customer_email
                     FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?""",
                  (order_id,), one=True)
    if order is None or (order["user_id"] != user["id"] and not is_staff(user)):
        security_event("access_denied", "denied", reason="not_owner_or_missing", object="orders",
                       object_id=order_id)
        abort(404)
    return order


@app.route("/orders")
@login_required
def orders():
    rows = query("SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC", (current_user()["id"],))
    return render_template("orders.html", orders=rows)


@app.route("/orders/<int:order_id>")
@login_required
def order_detail(order_id):
    order = order_for_viewer(order_id)
    items = query("SELECT * FROM order_items WHERE order_id = ?", (order_id,))
    return render_template("order_detail.html", order=order, items=items)


@app.route("/orders/<int:order_id>/cancel", methods=["POST"])
@login_required
def cancel_order(order_id):
    order = owned_or_404("orders", order_id)
    if order["status"] != "paid":
        flash("Only orders that have not shipped can be cancelled.", "error")
    else:
        execute("UPDATE orders SET status = 'cancelled' WHERE id = ? AND user_id = ?",
                (order_id, current_user()["id"]))
        security_event("order", "cancelled", order_id=order_id)
        flash("Order cancelled. A refund has been issued to your card.", "success")
    return redirect(url_for("order_detail", order_id=order_id))


# --------------------------------------------------------------------------
# Account
# --------------------------------------------------------------------------
PROFILE_FIELDS = {"name", "email", "phone"}  # US-03 AC-1 allow-list


@app.route("/account")
@login_required
def account():
    uid = current_user()["id"]
    addresses = query("SELECT * FROM addresses WHERE user_id = ?", (uid,))
    cards = query("SELECT id, cardholder, brand, last4, exp_month, exp_year FROM cards WHERE user_id = ?", (uid,))
    return render_template("account/account.html", addresses=addresses, cards=cards)


@app.route("/account/profile", methods=["POST"])
@login_required
def update_profile():
    user = current_user()
    extra = sorted(set(request.form) - PROFILE_FIELDS - {"csrf_token"})
    if extra:  # US-03 AC-1: extra fields ignored and logged
        security_event("mass_assignment", "blocked", fields=extra)
    name = v.text(request.form.get("name"), "Full name", 1, 100)
    email = v.email(request.form.get("email"))
    phone = v.text(request.form.get("phone"), "Phone", 0, 20, pattern=v.PHONE_RE)
    if email != user["email"] and query("SELECT id FROM users WHERE email = ?", (email,), one=True):
        flash("That email address is already in use.", "error")
        return redirect(url_for("account"))
    execute("UPDATE users SET name = ?, email = ?, phone = ? WHERE id = ?", (name, email, phone, user["id"]))
    flash("Profile updated.", "success")
    return redirect(url_for("account"))


@app.route("/account/password", methods=["POST"])
@login_required
def change_password():
    user = current_user()
    new = request.form.get("new_password", "")
    if new != request.form.get("confirm_password", ""):
        flash("Passwords do not match.", "error")
        return redirect(url_for("account"))
    problem = policy_error(new, email=user["email"])
    if problem:
        security_event("validation", "rejected", field="new_password", reason="policy")
        flash(problem, "error")
        return redirect(url_for("account"))
    execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new), user["id"]))
    session.rotate()
    security_event("password_change", "success")
    flash("Password changed.", "success")
    return redirect(url_for("account"))


def address_form_values():
    f = request.form
    return (
        v.text(f.get("label"), "Label", 1, 50),
        v.text(f.get("line1"), "Address line 1", 1, 100),
        v.text(f.get("line2"), "Address line 2", 0, 100),
        v.text(f.get("city"), "City / town", 1, 60),
        v.text(f.get("county"), "County", 0, 60),
        v.text(f.get("postcode"), "Eircode / postcode", 0, 10, pattern=v.POSTCODE_RE),
        v.text(f.get("country"), "Country", 1, 60),
    )


@app.route("/account/addresses/new", methods=["GET", "POST"])
@login_required
def address_new():
    next_url = v.safe_next(request.args.get("next"))
    if request.method == "POST":
        execute("""INSERT INTO addresses (user_id, label, line1, line2, city, county, postcode, country)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", (current_user()["id"], *address_form_values()))
        flash("Address saved.", "success")
        return redirect(next_url or url_for("account"))
    return render_template("account/address_form.html", a=None)


@app.route("/account/addresses/<int:address_id>/edit", methods=["GET", "POST"])
@login_required
def address_edit(address_id):
    a = owned_or_404("addresses", address_id)
    if request.method == "POST":
        execute("""UPDATE addresses SET label = ?, line1 = ?, line2 = ?, city = ?, county = ?, postcode = ?,
                   country = ? WHERE id = ? AND user_id = ?""",
                (*address_form_values(), address_id, current_user()["id"]))
        flash("Address updated.", "success")
        return redirect(url_for("account"))
    return render_template("account/address_form.html", a=a)


@app.route("/account/addresses/<int:address_id>/delete", methods=["POST"])
@login_required
def address_delete(address_id):
    owned_or_404("addresses", address_id)
    execute("DELETE FROM addresses WHERE id = ? AND user_id = ?", (address_id, current_user()["id"]))
    flash("Address removed.", "success")
    return redirect(url_for("account"))


@app.route("/account/cards/<int:card_id>/delete", methods=["POST"])
@login_required
def card_delete(card_id):
    owned_or_404("cards", card_id)
    execute("DELETE FROM cards WHERE id = ? AND user_id = ?", (card_id, current_user()["id"]))
    security_event("card", "deleted", card_id=card_id)
    flash("Card removed.", "success")
    return redirect(url_for("account"))


# --------------------------------------------------------------------------
# JSON API (used by the account page)
# --------------------------------------------------------------------------
@app.route("/api/users/<int:user_id>")
@login_required
def api_user(user_id):
    user = current_user()
    if user_id != user["id"] and user["role"] != "admin":
        security_event("access_denied", "denied", reason="not_owner_or_missing", object="users",
                       object_id=user_id)
        return jsonify(error="not found"), 404
    u = query("SELECT id, name, role, created_at FROM users WHERE id = ?", (user_id,), one=True)
    if u is None:
        return jsonify(error="not found"), 404
    return jsonify(dict(u))


@app.route("/api/orders/<int:order_id>")
@login_required
def api_order(order_id):
    o = order_for_viewer(order_id)
    items = query("SELECT name, unit_price_cents, quantity FROM order_items WHERE order_id = ?", (order_id,))
    order = {k: o[k] for k in ("id", "status", "total_cents", "card_last4", "created_at", "shipping_address")}
    return jsonify(order=order, items=[dict(i) for i in items])


# --------------------------------------------------------------------------
# Staff / admin back office
# --------------------------------------------------------------------------
@app.route("/admin")
@staff_required
def admin_dashboard():
    stats = {
        "orders": query("SELECT COUNT(*) AS n FROM orders", one=True)["n"],
        "revenue": query("SELECT COALESCE(SUM(total_cents),0) AS n FROM orders WHERE status != 'cancelled'", one=True)["n"],
        "customers": query("SELECT COUNT(*) AS n FROM users WHERE role = 'customer'", one=True)["n"],
        "low_stock": query("SELECT COUNT(*) AS n FROM products WHERE stock < 5 AND active = 1", one=True)["n"],
    }
    recent = query("""SELECT o.*, u.name AS customer FROM orders o JOIN users u ON u.id = o.user_id
                      ORDER BY o.created_at DESC LIMIT 5""")
    return render_template("admin/dashboard.html", stats=stats, recent=recent)


@app.route("/admin/products")
@staff_required
def admin_products():
    return render_template("admin/products.html", products=query("SELECT * FROM products ORDER BY id"))


def product_form_values():
    f = request.form
    return (v.text(f.get("name"), "Name", 1, 120),
            v.free_text(f.get("description"), "Description", 0, 2000),
            v.money_to_cents(f.get("price"), "Price"),
            v.integer(f.get("stock", "0"), "Stock", 0, 100000),
            v.choice(f.get("category"), "Category", CATEGORIES),
            v.image_url(f.get("image_url"), "Image URL"),
            1 if f.get("active") else 0)


@app.route("/admin/products/new", methods=["GET", "POST"])
@staff_required
def admin_product_new():
    if request.method == "POST":
        pid = execute("""INSERT INTO products (name, description, price_cents, stock, category, image_url, active)
                         VALUES (?, ?, ?, ?, ?, ?, ?)""", product_form_values())
        security_event("admin_action", "success", action="product_create", product_id=pid)
        flash("Product created.", "success")
        return redirect(url_for("admin_products"))
    return render_template("admin/product_form.html", p=None)


@app.route("/admin/products/<int:product_id>/edit", methods=["GET", "POST"])
@staff_required
def admin_product_edit(product_id):
    p = query("SELECT * FROM products WHERE id = ?", (product_id,), one=True)
    if p is None:
        abort(404)
    if request.method == "POST":
        execute("""UPDATE products SET name=?, description=?, price_cents=?, stock=?, category=?,
                   image_url=?, active=? WHERE id=?""", (*product_form_values(), product_id))
        security_event("admin_action", "success", action="product_update", product_id=product_id)
        flash("Product updated.", "success")
        return redirect(url_for("admin_products"))
    return render_template("admin/product_form.html", p=p)


@app.route("/admin/products/<int:product_id>/delete", methods=["POST"])
@staff_required
def admin_product_delete(product_id):
    execute("DELETE FROM products WHERE id = ?", (product_id,))
    security_event("admin_action", "success", action="product_delete", product_id=product_id)
    flash("Product deleted.", "success")
    return redirect(url_for("admin_products"))


@app.route("/admin/orders")
@staff_required
def admin_orders():
    status = request.args.get("status", "")
    sql = "SELECT o.*, u.name AS customer FROM orders o JOIN users u ON u.id = o.user_id"
    args = ()
    if status:
        v.choice(status, "Status", ORDER_STATUSES)
        sql += " WHERE o.status = ?"
        args = (status,)
    rows = query(sql + " ORDER BY o.created_at DESC", args)
    return render_template("admin/orders.html", orders=rows, status=status, statuses=ORDER_STATUSES)


@app.route("/admin/orders/<int:order_id>/status", methods=["POST"])
@staff_required
def admin_order_status(order_id):
    status = v.choice(request.form.get("status"), "Status", ORDER_STATUSES)  # US-03 AC-4
    if query("SELECT id FROM orders WHERE id = ?", (order_id,), one=True) is None:
        abort(404)
    execute("UPDATE orders SET status = ? WHERE id = ?", (status, order_id))
    security_event("admin_action", "success", action="order_status", order_id=order_id, status=status)
    flash(f"Order #{order_id} updated.", "success")
    return redirect(url_for("admin_orders"))


@app.route("/admin/users")
@admin_required
def admin_users():
    rows = query("""SELECT u.id, u.name, u.email, u.role, u.created_at, u.mfa_secret IS NOT NULL AS mfa,
                    (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS order_count
                    FROM users u ORDER BY u.id""")
    return render_template("admin/users.html", users=rows, roles=ROLES)


@app.route("/admin/users/<int:user_id>/role", methods=["POST"])
@admin_required
def admin_user_role(user_id):
    role = v.choice(request.form.get("role"), "Role", ROLES)  # US-03 AC-4
    target = query("SELECT id, role FROM users WHERE id = ?", (user_id,), one=True)
    if target is None:
        abort(404)
    if user_id == current_user()["id"] and role != "admin":
        flash("You cannot remove your own admin role.", "error")
        return redirect(url_for("admin_users"))
    execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    security_event("admin_action", "success", action="role_change", target_user=user_id,
                   old_role=target["role"], new_role=role)
    flash("Role updated.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_user_delete(user_id):
    if user_id == current_user()["id"]:
        flash("You cannot delete your own account.", "error")
    else:
        execute("DELETE FROM users WHERE id = ?", (user_id,))
        security_event("admin_action", "success", action="user_delete", target_user=user_id)
        flash("User deleted.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/logs")
@admin_required
def admin_logs():
    """Security log viewer with integrity check (Mark - logging AC-3); admin only."""
    ok, count, problem = audit.verify_chain()
    security_event("admin_action", "success", action="view_logs")
    return render_template("admin/logs.html", entries=audit.read(200), ok=ok, count=count, problem=problem)


# --------------------------------------------------------------------------
# Error handling (Mark - errors AC-1..AC-3)
# --------------------------------------------------------------------------
GENERIC_MESSAGES = {
    400: "Your request couldn't be processed. Please check what you entered and try again.",
    401: "Please log in to continue.",
    403: "You don't have permission to do that.",
    404: "We couldn't find that page.",
    405: "That action isn't allowed here.",
    413: "That request was too large.",
    429: "Too many requests. Please wait and try again.",
    500: "Something went wrong on our side. Please try again later.",
}


def _error_page(code, message=None):
    try:
        get_db().rollback()
    except sqlite3.Error:
        # SAST B110: record the failure instead of swallowing it; the error page must still render.
        error_log.exception("ref=%s rollback failed", getattr(g, "request_id", "-"))
    try:
        body = render_template("error.html", code=code, message=message or GENERIC_MESSAGES.get(code, GENERIC_MESSAGES[500]),
                               reference=getattr(g, "request_id", None))
    except Exception:
        body = f"<h1>{code}</h1><p>{GENERIC_MESSAGES.get(code, GENERIC_MESSAGES[500])}</p>"
    return body, code


@app.errorhandler(v.ValidationError)
def handle_validation_error(e):
    security_event("validation", "rejected", field=e.field)
    return _error_page(400, e.message)


@app.errorhandler(HTTPException)
def handle_http_error(e):
    code = e.code or 500
    if code in (400, 405, 413):
        security_event("http_error", str(code))
    return _error_page(code if code in GENERIC_MESSAGES else 500)


@app.errorhandler(Exception)
def handle_unexpected_error(e):
    """Last-resort handler: generic page + reference ID; full detail stays server-side."""
    ref = getattr(g, "request_id", None) or uuid.uuid4().hex
    error_log.error("ref=%s %s %s\n%s", ref, request.method, request.path, traceback.format_exc())
    try:
        security_event("error", "unhandled_exception", error_type=type(e).__name__)
    except Exception:
        # SAST B110: the security log itself failed, so record that in the separate error log.
        error_log.exception("ref=%s security log write failed", ref)
    return _error_page(500)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------
class QuietRequestHandler(WSGIRequestHandler):
    """Hide the Werkzeug/Python version banner in the Server header (US-08 AC-1)."""
    def version_string(self):
        return "Pinecrest"


if __name__ == "__main__":
    scheme = "https" if CONFIG["HTTPS"] else "http"
    print(f" * Pinecrest running on {scheme}://{CONFIG['HOST']}:{CONFIG['PORT']}")
    if not CONFIG["HTTPS"]:
        print(" * WARNING: PINECREST_HTTP=1 - running without TLS (development only).")
    app.run(host=CONFIG["HOST"], port=CONFIG["PORT"], debug=False, use_reloader=False,
            ssl_context="adhoc" if CONFIG["HTTPS"] else None, request_handler=QuietRequestHandler)
