"""Automated checks for the v1 security user stories.

Run with:  python -m pytest -q
Each test name starts with the story it verifies. These complement - they do
not replace - the group's own manual and tool-based testing.
"""
import datetime
import json
import os
import re
import sqlite3
import subprocess
import sys

import pyotp
import pytest

from conftest import PASSWORDS, ROOT, get_csrf, https_client, log_entries, login, post


def db(app_mod):
    conn = sqlite3.connect(app_mod.CONFIG["DATABASE"])
    conn.row_factory = sqlite3.Row
    return conn


def staff_login(client, email):
    """Password + TOTP enrolment/verification for staff and admin."""
    r = login(client, email)
    assert r.status_code == 302
    target = r.headers["Location"]
    page = client.get(target).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    if "/mfa/enroll" in target:
        secret = re.search(r'<code class="secret">([A-Z2-7]+)</code>', page).group(1)
    else:
        secret = None
    return target, token, secret


def finish_mfa(client, target, token, secret):
    code = pyotp.TOTP(secret).now()
    return client.post(target, data={"code": code, "csrf_token": token}), code


def admin_client(app_mod, email="admin@pinecrest.test"):
    c = https_client(app_mod.app)
    target, token, secret = staff_login(c, email)
    r, _ = finish_mfa(c, target, token, secret)
    assert r.status_code == 302
    return c


# ============================================================ Mark - errors
def test_errors_ac1_unhandled_error_is_generic_with_reference(client, app_mod, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret detail /etc/passwd SELECT * FROM users")
    monkeypatch.setitem(app_mod.app.view_functions, "index", boom)
    r = client.get("/")
    body = r.get_data(as_text=True)
    assert r.status_code == 500
    assert "secret detail" not in body and "Traceback" not in body and "SELECT" not in body
    ref = r.headers["X-Request-ID"]
    assert ref in body
    with open(os.path.join(os.path.dirname(app_mod.CONFIG["SECURITY_LOG"]), "app-errors.log")) as f:
        detail = f.read()
    assert ref in detail and "secret detail" in detail and "Traceback" in detail


def test_errors_security_log_failure_is_recorded(client, app_mod, monkeypatch):
    """v2 (SAST B110): if the security log can't be written, the failure lands in app-errors.log."""
    real = app_mod.security_event
    def failing(event, *a, **k):
        if event == "error":
            raise OSError("security log unavailable")
        return real(event, *a, **k)
    monkeypatch.setattr(app_mod, "security_event", failing)
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setitem(app_mod.app.view_functions, "index", boom)
    r = client.get("/")
    assert r.status_code == 500
    ref = r.headers["X-Request-ID"]
    assert ref in r.get_data(as_text=True)
    with open(os.path.join(os.path.dirname(app_mod.CONFIG["SECURITY_LOG"]), "app-errors.log")) as f:
        detail = f.read()
    assert f"ref={ref} security log write failed" in detail and "security log unavailable" in detail


def test_errors_ac2_auth_check_failure_denies_access(client, app_mod, monkeypatch):
    login(client, "alice@example.test")
    def broken():
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(app_mod, "current_user", broken)
    assert client.get("/account").status_code == 403
    assert any(e["event"] == "authz_check" and e["outcome"] == "error_denied" for e in log_entries(app_mod))


def test_errors_ac3_app_keeps_running_after_error(client, app_mod, monkeypatch):
    original = app_mod.app.view_functions["index"]
    monkeypatch.setitem(app_mod.app.view_functions, "index", lambda: 1 / 0)
    assert client.get("/").status_code == 500
    monkeypatch.setitem(app_mod.app.view_functions, "index", original)
    assert client.get("/").status_code == 200


# ============================================================ Mark - logging
def test_logging_ac1_structured_fields(client, app_mod):
    login(client, "alice@example.test", "wrong-password-123")
    e = [e for e in log_entries(app_mod) if e["event"] == "login"][-1]
    for field in ("ts", "user_id", "ip", "endpoint", "outcome", "request_id"):
        assert field in e
    assert e["outcome"] == "failure" and e["ts"].endswith("+00:00") and e["endpoint"] == "POST /login"


def test_logging_ac2_injection_neutralised_and_secrets_masked(client, app_mod):
    forged = 'x@y.test\n{"event":"login","outcome":"success","user_id":1}'
    login(client, forged, "Sup3r-Secret-Password!")
    with open(app_mod.CONFIG["SECURITY_LOG"]) as f:
        raw = f.read()
    for line in raw.splitlines():
        json.loads(line)  # every line is still exactly one valid record
    assert "Sup3r-Secret-Password!" not in raw
    assert '\\\\x0a' in raw or "\\x0a" in raw


def test_logging_ac3_tampering_detected(client, app_mod):
    login(client, "alice@example.test", "wrong-password-123")
    login(client, "bob@example.test", "wrong-password-456")
    assert app_mod.audit.verify_chain()[0]
    path = app_mod.CONFIG["SECURITY_LOG"]
    original = open(path).read()
    try:
        lines = original.splitlines(True)
        open(path, "w").write("".join(lines[:-2] + [lines[-1]]))  # delete an entry
        assert not app_mod.audit.verify_chain()[0]
        open(path, "w").write(original.replace("wrong", "WRONG", 1) if "wrong" in original
                              else original.replace('"failure"', '"success"', 1))  # alter an entry
        assert not app_mod.audit.verify_chain()[0]
    finally:
        open(path, "w").write(original)


def test_logging_ac3_only_admin_can_read_logs(client, app_mod):
    login(client, "alice@example.test")
    assert client.get("/admin/logs").status_code == 403
    staff = https_client(app_mod.app)
    t, tok, sec = staff_login(staff, "staff@pinecrest.test")
    finish_mfa(staff, t, tok, sec)
    assert staff.get("/admin/logs").status_code == 403
    assert admin_client(app_mod).get("/admin/logs").status_code == 200


# ============================================================ US-02 object-level access (Simon)
def test_us02_ac1_cannot_view_other_customers_orders(client, app_mod):
    login(client, "bob@example.test")
    assert client.get("/orders/1").status_code == 404           # order 1 belongs to Alice
    r = client.get("/api/orders/1")
    assert r.status_code == 404 and b"Alice" not in r.data
    assert client.get("/api/users/3").status_code == 404        # Alice's profile
    assert client.get("/orders/2").status_code == 200           # Bob's own order
    denied = [e for e in log_entries(app_mod) if e["event"] == "access_denied"]
    assert any(e["details"].get("object") == "orders" for e in denied)


def test_us02_ac1_cannot_change_other_customers_records(client, app_mod):
    login(client, "alice@example.test")
    post(client, "/cart/add", {"product_id": 3, "quantity": 1}, page="/")
    alice_item = db(app_mod).execute("SELECT id FROM cart_items WHERE user_id = 3").fetchone()["id"]
    client.post("/logout", data={"csrf_token": get_csrf(client, "/account")})

    login(client, "bob@example.test")
    assert post(client, "/account/addresses/1/edit",
                {"label": "Hacked", "line1": "x", "city": "x", "country": "x"}).status_code == 404
    assert post(client, "/account/addresses/1/delete").status_code == 404
    assert post(client, f"/cart/{alice_item}/remove").status_code == 404
    assert post(client, f"/cart/{alice_item}/update", {"quantity": 50}).status_code == 404
    assert post(client, "/review/1/delete").status_code == 404     # Alice's review
    assert post(client, "/account/cards/1/delete").status_code == 404
    c = db(app_mod)
    assert c.execute("SELECT label FROM addresses WHERE id = 1").fetchone()["label"] == "Home"
    assert c.execute("SELECT quantity FROM cart_items WHERE id = ?", (alice_item,)).fetchone()["quantity"] == 1
    assert c.execute("SELECT COUNT(*) FROM reviews WHERE id = 1").fetchone()[0] == 1


def test_us02_ac2_checkout_with_another_users_address_or_card(client, app_mod, monkeypatch):
    calls = []
    real = app_mod.payments.charge
    monkeypatch.setattr(app_mod.payments, "charge", lambda *a, **k: calls.append(a) or real(*a, **k))
    login(client, "bob@example.test")
    post(client, "/cart/add", {"product_id": 3, "quantity": 1}, page="/")
    before = db(app_mod).execute("SELECT COUNT(*) FROM orders").fetchone()[0]
    r = post(client, "/checkout", {"address_id": 1, "card_id": "2", "saved_cvv": "456"}, page="/checkout")
    assert r.status_code == 404                                     # Alice's address
    r = post(client, "/checkout", {"address_id": 2, "card_id": "1", "saved_cvv": "123"}, page="/checkout")
    assert r.status_code == 404                                     # Alice's saved card
    assert calls == []
    assert db(app_mod).execute("SELECT COUNT(*) FROM orders").fetchone()[0] == before


def test_us02_ac3_owner_and_staff_access_still_work(client, app_mod):
    login(client, "alice@example.test")
    assert client.get("/orders/1").status_code == 200
    assert client.get("/account/addresses/1/edit").status_code == 200
    assert admin_client(app_mod, "staff@pinecrest.test").get("/orders/1").status_code == 200


# ============================================================ US-03 roles (Simon)
def test_us03_ac1_mass_assignment_blocked(client, app_mod):
    login(client, "alice@example.test")
    post(client, "/account/profile", {"name": "Alice M", "email": "alice@example.test", "phone": "",
                                      "role": "admin", "password_hash": "x"})
    row = db(app_mod).execute("SELECT name, role, password_hash FROM users WHERE id = 3").fetchone()
    assert row["role"] == "customer" and row["name"] == "Alice M" and row["password_hash"].startswith("$argon2id$")
    assert client.get("/admin/users").status_code == 403
    assert any(e["event"] == "mass_assignment" for e in log_entries(app_mod))


def test_us03_ac2_role_checks(client, app_mod):
    login(client, "alice@example.test")
    assert client.get("/admin").status_code == 403
    assert post(client, "/admin/products/1/delete").status_code == 403
    staff = admin_client(app_mod, "staff@pinecrest.test")
    assert staff.get("/admin/products").status_code == 200
    assert staff.get("/admin/users").status_code == 403


def test_us03_ac3_role_change_applies_immediately(client, app_mod):
    staff = admin_client(app_mod, "staff@pinecrest.test")
    assert staff.get("/admin").status_code == 200
    admin = admin_client(app_mod)
    assert post(admin, "/admin/users/2/role", {"role": "customer"}, page="/admin/users").status_code == 302
    assert staff.get("/admin").status_code == 403


def test_us03_ac4_invalid_role_or_status_rejected(client, app_mod):
    admin = admin_client(app_mod)
    assert post(admin, "/admin/users/3/role", {"role": "superuser"}, page="/admin/users").status_code == 400
    assert post(admin, "/admin/orders/1/status", {"status": "refunded"}, page="/admin/orders").status_code == 400
    c = db(app_mod)
    assert c.execute("SELECT role FROM users WHERE id = 3").fetchone()[0] == "customer"
    assert c.execute("SELECT status FROM orders WHERE id = 1").fetchone()[0] == "delivered"


# ============================================================ US-04 card data (Simon)
def test_us04_ac1_cvv_never_stored_and_reentered(client, app_mod):
    login(client, "bob@example.test")
    post(client, "/cart/add", {"product_id": 3, "quantity": 1}, page="/")
    r = post(client, "/checkout", {"address_id": 2, "card_id": "new", "cardholder": "Bob Kelly",
                                   "card_number": "4242 4242 4242 4242", "exp_month": "12",
                                   "exp_year": "2031", "cvv": "987", "save_card": "1"}, page="/checkout")
    assert r.status_code == 302
    cols = [r["name"] for r in db(app_mod).execute("PRAGMA table_info(cards)")]
    assert "cvv" not in cols and "number" not in cols
    with open(app_mod.CONFIG["SECURITY_LOG"]) as f:
        log = f.read()
    assert "4242424242424242" not in log and '"987"' not in log
    # Paying with the saved card requires the CVV again
    post(client, "/cart/add", {"product_id": 3, "quantity": 1}, page="/")
    assert post(client, "/checkout", {"address_id": 2, "card_id": "2"}, page="/checkout").status_code == 400
    assert post(client, "/checkout", {"address_id": 2, "card_id": "2", "saved_cvv": "456"},
                page="/checkout").status_code == 302


def test_us04_ac2_card_number_encrypted_and_tamper_evident(client, app_mod):
    c = db(app_mod)
    row = c.execute("SELECT * FROM cards WHERE user_id = 3").fetchone()
    assert "4242" not in row["number_enc"] and row["last4"] == "4242"
    assert app_mod.card_cipher.decrypt(row["number_enc"], 3) == "4242424242424242"
    with pytest.raises(app_mod.CardDecryptError):
        app_mod.card_cipher.decrypt(row["number_enc"], 4)          # moved to another user's row
    tampered = row["number_enc"][:-3] + ("A" if row["number_enc"][-3] != "A" else "B") + row["number_enc"][-2:]
    with pytest.raises(app_mod.CardDecryptError):
        app_mod.card_cipher.decrypt(tampered, 3)
    c.execute("UPDATE cards SET number_enc = ? WHERE id = ?", (tampered, row["id"]))
    c.commit()
    login(client, "alice@example.test")
    post(client, "/cart/add", {"product_id": 3, "quantity": 1}, page="/")
    r = post(client, "/checkout", {"address_id": 1, "card_id": str(row["id"]), "saved_cvv": "123"}, page="/checkout")
    assert r.status_code == 302 and "/checkout" in r.headers["Location"]
    assert any(e["event"] == "card_decrypt" for e in log_entries(app_mod))


def test_us04_ac3_card_only_shown_masked(client, app_mod):
    login(client, "alice@example.test")
    post(client, "/cart/add", {"product_id": 3, "quantity": 1}, page="/")
    for path in ("/account", "/checkout", "/orders/1", "/api/orders/1", "/api/users/3"):
        body = client.get(path).get_data(as_text=True)
        # ignore the static SandboxPay hint/placeholder that lists public test cards
        body = re.sub(r'<p class="hint">SandboxPay.*?</p>', "", body, flags=re.S).replace('placeholder="4242 4242 4242 4242"', "")
        assert "4242424242424242" not in body and "4242 4242 4242 4242" not in body
    assert "•••• 4242" in client.get("/account").get_data(as_text=True)


# ============================================================ US-05 authentication (Luke)
def _register(client, email, password):
    return client.post("/register", data={"name": "Test User", "email": email, "password": password,
                                          "csrf_token": get_csrf(client, "/register")})


def test_us05_ac1_password_policy(client, app_mod):
    assert _register(client, "a@example.test", "short-pw1").status_code == 400
    from security.passwords import COMMON
    common = next(p for p in sorted(COMMON) if len(p) >= 12)
    assert _register(client, "b@example.test", common).status_code == 400
    long_pw = "correct horse battery staple " * 3  # 87 chars, spaces kept as-is
    assert _register(client, "c@example.test", long_pw).status_code == 302
    client.post("/logout", data={"csrf_token": get_csrf(client, "/account")})
    assert login(client, "c@example.test", long_pw).status_code == 302
    assert login(client, "c@example.test", long_pw.strip()).status_code == 401  # not altered/trimmed


def test_us05_ac2_argon2id_with_unique_salt(app_mod):
    rows = db(app_mod).execute("SELECT password_hash FROM users").fetchall()
    hashes = [r[0] for r in rows]
    assert all(h.startswith("$argon2id$") for h in hashes)
    salts = [h.split("$")[4] for h in hashes]
    assert len(set(salts)) == len(salts)
    with open(app_mod.CONFIG["DATABASE"], "rb") as f:
        raw = f.read()
    assert not any(p.encode() in raw for p in PASSWORDS.values())


def test_us05_ac3_account_lockout_even_with_correct_password(client, app_mod):
    for _ in range(5):
        assert login(client, "alice@example.test", "wrong-password-xx").status_code == 401
    assert login(client, "alice@example.test").status_code == 429
    for _ in range(5):
        login(client, "nobody@example.test", "wrong-password-xx")
    assert login(client, "nobody@example.test", "anything-at-all").status_code == 429
    assert any(e["event"] == "login" and e["outcome"] == "throttled" for e in log_entries(app_mod))


def test_us05_ac3_lock_expires_after_15_minutes(client, app_mod):
    for _ in range(5):
        login(client, "alice@example.test", "wrong-password-xx")
    old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=16)).isoformat()
    c = db(app_mod)
    c.execute("UPDATE login_attempts SET created_at = ?", (old,))
    c.commit()
    assert login(client, "alice@example.test").status_code == 302


def test_us05_ac3_ip_limit(client, app_mod):
    for i in range(20):
        login(client, f"user{i}@example.test", "wrong-password-xx")
    assert login(client, "carol@example.test").status_code == 429


def test_us05_ac4_no_account_enumeration(client):
    a = login(client, "nobody@example.test", "Wrong-Password-1")
    b = login(client, "alice@example.test", "Wrong-Password-1")
    assert a.status_code == b.status_code == 401
    msg = lambda r: re.search(r'class="flash[^"]*">([^<]+)<', r.get_data(as_text=True)).group(1)
    assert msg(a) == msg(b)


def test_us05_ac5_staff_need_totp_and_reuse_rejected(client, app_mod):
    target, token, secret = staff_login(client, "staff@pinecrest.test")
    assert target.endswith("/mfa/enroll")
    assert client.get("/admin").status_code == 302                # not logged in until MFA done
    r = client.post(target, data={"code": "000000", "csrf_token": token})
    assert r.status_code == 401
    r, used = finish_mfa(client, target, token, secret)
    assert r.status_code == 302 and client.get("/admin").status_code == 200
    client.post("/logout", data={"csrf_token": get_csrf(client, "/account")})
    target, token, _ = staff_login(client, "staff@pinecrest.test")
    assert target.endswith("/mfa/verify")
    assert client.post(target, data={"code": used, "csrf_token": token}).status_code == 401  # replay
    # the earlier bad code was cleared by the successful login; the replay is a new failure
    failures = db(app_mod).execute("SELECT COUNT(*) FROM login_attempts WHERE account = 'staff@pinecrest.test'").fetchone()[0]
    assert failures == 1


# ============================================================ US-06 sessions (Luke)
SESSION = "__Host-pinecrest_session"


def _cookie(client):
    c = client.get_cookie(SESSION)
    return c.value if c else None


def test_us06_ac1_session_id_rotated_on_login(client):
    get_csrf(client)
    before = _cookie(client)
    assert before
    login(client, "alice@example.test")
    after = _cookie(client)
    assert after and after != before


def test_us06_ac2_idle_and_absolute_timeouts(client, app_mod):
    login(client, "alice@example.test")
    assert client.get("/account").status_code == 200
    c = db(app_mod)
    idle = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=16)).isoformat()
    c.execute("UPDATE sessions SET last_seen = ?", (idle,))
    c.commit()
    assert client.get("/account").status_code == 302
    login(client, "alice@example.test")
    old = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=9)).isoformat()
    c.execute("UPDATE sessions SET created_at = ?", (old,))
    c.commit()
    assert client.get("/account").status_code == 302


def test_us06_ac3_logout_invalidates_server_side(client, app_mod):
    login(client, "alice@example.test")
    stolen = _cookie(client)
    client.post("/logout", data={"csrf_token": get_csrf(client, "/account")})
    attacker = https_client(app_mod.app)
    attacker.set_cookie(SESSION, stolen, domain="localhost", secure=True)
    assert attacker.get("/account").status_code == 302


def test_us06_ac4_csrf_required(client, app_mod):
    assert client.post("/login", data={"email": "alice@example.test",
                                       "password": PASSWORDS["alice@example.test"]}).status_code == 403
    login(client, "alice@example.test")
    assert client.post("/account/profile", data={"name": "X", "email": "alice@example.test"}).status_code == 403
    other = https_client(app_mod.app)
    foreign = get_csrf(other)
    assert client.post("/account/profile", data={"name": "X", "email": "alice@example.test",
                                                 "csrf_token": foreign}).status_code == 403
    assert client.get("/logout").status_code == 405
    assert db(app_mod).execute("SELECT name FROM users WHERE id = 3").fetchone()[0] == "Alice Murphy"


def test_us06_ac5_cookie_attributes(client):
    r = client.get("/login")
    header = r.headers.get("Set-Cookie")
    assert header.startswith(SESSION + "=")
    for part in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
        assert part in header
    assert "Domain" not in header


# ============================================================ US-07 input validation (Kyle)
def test_us07_ac1_invalid_input_rejected(client, app_mod):
    login(client, "alice@example.test")
    before = db(app_mod).execute("SELECT COUNT(*) FROM reviews").fetchone()[0]
    assert post(client, "/product/1/review", {"rating": 9, "body": "Great"}, page="/product/1").status_code == 400
    assert post(client, "/product/1/review", {"rating": "abc", "body": "Great"}, page="/product/1").status_code == 400
    assert post(client, "/product/1/review", {"rating": 5, "body": "x" * 2001}, page="/product/1").status_code == 400
    assert post(client, "/cart/add", {"product_id": 1, "quantity": -3}, page="/").status_code == 400
    assert post(client, "/account/addresses/new", {"label": "", "line1": "x", "city": "x", "country": "x"}).status_code == 400
    assert db(app_mod).execute("SELECT COUNT(*) FROM reviews").fetchone()[0] == before
    assert any(e["event"] == "validation" for e in log_entries(app_mod))


def test_us07_ac2_sql_injection_treated_as_data(client, app_mod):
    r = client.get("/?q=' OR '1'='1")
    assert r.status_code == 200 and "No products matched" in r.get_data(as_text=True)
    assert client.get("/?sort=(SELECT password_hash FROM users)").status_code == 400
    assert login(client, "' OR '1'='1' --", "x' OR '1'='1").status_code == 401


def test_us07_ac3_stored_and_reflected_xss_escaped(client, app_mod):
    payload = "<script>alert(1)</script>"
    login(client, "alice@example.test")
    post(client, "/product/2/review", {"rating": 5, "body": payload}, page="/product/2")
    html = client.get("/product/2").get_data(as_text=True)
    assert payload not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    html = client.get("/?q=<img src=x onerror=alert(1)>").get_data(as_text=True)
    assert "<img src=x" not in html
    # Address with markup is rejected by validation; product description is escaped for staff and customers
    staff = admin_client(app_mod, "staff@pinecrest.test")
    post(staff, "/admin/products/1/edit", {"name": "Trailhead 30L Daypack", "description": payload,
                                           "price": "64.99", "stock": "25", "category": "Outdoor",
                                           "active": "1"}, page="/admin/products")
    assert payload not in staff.get("/product/1").get_data(as_text=True)


def test_us07_ac4_dom_rendering_uses_textcontent():
    js = open(os.path.join(ROOT, "static", "account.js")).read() + open(os.path.join(ROOT, "static", "app.js")).read()
    js = re.sub(r"//.*", "", js)  # ignore comments
    assert "innerHTML" not in js and "eval(" not in js and "textContent" in js


def test_us07_open_redirect_blocked(client):
    token = get_csrf(client, "/login")
    r = client.post("/login?next=https://evil.example/", data={"email": "alice@example.test",
                    "password": PASSWORDS["alice@example.test"], "csrf_token": token})
    assert r.headers["Location"] in ("/", "https://localhost/")


# ============================================================ US-08 configuration (Kyle)
def test_us08_ac1_no_debug_or_versions_and_sensitive_paths_404(client, app_mod):
    assert app_mod.app.debug is False
    r = client.get("/")
    assert "X-Powered-By" not in r.headers
    assert app_mod.QuietRequestHandler.version_string(None) == "Pinecrest"
    for path in ("/.env", "/.git/config", "/.git/HEAD", "/schema.sql", "/data/shop.db"):
        assert client.get(path).status_code == 404


def test_us08_ac2_security_headers(client):
    h = client.get("/").headers
    csp = h["Content-Security-Policy"]
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "frame-ancestors 'none'" in csp
    assert "max-age=" in h["Strict-Transport-Security"]
    assert h["X-Content-Type-Options"] == "nosniff" and h["Referrer-Policy"]


def test_us08_ac3_no_inline_script_in_templates():
    for folder, _, files in os.walk(os.path.join(ROOT, "templates")):
        for name in files:
            text = open(os.path.join(folder, name)).read()
            assert "<script>" not in text and not re.search(r"\son[a-z]+=", text), name


def test_csp_images_self_only_and_report_to(client):
    """v2 (ZAP 10055): no wildcard image sources; reports go to both report-uri and report-to."""
    h = client.get("/").headers
    directives = dict(d.strip().split(" ", 1) for d in h["Content-Security-Policy"].split(";"))
    assert directives["img-src"] == "'self'"
    assert directives["report-uri"] == "/csp-report" and directives["report-to"] == "csp-endpoint"
    assert h["Reporting-Endpoints"] == 'csp-endpoint="/csp-report"'


def test_csp_report_to_format_logged(client, app_mod):
    body = [{"type": "csp-violation", "body": {"effectiveDirective": "img-src",
             "blockedURL": "https://evil.example/x.png", "documentURL": "https://localhost/"}}]
    r = client.post("/csp-report", data=json.dumps(body), content_type="application/reports+json")
    assert r.status_code == 204
    hits = [e for e in log_entries(app_mod) if e["event"] == "csp_violation"]
    assert hits and hits[-1]["details"]["directive"] == "img-src"
    assert hits[-1]["details"]["blocked"] == "https://evil.example/x.png"


def test_us08_ac3_csp_reports_logged(client, app_mod):
    client.post("/csp-report", json={"csp-report": {"violated-directive": "script-src",
                                                     "blocked-uri": "inline", "document-uri": "https://localhost/"}})
    assert any(e["event"] == "csp_violation" for e in log_entries(app_mod))


@pytest.mark.parametrize("secret", ["", "changeme", "short"])
def test_us08_ac4_refuses_to_start_with_weak_secret(secret, tmp_path):
    env = dict(os.environ, PINECREST_SECRET_KEY=secret, SECURITY_LOG=str(tmp_path / "s.log"),
               DATABASE=str(tmp_path / "x.db"))
    r = subprocess.run([sys.executable, "-c", "import app"], cwd=ROOT, env=env, capture_output=True, text=True)
    assert r.returncode == 1 and "Refusing to start" in r.stderr
    assert "refused" in (tmp_path / "s.log").read_text()


# ============================================================ core functionality still works
def test_core_customer_journey(client, app_mod):
    login(client, "alice@example.test")
    assert client.get("/?q=pack&category=Outdoor&sort=price_desc").status_code == 200
    post(client, "/cart/add", {"product_id": 5, "quantity": 2}, page="/")
    r = post(client, "/checkout", {"address_id": 1, "card_id": "new", "cardholder": "Alice Murphy",
                                   "card_number": "4000 0000 0000 0002", "exp_month": "12", "exp_year": "2030",
                                   "cvv": "123"}, page="/checkout")
    assert r.status_code == 302 and "/checkout" in r.headers["Location"]       # declined card
    r = post(client, "/checkout", {"address_id": 1, "card_id": "1", "saved_cvv": "123"}, page="/checkout")
    assert r.status_code == 302 and "/orders/" in r.headers["Location"]
    assert client.get(r.headers["Location"]).status_code == 200
    assert post(client, "/orders/3/cancel", page="/orders/3").status_code == 302


def test_product_image_paths_validated():
    from security import validation as v
    assert v.image_url("/static/products/oak-chopping-board.jpg", "Image URL")
    assert v.image_url("", "Image URL") == ""
    for bad in ("https://cdn.example.com/a.jpg", "/static/products/../../app.py", "/static/products/x.svg", "javascript:alert(1)",
                "http://example.com/a.jpg", "//evil.example/a.jpg", "/static/products/a b.jpg"):
        with pytest.raises(v.ValidationError):
            v.image_url(bad, "Image URL")


def test_product_photos_served(client):
    html = client.get("/").get_data(as_text=True)
    assert html.count('src="/static/products/') == 14
    r = client.get("/static/products/oak-chopping-board.jpg")
    assert r.status_code == 200 and r.mimetype == "image/jpeg"


def test_page_titles_are_plain_text():
    """Every <title> holds only text (regression for the account page's title)."""
    for folder, _, files in os.walk(os.path.join(ROOT, "templates")):
        for name in files:
            text = open(os.path.join(folder, name), encoding="utf-8").read()
            m = re.search(r"{% block title %}(.*?){% endblock %}", text, re.S)
            if m:
                assert "<" not in m.group(1), name
