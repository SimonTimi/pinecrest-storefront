import base64
import os
import re
import secrets
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

_tmp = tempfile.mkdtemp(prefix="pinecrest-test-")
os.environ.update({
    "PINECREST_SECRET_KEY": secrets.token_urlsafe(48),
    "CARD_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
    "DATABASE": os.path.join(_tmp, "test.db"),
    "SECURITY_LOG": os.path.join(_tmp, "security.log"),
})
os.environ.pop("PINECREST_HTTP", None)
os.environ.pop("FLASK_DEBUG", None)

import app as shop  # noqa: E402

PASSWORDS = {
    "admin@pinecrest.test": "Pinecrest-Admin-2026",
    "staff@pinecrest.test": "Pinecrest-Staff-2026",
    "alice@example.test": "Alice-Murphy-Dublin",
    "bob@example.test": "Bob-Kelly-Cork-26",
    "carol@example.test": "Carol-Byrne-Galway",
}


def https_client(flask_app):
    """Test client whose requests look like HTTPS, so Secure cookies are sent back."""
    c = flask_app.test_client()
    c.environ_base["wsgi.url_scheme"] = "https"
    c.environ_base["HTTP_HOST"] = "localhost"
    return c


@pytest.fixture()
def app_mod():
    shop.init_db()
    return shop


@pytest.fixture()
def client(app_mod):
    return https_client(app_mod.app)


def get_csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, f"no CSRF token on {path}"
    return m.group(1)


def login(client, email, password=None):
    token = get_csrf(client)
    return client.post("/login", data={"email": email, "password": password or PASSWORDS[email],
                                        "csrf_token": token})


def csrf(client, path="/"):
    return get_csrf(client, path) if "csrf_token" in client.get(path).get_data(as_text=True) else None


def post(client, path, data=None, page="/account"):
    """POST with a valid CSRF token taken from a page the user can see."""
    data = dict(data or {})
    data["csrf_token"] = get_csrf(client, page)
    return client.post(path, data=data)


def log_entries(app_mod):
    import json
    with open(app_mod.CONFIG["SECURITY_LOG"]) as f:
        return [json.loads(l) for l in f if l.strip()]
