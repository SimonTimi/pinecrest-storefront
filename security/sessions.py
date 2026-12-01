"""Server-side sessions and CSRF protection (Luke - US-06).

* The browser only holds a random 256-bit session ID; session data lives in the
  `sessions` table, so logging out deletes it and a copied cookie stops working.
* Sessions expire after 15 minutes idle or 8 hours absolute, checked on the server.
* `rotate()` issues a fresh ID (used at login) and deletes the old row.
* Over HTTPS the cookie is `__Host-pinecrest_session` with Secure, HttpOnly,
  SameSite=Lax, Path=/ and no Domain attribute.
* Every state-changing request must carry the session's CSRF token.
"""
import datetime
import hmac
import json
import secrets

from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

IDLE_TIMEOUT = datetime.timedelta(minutes=15)
ABSOLUTE_TIMEOUT = datetime.timedelta(hours=8)


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _iso(dt):
    return dt.isoformat()


class ServerSession(CallbackDict, SessionMixin):
    def __init__(self, initial=None, sid=None, created_at=None, new=False):
        def on_update(self):
            self.modified = True
        super().__init__(initial, on_update)
        self.sid = sid
        self.created_at = created_at or _now()
        self.new = new
        self.modified = False
        self.rotate_requested = False
        self.destroy_requested = False
        self.old_sid = None

    # Helpers used by the views
    def rotate(self):
        """Issue a new session ID while keeping the data (call on login / privilege change)."""
        self.rotate_requested = True
        self.modified = True

    def destroy(self):
        """Invalidate the session on the server (logout)."""
        self.clear()
        self.destroy_requested = True
        self.modified = True


class DatabaseSessionInterface(SessionInterface):
    def __init__(self, get_db, https):
        self.get_db = get_db
        self.https = https
        self.cookie_name = "__Host-pinecrest_session" if https else "pinecrest_session"

    def open_session(self, app, request):
        sid = request.cookies.get(self.cookie_name)
        if not sid or len(sid) > 128:
            return ServerSession(new=True)
        db = self.get_db()
        row = db.execute("SELECT * FROM sessions WHERE id = ?", (sid,)).fetchone()
        if row is None:
            return ServerSession(new=True)
        created = datetime.datetime.fromisoformat(row["created_at"])
        last_seen = datetime.datetime.fromisoformat(row["last_seen"])
        now = _now()
        if now - last_seen > IDLE_TIMEOUT or now - created > ABSOLUTE_TIMEOUT:
            db.execute("DELETE FROM sessions WHERE id = ?", (sid,))
            db.commit()
            s = ServerSession(new=True)
            s.expired = True
            return s
        try:
            data = json.loads(row["data"])
        except ValueError:
            data = {}
        return ServerSession(data, sid=sid, created_at=created)

    def save_session(self, app, session, response):
        db = self.get_db()
        cookie_kwargs = dict(httponly=True, secure=self.https, samesite="Lax", path="/")

        if session.destroy_requested or (not session and session.sid is not None and session.modified):
            if session.sid:
                db.execute("DELETE FROM sessions WHERE id = ?", (session.sid,))
                db.commit()
            session.sid = None
            if not session:  # nothing left (e.g. no flash message): just remove the cookie
                response.delete_cookie(self.cookie_name, path="/", secure=self.https,
                                       httponly=True, samesite="Lax")
                return
            # Data added after destroy() (a flash message) goes into a brand-new anonymous session.
        if not session:
            return  # nothing worth persisting (anonymous visitor who never needed a session)

        now = _now()
        if session.rotate_requested and session.sid:
            db.execute("DELETE FROM sessions WHERE id = ?", (session.sid,))
            session.sid = None
            session.created_at = now
        if session.sid is None:
            session.sid = secrets.token_urlsafe(32)
            session.created_at = now
            db.execute("INSERT INTO sessions (id, user_id, data, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
                       (session.sid, session.get("user_id"), json.dumps(dict(session)), _iso(now), _iso(now)))
        else:
            db.execute("UPDATE sessions SET user_id = ?, data = ?, last_seen = ? WHERE id = ?",
                       (session.get("user_id"), json.dumps(dict(session)), _iso(now), session.sid))
        db.commit()
        # No Expires/Max-Age: a browser-session cookie; the server enforces the timeouts.
        response.set_cookie(self.cookie_name, session.sid, **cookie_kwargs)


# ---------------------------------------------------------------- CSRF

def csrf_token(session):
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def csrf_valid(session, submitted):
    expected = session.get("csrf_token")
    return bool(expected and submitted and hmac.compare_digest(expected, submitted))
