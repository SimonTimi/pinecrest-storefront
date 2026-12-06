"""Structured, tamper-evident security logging (Mark - logging story AC-1..AC-3).

Each event is one JSON line with a UTC timestamp, user ID, source IP, endpoint,
outcome and request ID. User-controlled text is neutralised (control characters
escaped, length capped) and sensitive values are masked before writing.

Integrity (v2): every entry carries an HMAC-SHA256 of the previous entry's hash
plus its own contents, keyed from the application secret, so editing, inserting,
reordering or deleting a line in the middle of the file breaks the chain.
A separate signed "head" file (<log>.head) records how many entries exist and
the latest hash, so deleting entries from the END of the log is detected too,
and a restart can no longer silently re-chain onto a shortened file.

Known limit: someone who can replace BOTH files and who also holds the key can
still roll the log back. Shipping logs off the host is the answer to that.
"""
import datetime
import hashlib
import hmac
import json
import os
import re
import sys
import threading

GENESIS = "0" * 64
SENSITIVE_KEYS = {"password", "new_password", "confirm_password", "current_password", "cvv",
                  "card_number", "number", "token", "csrf_token", "secret", "mfa_secret",
                  "code", "otp", "session", "cookie", "authorization"}
CARD_RE = re.compile(r"\b(?:\d[ -]?){12,19}\b")
EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+)")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\x85  ]")
MAX_FIELD = 300


def _neutralise(value):
    """Escape CR/LF and other control characters so input cannot forge new records."""
    text = str(value)
    text = CONTROL_RE.sub(lambda m: "\\x%02x" % ord(m.group()) if ord(m.group()) < 256
                          else "\\u%04x" % ord(m.group()), text)
    text = CARD_RE.sub("[card]", text)
    text = EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", text)
    return text[:MAX_FIELD] + ("..." if len(text) > MAX_FIELD else "")


def _clean(obj, key=None):
    if key is not None and str(key).lower() in SENSITIVE_KEYS:
        return "***"
    if isinstance(obj, dict):
        return {_neutralise(k): _clean(v, k) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_clean(v) for v in obj]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return _neutralise(obj)


def _derive_key(secret):
    """Separate key for the audit log, derived from the app secret (no new secret needed)."""
    return hmac.new(secret.encode(), b"pinecrest-audit-log-v2", hashlib.sha256).digest()


def _digest(key, prev_hash, record):
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(key, (prev_hash + body).encode(), hashlib.sha256).hexdigest()


def _head_mac(key, count, last_hash):
    return hmac.new(key, f"head:{count}:{last_hash}".encode(), hashlib.sha256).hexdigest()


class AuditLog:
    def __init__(self, path, secret=None):
        self.path = path
        self.head_path = path + ".head"
        self.lock = threading.Lock()
        self.key = _derive_key(secret) if secret else None
        self.count = 0
        self.last_hash = GENESIS
        self.intact = True
        self.problem = None
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(path):
            fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        if self.key:
            ok, count, problem, last = self._scan()
            self.intact, self.problem = ok, problem
            self.count, self.last_hash = count, last
            if not ok:
                # Never re-chain over a damaged log and hide the damage: keep appending
                # after the last readable entry, but freeze the head so verify keeps failing.
                self.count, self.last_hash = self._tail_state()
                print(f"WARNING: security log integrity check failed at startup: {problem}",
                      file=sys.stderr)

    # ---- helpers -------------------------------------------------------------
    def _tail_state(self):
        count, last = 0, GENESIS
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line).get("hash", last)
                        count += 1
                    except ValueError:
                        pass
        return count, last

    def _load_head(self):
        try:
            with open(self.head_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return ("missing",)
        except (ValueError, OSError):
            return ("bad",)
        try:
            count, last, mac = int(data["count"]), str(data["hash"]), str(data["mac"])
        except (KeyError, TypeError, ValueError):
            return ("bad",)
        if not hmac.compare_digest(mac, _head_mac(self.key, count, last)):
            return ("bad",)
        return ("ok", count, last)

    def _save_head(self):
        data = {"count": self.count, "hash": self.last_hash,
                "mac": _head_mac(self.key, self.count, self.last_hash)}
        tmp = self.head_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.head_path)

    # ---- public API ----------------------------------------------------------
    def write(self, event, outcome, user_id=None, ip=None, endpoint=None, request_id=None, **details):
        record = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"),
            "event": _neutralise(event),
            "outcome": _neutralise(outcome),
            "user_id": user_id,
            "ip": _neutralise(ip) if ip else None,
            "endpoint": _neutralise(endpoint) if endpoint else None,
            "request_id": request_id,
            "details": _clean(details),
        }
        if not self.key:
            # No secret available (e.g. configuration refused at startup): keep the event
            # but do NOT put it in the keyed chain.
            with self.lock:
                with open(self.path + ".startup-refused", "a", encoding="utf-8") as f:
                    f.write(json.dumps(record, ensure_ascii=True) + "\n")
            return record
        with self.lock:
            record["prev_hash"] = self.last_hash
            record["hash"] = _digest(self.key, self.last_hash,
                                     {k: v for k, v in record.items() if k != "hash"})
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=True) + "\n")
            self.last_hash = record["hash"]
            self.count += 1
            if self.intact:
                self._save_head()
        return record

    def read(self, limit=200):
        with open(self.path, "r", encoding="utf-8") as f:
            lines = [l for l in f if l.strip()]
        out = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except ValueError:
                out.append({"event": "unparseable line", "outcome": "corrupt"})
        return list(reversed(out))

    def _scan(self):
        """Return (ok, entries_verified, problem, last_hash)."""
        head = self._load_head()
        prev, count = GENESIS, 0
        seen = GENESIS if head[0] == "ok" and head[1] == 0 else None
        with open(self.path, "r", encoding="utf-8") as f:
            for lineno, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    return False, count, f"line {lineno} is not valid JSON", prev
                stored = record.get("hash")
                if record.get("prev_hash") != prev:
                    return False, count, f"line {lineno}: chain broken (entry missing, reordered or inserted)", prev
                expected = _digest(self.key, prev, {k: v for k, v in record.items() if k != "hash"})
                if not isinstance(stored, str) or not hmac.compare_digest(expected, stored):
                    return False, count, f"line {lineno}: contents altered", prev
                prev = stored
                count += 1
                if head[0] == "ok" and count == head[1]:
                    seen = stored
        if head[0] == "missing":
            if count == 0:
                return True, 0, None, prev
            return False, count, "head record missing (log may have been truncated or replaced)", prev
        if head[0] == "bad":
            return False, count, "head record failed its integrity check (altered or wrong key)", prev
        _, head_count, head_hash = head
        if count < head_count:
            return False, count, f"log truncated: {head_count} entries were recorded but only {count} remain", prev
        if seen != head_hash:
            return False, count, "log rewritten: entries do not match the recorded head", prev
        return True, count, None, prev

    def verify_chain(self):
        """Return (ok, number_of_entries, problem_description)."""
        ok, count, problem, _ = self._scan()
        return ok, count, problem
