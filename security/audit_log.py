"""Structured, tamper-evident security logging (Mark - logging story AC-1..AC-3).

Each event is one JSON line with a UTC timestamp, user ID, source IP, endpoint,
outcome and request ID. User-controlled text is neutralised (control characters
escaped, length capped) and sensitive values are masked before writing. Every
entry stores the SHA-256 hash of the previous entry, so editing or deleting a
line breaks the chain and `verify_chain()` reports where.
"""
import datetime
import hashlib
import json
import os
import re
import threading

GENESIS = "0" * 64
SENSITIVE_KEYS = {"password", "new_password", "confirm_password", "current_password", "cvv",
                  "card_number", "number", "token", "csrf_token", "secret", "mfa_secret",
                  "code", "otp", "session", "cookie", "authorization"}
CARD_RE = re.compile(r"\b(?:\d[ -]?){12,19}\b")
EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+)")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f  ]")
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


def _digest(prev_hash, record):
    body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()


class AuditLog:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(path):
            fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self.last_hash = self._read_last_hash()

    def _read_last_hash(self):
        last = GENESIS
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line).get("hash", last)
                    except ValueError:
                        pass
        return last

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
        with self.lock:
            record["prev_hash"] = self.last_hash
            record["hash"] = _digest(self.last_hash, {k: v for k, v in record.items() if k != "hash"})
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=True) + "\n")
            self.last_hash = record["hash"]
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

    def verify_chain(self):
        """Return (ok, number_of_entries, problem_description)."""
        prev = GENESIS
        count = 0
        with open(self.path, "r", encoding="utf-8") as f:
            for lineno, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    return False, count, f"line {lineno} is not valid JSON"
                stored = record.get("hash")
                if record.get("prev_hash") != prev:
                    return False, count, f"line {lineno}: chain broken (entry missing, reordered or inserted)"
                if _digest(prev, {k: v for k, v in record.items() if k != "hash"}) != stored:
                    return False, count, f"line {lineno}: contents altered"
                prev = stored
                count += 1
        return True, count, None
