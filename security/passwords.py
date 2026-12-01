"""Password hashing and policy (Luke - US-05 AC-1, AC-2).

* Argon2id via argon2-cffi (unique random salt per hash, encoded in the hash string).
* Minimum 12 characters, maximum 128; long passphrases (64+) accepted unaltered.
* Passwords on the common-password list (19,640 entries from Django's list) are rejected.
"""
import os

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_LENGTH = 12
MAX_LENGTH = 128

_hasher = PasswordHasher()  # argon2id, library defaults (RFC 9106 low-memory profile)
_DUMMY_HASH = _hasher.hash("timing-equaliser-not-a-real-password")

with open(os.path.join(os.path.dirname(__file__), "common-passwords.txt"), encoding="utf-8") as _f:
    COMMON = {line.strip().lower() for line in _f if line.strip()}


def policy_error(password, email=None, name=None):
    """Return an error message, or None if the password is acceptable."""
    if len(password) < MIN_LENGTH:
        return f"Password must be at least {MIN_LENGTH} characters."
    if len(password) > MAX_LENGTH:
        return f"Password must be at most {MAX_LENGTH} characters."
    if password.lower() in COMMON:
        return "That password is too common. Please choose a different one."
    if email and password.lower() == email.lower():
        return "Password must not be your email address."
    return None


def hash_password(password):
    return _hasher.hash(password)


def verify_password(stored_hash, password):
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash):
    try:
        return _hasher.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def burn_time(password):
    """Spend the same effort as a real verification (used for unknown emails)."""
    verify_password(_DUMMY_HASH, password)
