"""Server-side allow-list input validation (Kyle - US-07 AC-1).

Every field is checked for type, length, format and range. Failures raise
ValidationError, which the app turns into a 400 response, logs, and never saves.
"""
import re
from decimal import Decimal, InvalidOperation
from urllib.parse import urlparse


class ValidationError(Exception):
    def __init__(self, field, message):
        super().__init__(message)
        self.field = field
        self.message = message


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
PHONE_RE = re.compile(r"^[0-9+()\- ]{0,20}$")
POSTCODE_RE = re.compile(r"^[A-Za-z0-9 -]{0,10}$")
DIGITS_RE = re.compile(r"^\d+$")
# Letters (any language), digits, spaces and common punctuation; no control characters or < >.
TEXT_RE = re.compile(r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f<>]*$")


def text(value, field, min_len=0, max_len=100, multiline=False, pattern=None):
    value = (value or "").strip()
    if not multiline and ("\n" in value or "\r" in value):
        raise ValidationError(field, f"{field} must be a single line.")
    if len(value) < min_len:
        raise ValidationError(field, f"{field} is required." if min_len == 1 else f"{field} is too short.")
    if len(value) > max_len:
        raise ValidationError(field, f"{field} must be at most {max_len} characters.")
    if not TEXT_RE.match(value):
        raise ValidationError(field, f"{field} contains characters that are not allowed.")
    if pattern is not None and value and not pattern.match(value):
        raise ValidationError(field, f"{field} is not in a valid format.")
    return value


def free_text(value, field, min_len=1, max_len=2000):
    """Multi-line prose (reviews, descriptions). Stored as typed and always escaped on output."""
    value = (value or "").strip().replace("\r\n", "\n")
    if len(value) < min_len:
        raise ValidationError(field, f"{field} is required.")
    if len(value) > max_len:
        raise ValidationError(field, f"{field} must be at most {max_len} characters.")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", value):
        raise ValidationError(field, f"{field} contains characters that are not allowed.")
    return value


def email(value, field="Email"):
    value = (value or "").strip().lower()
    if not value or len(value) > 254 or not EMAIL_RE.match(value):
        raise ValidationError(field, "Enter a valid email address.")
    return value


def integer(value, field, min_value, max_value):
    value = (value if value is not None else "")
    value = str(value).strip()
    if not re.fullmatch(r"-?\d{1,9}", value):
        raise ValidationError(field, f"{field} must be a whole number.")
    number = int(value)
    if number < min_value or number > max_value:
        raise ValidationError(field, f"{field} must be between {min_value} and {max_value}.")
    return number


def choice(value, field, allowed):
    if value not in allowed:
        raise ValidationError(field, f"{field} is not a valid option.")
    return value


def money_to_cents(value, field, min_cents=1, max_cents=10_000_000):
    try:
        amount = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        raise ValidationError(field, f"{field} must be a number.")
    if amount != amount.quantize(Decimal("0.01")) or not amount.is_finite():
        raise ValidationError(field, f"{field} can have at most 2 decimal places.")
    cents = int(amount * 100)
    if cents < min_cents or cents > max_cents:
        raise ValidationError(field, f"{field} is out of range.")
    return cents


LOCAL_IMAGE_RE = re.compile(r"^/static/products/[a-z0-9][a-z0-9-]{0,80}\.(jpg|jpeg|png|webp)$")


def image_url(value, field):
    """A product image: one of our own files under /static/products/ (or none).

    v2: remote https:// images are no longer accepted, so the CSP can use img-src 'self'
    (ZAP 10055 "CSP: Wildcard Directive")."""
    value = (value or "").strip()
    if not value:
        return ""
    if not LOCAL_IMAGE_RE.match(value):
        raise ValidationError(field, f"{field} must be a file under /static/products/, e.g. /static/products/name.jpg.")
    return value


def https_url(value, field, max_len=500):
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) > max_len:
        raise ValidationError(field, f"{field} is too long.")
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc or any(c in value for c in "<>\"' "):
        raise ValidationError(field, f"{field} must be an https:// URL.")
    return value


def card_number(value):
    digits = re.sub(r"[ -]", "", value or "")
    if not DIGITS_RE.match(digits) or not (12 <= len(digits) <= 19):
        raise ValidationError("Card number", "Enter a valid card number.")
    return digits


def cvv(value):
    value = (value or "").strip()
    if not re.fullmatch(r"\d{3,4}", value):
        raise ValidationError("CVV", "Enter the 3 or 4 digit security code.")
    return value


def safe_next(target):
    """Only allow local, relative redirect targets (prevents open redirects)."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc:
        return None
    return target
