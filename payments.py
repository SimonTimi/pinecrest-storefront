"""SandboxPay - a mock card payment gateway.

This module simulates a card processor so the shop can run end-to-end
without contacting any real payment provider. Only synthetic test card
numbers should ever be used with this application.

Test cards (any future expiry, any 3-digit CVV):
    4242 4242 4242 4242   Visa        -> approved
    5555 5555 5555 4444   Mastercard  -> approved
    4000 0000 0000 0002   Visa        -> declined (generic)
    4000 0000 0000 9995   Visa        -> declined (insufficient funds)
Any other number that passes the Luhn check is approved.
"""
import datetime
import uuid

DECLINE_CARDS = {
    "4000000000000002": "Card declined",
    "4000000000009995": "Insufficient funds",
}


class PaymentResult:
    def __init__(self, approved, reference=None, message=""):
        self.approved = approved
        self.reference = reference
        self.message = message


def normalise(number):
    return "".join(ch for ch in (number or "") if ch.isdigit())


def luhn_valid(number):
    digits = [int(d) for d in number]
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return len(digits) >= 12 and checksum % 10 == 0


def card_brand(number):
    if number.startswith("4"):
        return "Visa"
    if number[:2] in {"51", "52", "53", "54", "55"} or number[:4].isdigit() and 2221 <= int(number[:4]) <= 2720:
        return "Mastercard"
    if number[:2] in {"34", "37"}:
        return "Amex"
    return "Card"


def charge(number, exp_month, exp_year, cvv, amount_cents):
    number = normalise(number)
    if not luhn_valid(number):
        return PaymentResult(False, message="Invalid card number")
    try:
        exp_month = int(exp_month)
        exp_year = int(exp_year)
    except (TypeError, ValueError):
        return PaymentResult(False, message="Invalid expiry date")
    if exp_year < 100:
        exp_year += 2000
    today = datetime.date.today()
    if not (1 <= exp_month <= 12) or (exp_year, exp_month) < (today.year, today.month):
        return PaymentResult(False, message="Card expired")
    if not (cvv and cvv.isdigit() and len(cvv) in (3, 4)):
        return PaymentResult(False, message="Invalid CVV")
    if number in DECLINE_CARDS:
        return PaymentResult(False, message=DECLINE_CARDS[number])
    return PaymentResult(True, reference="SBX-" + uuid.uuid4().hex[:12].upper(),
                         message="Approved")
