"""Card number encryption at rest (Simon - US-04 AC-2).

AES-256-GCM (authenticated encryption) with a random 96-bit nonce per value.
The key comes from the CARD_ENCRYPTION_KEY environment variable. The owning
user's ID is bound as associated data, so a ciphertext copied into another
user's row - or altered in any way - fails to decrypt.
"""
import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = b"v1"


class CardDecryptError(Exception):
    pass


class CardCipher:
    def __init__(self, key):
        self._aead = AESGCM(key)

    @staticmethod
    def _aad(user_id):
        return b"pinecrest-card|" + str(int(user_id)).encode()

    def encrypt(self, number, user_id):
        nonce = os.urandom(12)
        ct = self._aead.encrypt(nonce, number.encode(), self._aad(user_id))
        return (VERSION + b"." + base64.urlsafe_b64encode(nonce + ct)).decode()

    def decrypt(self, token, user_id):
        try:
            version, blob = token.encode().split(b".", 1)
            if version != VERSION:
                raise CardDecryptError("unknown version")
            raw = base64.urlsafe_b64decode(blob)
            return self._aead.decrypt(raw[:12], raw[12:], self._aad(user_id)).decode()
        except (ValueError, InvalidTag) as exc:
            raise CardDecryptError("card data failed integrity check") from exc


def mask(brand, last4):
    return f"{brand or 'Card'} •••• {last4}"
