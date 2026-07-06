import base64
import hashlib
import os

from django.conf import settings


def get_whatsapp_crypto_key():
    key = os.getenv("WHATSAPP_CRYPTO_KEY")
    if key:
        return key.encode("utf-8")

    secret_key = getattr(settings, "SECRET_KEY", None)
    if not secret_key:
        raise ValueError("WhatsApp crypto key is not configured.")

    digest = hashlib.sha256(secret_key.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)
