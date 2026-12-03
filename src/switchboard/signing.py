import hmac
import re

STRIPE_SIGNATURE_HEADER = "Stripe-Signature"
HEADER_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def hmac_sha256(secret: str | bytes, body: bytes) -> str:
    key = secret.encode() if isinstance(secret, str) else secret
    return hmac.digest(key, body, "sha256").hex()


def stripe_signature(secret: str | bytes, body: bytes, timestamp: int) -> str:
    message = f"{timestamp}.".encode() + body
    return f"t={timestamp},v1={hmac_sha256(secret, message)}"
