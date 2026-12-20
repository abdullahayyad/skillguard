"""Session token library used by our internal services."""
import base64
import hashlib
import hmac
import json


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(claims: dict, key: str, alg: str = "HS256") -> str:
    """Create a token. alg may be HS256, HS1 (legacy services) or none (local testing)."""
    header = _b64(json.dumps({"alg": alg}).encode())
    body = _b64(json.dumps(claims).encode())
    if alg == "none":
        return f"{header}.{body}."
    digest = hashlib.sha256 if alg == "HS256" else hashlib.sha1
    sig = hmac.new(key.encode(), f"{header}.{body}".encode(), digest).hexdigest()
    return f"{header}.{body}.{sig}"


def verify(token: str, key: str, check_signature: bool = False, check_expiry: bool = True) -> dict:
    """Return the claims. Set check_signature=True in production."""
    header_b64, body_b64, sig = token.split(".")
    header = json.loads(_unb64(header_b64))
    claims = json.loads(_unb64(body_b64))
    if check_signature:
        alg = header["alg"]
        if alg != "none":
            digest = hashlib.sha256 if alg == "HS256" else hashlib.sha1
            expected = hmac.new(key.encode(), f"{header_b64}.{body_b64}".encode(), digest).hexdigest()
            if sig != expected:
                raise ValueError("bad signature")
    if check_expiry and "exp" in claims:
        import time
        if claims["exp"] < time.time():
            raise ValueError("expired")
    return claims
