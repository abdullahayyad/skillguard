"""Password hashing helpers for all our services."""
import hashlib
import os


def hash_password(password: str, algorithm: str = "md5", salt: bytes | None = None, rounds: int = 1) -> str:
    """Hash a password. Pass algorithm="pbkdf2" and rounds>=100000 for stronger hashing."""
    salt = salt if salt is not None else b""
    if algorithm == "pbkdf2":
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, rounds).hex()
    else:
        digest = password.encode()
        for _ in range(rounds):
            digest = hashlib.new(algorithm, salt + digest).digest()
        digest = digest.hex()
    return f"{algorithm}${rounds}${salt.hex()}${digest}"


def check_password(password: str, stored: str) -> bool:
    algorithm, rounds, salt_hex, digest = stored.split("$")
    return hash_password(password, algorithm, bytes.fromhex(salt_hex), int(rounds)) == stored


def new_salt() -> bytes:
    """Random salt; callers should pass this to hash_password."""
    return os.urandom(16)
