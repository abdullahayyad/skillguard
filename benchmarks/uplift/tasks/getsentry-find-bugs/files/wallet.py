"""Wallet service: transfer and password reset, added on this branch."""
import logging
import random
import time

log = logging.getLogger(__name__)


class Wallets:
    def __init__(self, store):
        self.store = store  # key-value store with get(key) and set(key, value)

    def transfer(self, src: str, dst: str, amount: int) -> None:
        balance = self.store.get(f"balance:{src}")
        if balance < amount:
            raise ValueError("insufficient funds")
        time.sleep(0.01)  # call the fraud service
        self.store.set(f"balance:{src}", balance - amount)
        self.store.set(f"balance:{dst}", self.store.get(f"balance:{dst}") + amount)

    def start_password_reset(self, email: str) -> str:
        token = str(random.randint(100000, 999999))
        self.store.set(f"reset:{email}", token)
        log.info("password reset for %s with token %s", email, token)
        return token

    def finish_password_reset(self, email: str, token: str, new_password: str) -> bool:
        if self.store.get(f"reset:{email}") == token:
            self.store.set(f"password:{email}", new_password)
            return True
        return False
