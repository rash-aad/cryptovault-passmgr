"""Cryptographically secure random password generation."""

from __future__ import annotations

import secrets
import string

AMBIGUOUS = "Il1O0"


def generate_password(length: int = 20, use_symbols: bool = True, avoid_ambiguous: bool = True) -> str:
    if length < 8:
        raise ValueError("length must be >= 8 for a reasonably strong password")

    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += "!@#$%^&*()-_=+[]{}"
    if avoid_ambiguous:
        alphabet = "".join(c for c in alphabet if c not in AMBIGUOUS)

    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in password)
            and any(c.isupper() for c in password)
            and any(c.isdigit() for c in password)
        ):
            return password
