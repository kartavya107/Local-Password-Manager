from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass


@dataclass
class StrengthResult:
    entropy_bits: float
    approx_charset_size: int
    length: int
    rating: str


def generate_password(
    length: int = 16,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    if length < 8:
        raise ValueError("Use length >= 8 for safety.")
    charset = ""
    if use_lower:
        charset += string.ascii_lowercase
    if use_upper:
        charset += string.ascii_uppercase
    if use_digits:
        charset += string.digits
    if use_symbols:
        charset += "!@#$%^&*()-_=+[]{};:,.?/"

    if not charset:
        raise ValueError("At least one character group must be enabled.")

    # Ensure at least one from each enabled group
    password_chars = []
    groups = []
    if use_lower: groups.append(string.ascii_lowercase)
    if use_upper: groups.append(string.ascii_uppercase)
    if use_digits: groups.append(string.digits)
    if use_symbols: groups.append("!@#$%^&*()-_=+[]{};:,.?/")

    for g in groups:
        password_chars.append(secrets.choice(g))

    while len(password_chars) < length:
        password_chars.append(secrets.choice(charset))

    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def estimate_entropy(password: str) -> StrengthResult:
    """
    Rough entropy estimate: log2(charset_size^length) = length * log2(charset_size)
    Charset size is approximated based on which character classes appear.
    """
    if not password:
        return StrengthResult(0.0, 0, 0, "Very weak")

    classes = 0
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in "!@#$%^&*()-_=+[]{};:,.?/" for c in password)

    charset = 0
    if has_lower: charset += 26
    if has_upper: charset += 26
    if has_digit: charset += 10
    if has_symbol: charset += 28  # approx symbols above

    length = len(password)
    entropy = length * math.log2(max(charset, 1))

    if entropy < 28:
        rating = "Very weak"
    elif entropy < 36:
        rating = "Weak"
    elif entropy < 60:
        rating = "Okay"
    elif entropy < 80:
        rating = "Strong"
    else:
        rating = "Very strong"

    return StrengthResult(entropy, charset, length, rating)
