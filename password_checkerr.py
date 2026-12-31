#!/usr/bin/env python3
"""Password Strength Analyzer: rates a password, suggests stronger ones
and blocks reuse of old passwords."""
import getpass
import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
import string

COMMON = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "111111", "letmein", "welcome", "admin", "iloveyou", "monkey",
    "dragon", "football", "sunshine", "princess", "passw0rd",
}
SEQUENCES = (string.ascii_lowercase, string.digits,
             "qwertyuiop", "asdfghjkl", "zxcvbnm")
LEET = str.maketrans("@4$5013!7", "aassoleit")
LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"]
DB_FILE = "password_history.db"
ITERATIONS = 600_000
WORDS = """amber anchor apple arrow basket beacon bridge bucket candle canyon
carpet castle cedar cherry circle cloud cobalt copper coral cotton crystal
desert diamond eagle ember engine falcon feather forest fossil garden ginger
glacier granite guitar hammer harbor helmet honey island ivory jacket jungle
kettle ladder lantern lemon lizard magnet mango marble meadow mirror monsoon
needle nickel oasis ocean olive orange orchid paddle pebble pepper piano
pillow planet pocket pumpkin quartz rabbit radio raven river rocket saddle
salmon sapphire shadow silver spider spiral sunset tiger timber tomato
tunnel turtle umbrella valley velvet violin walnut window winter yellow""".split()


def has_sequence(text, size=4):
    text = text.lower()
    for seq in SEQUENCES:
        for row in (seq, seq[::-1]):
            if any(row[i:i + size] in text for i in range(len(row) - size + 1)):
                return True
    return False


def is_common(password):
    lower = password.lower()
    # also catch variations such as Password123! or P@ssw0rd
    base = lower.rstrip(string.digits + string.punctuation)
    return any(word in COMMON for word in (lower, base, base.translate(LEET)))


def entropy_bits(password):
    """Upper-bound estimate: length x log2(character pool size)."""
    pool = 0
    for chars in (string.ascii_lowercase, string.ascii_uppercase,
                  string.digits, string.punctuation + " "):
        if any(c in chars for c in password):
            pool += len(chars)
    if any(not c.isascii() for c in password):
        pool += 100
    return len(password) * math.log2(pool) if pool else 0.0


def evaluate(password):
    """Return (score 0-4, entropy bits, list of suggestions)."""
    tips = []
    bits = entropy_bits(password)
    score = sum(bits >= limit for limit in (28, 40, 60, 80))

    if len(password) < 12:
        tips.append("Use at least 12 characters; a passphrase works well.")
        score = min(score, 2)
    if len(password) < 8:
        score = min(score, 1)

    kinds = [r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"]
    if sum(bool(re.search(k, password)) for k in kinds) < 3 and len(password) < 16:
        tips.append("Mix upper and lower case letters, numbers and symbols.")
    if len(set(password)) < len(password) / 2:
        tips.append("Too few unique characters; use more variety.")
        score -= 1
    if re.search(r"(.)\1\1", password):
        tips.append("Avoid repeating a character three or more times.")
        score -= 1
    if has_sequence(password):
        tips.append("Avoid sequences such as 1234, abcd or qwerty.")
        score -= 1
    if re.search(r"(19|20)\d\d", password):
        tips.append("Avoid years, especially a birth year.")
        score -= 1
    if is_common(password):
        tips.append("This is based on a very common password. Choose another.")
        score = 0

    return max(score, 0), bits, tips


def suggest():
    """Random alternatives, using the cryptographically secure secrets module."""
    words = [secrets.choice(WORDS).title() for _ in range(5)]
    phrase = "-".join(words) + f"-{secrets.randbelow(100):02d}"
    chars = string.ascii_letters + string.digits + "!@#$%^&*?"
    while True:
        random_pw = "".join(secrets.choice(chars) for _ in range(16))
        if evaluate(random_pw)[0] == 4:
            return phrase, random_pw


def open_db(path=DB_FILE):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS history (salt BLOB, hash BLOB)")
    if path != ":memory:":
        os.chmod(path, 0o600)  # owner-only on Linux
    return db


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def is_reused(db, password):
    return any(hmac.compare_digest(hash_password(password, salt), stored)
               for salt, stored in db.execute("SELECT salt, hash FROM history"))


def remember(db, password):
    """Store only a random salt and a slow hash, never the password."""
    salt = os.urandom(16)
    with db:
        db.execute("INSERT INTO history VALUES (?, ?)",
                   (salt, hash_password(password, salt)))


def main():
    print("=== Password Strength Analyzer ===")
    print("Typing is hidden. Press Enter on an empty line to quit.")
    db = open_db()
    while True:
        try:
            password = getpass.getpass("\nEnter a password: ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not password:
            break
        score, bits, tips = evaluate(password)
        reused = is_reused(db, password)
        bar = "#" * (score + 1) + "-" * (4 - score)
        print(f"Strength: [{bar}] {LABELS[score]}")
        print(f"Length: {len(password)} | Unique characters: "
              f"{len(set(password))} | Estimated entropy: {bits:.0f} bits")
        if reused:
            print(" - You have used this password before. Do not reuse it.")
        for tip in tips:
            print(f" - {tip}")

        if reused or score < 3:
            phrase, random_pw = suggest()
            print("Stronger alternatives:")
            print(f"  Passphrase: {phrase}")
            print(f"  Random:     {random_pw}")
        elif input("Save to history to block reuse? (y/n): ").lower() == "y":
            remember(db, password)
            print("Saved (salted hash only).")
    db.close()


if __name__ == "__main__":
    main()
