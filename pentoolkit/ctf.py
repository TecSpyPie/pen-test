"""Small, dependency-free CTF / crypto helpers.

Encoders and decoders, hashing, and a heuristic hash-type guesser. Handy in
labs and CTFs; none of it touches the network.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import binascii
from typing import List

# ---- encode / decode ----------------------------------------------------

def encode(scheme: str, text: str) -> str:
    data = text.encode()
    if scheme == "base64":
        return base64.b64encode(data).decode()
    if scheme == "base32":
        return base64.b32encode(data).decode()
    if scheme == "hex":
        return data.hex()
    if scheme == "url":
        from urllib.parse import quote
        return quote(text, safe="")
    if scheme == "rot13":
        return codecs.encode(text, "rot13")
    if scheme == "binary":
        return " ".join(format(b, "08b") for b in data)
    raise ValueError(f"unknown scheme: {scheme}")


def decode(scheme: str, text: str) -> str:
    if scheme == "base64":
        return base64.b64decode(_pad(text)).decode("utf-8", "replace")
    if scheme == "base32":
        return base64.b32decode(text.upper()).decode("utf-8", "replace")
    if scheme == "hex":
        return bytes.fromhex(text.replace(" ", "")).decode("utf-8", "replace")
    if scheme == "url":
        from urllib.parse import unquote
        return unquote(text)
    if scheme == "rot13":
        return codecs.decode(text, "rot13")
    if scheme == "binary":
        bits = text.split()
        return bytes(int(b, 2) for b in bits).decode("utf-8", "replace")
    raise ValueError(f"unknown scheme: {scheme}")


def _pad(s: str) -> str:
    return s + "=" * (-len(s) % 4)


# ---- hashing -------------------------------------------------------------

def hash_text(algo: str, text: str) -> str:
    algo = algo.lower()
    if algo not in hashlib.algorithms_available:
        raise ValueError(f"unknown algorithm: {algo}")
    h = hashlib.new(algo)
    h.update(text.encode())
    return h.hexdigest()


# ---- hash identification -------------------------------------------------

_HASH_SIGNATURES = [
    (32, "hex", ["MD5", "NTLM", "MD4"]),
    (40, "hex", ["SHA-1"]),
    (56, "hex", ["SHA-224"]),
    (64, "hex", ["SHA-256"]),
    (96, "hex", ["SHA-384"]),
    (128, "hex", ["SHA-512"]),
]


def identify_hash(value: str) -> List[str]:
    v = value.strip()
    # Prefixed formats first.
    if v.startswith("$2a$") or v.startswith("$2b$") or v.startswith("$2y$"):
        return ["bcrypt"]
    if v.startswith("$1$"):
        return ["md5crypt"]
    if v.startswith("$5$"):
        return ["sha256crypt"]
    if v.startswith("$6$"):
        return ["sha512crypt"]
    if v.startswith("$argon2"):
        return ["argon2"]
    is_hex = all(c in "0123456789abcdefABCDEF" for c in v)
    guesses: List[str] = []
    for length, kind, names in _HASH_SIGNATURES:
        if kind == "hex" and is_hex and len(v) == length:
            guesses.extend(names)
    return guesses or ["unknown"]
