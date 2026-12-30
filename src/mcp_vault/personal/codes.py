"""Codes d'invitation : 128 bits, lisibles à voix haute, jamais stockés en clair."""
import base64
import hashlib
import re
import secrets


def new_code() -> str:
    raw = base64.b32encode(secrets.token_bytes(16)).decode().rstrip("=")
    return "-".join(raw[i:i + 5] for i in range(0, len(raw), 5))


def normalize(code) -> str:
    """Forme canonique ; "" si ce n'est pas un code."""
    if not isinstance(code, str) or len(code) > 64:
        return ""
    text = re.sub(r"[\s-]", "", code).upper().replace("0", "O").replace("1", "I")
    return text if re.fullmatch(r"[A-Z2-7]{26}", text) else ""


def code_hash(code) -> str:
    return hashlib.sha256(("mcp-vault/invitation/" + normalize(code)).encode()).hexdigest()
