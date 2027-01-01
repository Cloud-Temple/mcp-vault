"""Codes d'invitation : 128 bits, lisibles à voix haute, jamais stockés en clair."""
import base64
import hashlib
import re
import secrets


def fingerprint(escrow_public) -> str:
    """Empreinte de la clé de séquestre, la même que celle du client et de l'outil de cérémonie
    (client/core/src/crypto.rs, `fingerprint`)."""
    key = base64.b64decode(escrow_public)
    digest = hashlib.sha256(b"mcp-vault/personal/1/escrow-fingerprint\0" + len(key).to_bytes(4, "big") + key).digest()
    text = base64.b32encode(digest).decode()[:20]
    return "-".join(text[i:i + 4] for i in range(0, 20, 4))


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
