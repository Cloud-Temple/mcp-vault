"""Lecture unique du jeton `Authorization: Bearer` (v0.31.0).

Quatre lecteurs décodaient cet en-tête chacun à leur façon. Un octet non ASCII y
provoquait une erreur 500, déclenchable sans aucun droit : `hmac.compare_digest` refuse
les chaînes non ASCII, et `.decode()` les octets qui ne sont pas de l'UTF-8.
"""
import hmac


def bearer_token(scope) -> str:
    """Jeton présenté, ou "" si l'en-tête est absent ou d'une autre forme.

    Des octets illisibles deviennent U+FFFD : le jeton reste non vide et ne correspond à
    aucun jeton connu, donc il est refusé comme invalide.
    """
    raw = dict(scope.get("headers", [])).get(b"authorization", b"")
    return raw[7:].decode("utf-8", "replace") if raw.startswith(b"Bearer ") else ""


def same_secret(presented: str, expected: str) -> bool:
    """Comparaison à temps constant, sur les octets."""
    return hmac.compare_digest(presented.encode("utf-8", "replace"), expected.encode("utf-8", "replace"))
