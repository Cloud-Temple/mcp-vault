"""Formes acceptées des clients. Tout ce qui n'est pas décrit ici est refusé."""
import base64
import binascii
import re
import uuid

from .store import Refused

MAX_CONTENT = 256 * 1024
STATES = ("live", "trash")
PLATFORMS = ("macos", "windows", "linux", "other")


def invalid(message):
    raise Refused(400, "invalid_input", message)


def exact(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= set(value) <= set(required) | set(optional):
        invalid("Champs attendus : " + ", ".join(sorted(required)))
    return value


def text(value, name, maximum, *, minimum=1):
    if not isinstance(value, str) or not minimum <= len(value.strip()) <= maximum or re.search(r"[\x00-\x1f\x7f]", value):
        invalid(f"{name} : {minimum} à {maximum} caractères, sans caractère de contrôle")
    return value.strip()


def identifier(value, name="identifiant"):
    try:
        if isinstance(value, str) and str(uuid.UUID(value)) == value:
            return value
    except ValueError:
        pass
    invalid(f"{name} : UUID attendu")


def integer(value, name, minimum, maximum):
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        invalid(f"{name} : entier de {minimum} à {maximum}")
    return value


def binary(value, name, maximum, *, exact_size=None, minimum=1):
    """Base64 canonique (sans espace ni variante) ; rendu tel quel."""
    if not isinstance(value, str) or len(value) > (maximum + 2) // 3 * 4:
        invalid(f"{name} : {maximum} octets au plus")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        invalid(f"{name} : base64 attendu")
    if base64.b64encode(raw).decode() != value or not minimum <= len(raw) <= maximum or exact_size is not None and len(raw) != exact_size:
        invalid(f"{name} : taille ou forme invalide")
    return value


def token_hash(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        invalid("token_hash : empreinte SHA-256 attendue")
    return value


def kdf(value):
    exact(value, ("name", "salt", "memory_kib", "iterations", "parallelism"))
    if value["name"] != "argon2id-1.3":
        invalid("Dérivation inconnue")
    binary(value["salt"], "salt", 16, exact_size=16)
    # Bornes hautes : un paramètre absurde bloquerait les autres postes à l'ouverture.
    integer(value["memory_kib"], "memory_kib", 65536, 1048576)
    integer(value["iterations"], "iterations", 2, 20)
    integer(value["parallelism"], "parallelism", 1, 16)


def bundle(value):
    exact(value, ("format", "kdf", "sealed", "rank", "signature"))
    if value["format"] != 1:
        invalid("Format de clés inconnu")
    kdf(value["kdf"])
    binary(value["sealed"], "sealed", 1024, minimum=60)
    integer(value["rank"], "rank", 1, 2**31 - 1)
    binary(value["signature"], "signature", 64, exact_size=64)
    return value


def key_record(value):
    exact(value, ("format", "generation", "for_owner", "for_escrow", "signature"))
    if value["format"] != 1:
        invalid("Format de clé de coffre inconnu")
    integer(value["generation"], "generation", 1, 2**31 - 1)
    for name in ("for_owner", "for_escrow"):
        binary(value[name], name, 80, exact_size=80)
    binary(value["signature"], "signature", 64, exact_size=64)
    return value


def wrapped_key(value):
    return binary(value, "wrapped_key", 60, exact_size=60)


def item(value):
    exact(value, ("mutation_id", "parent", "resolves", "state", "generation", "wrapped_key", "content"))
    identifier(value["mutation_id"], "mutation_id")
    if value["parent"] is not None:
        exact(value["parent"], ("epoch", "revision"))
        identifier(value["parent"]["epoch"], "epoch")
        integer(value["parent"]["revision"], "revision", 1, 2**62)
    if not isinstance(value["resolves"], list) or len(value["resolves"]) > 10 or len(set(map(str, value["resolves"]))) != len(value["resolves"]):
        invalid("resolves : dix identifiants distincts au plus")
    for branch in value["resolves"]:
        identifier(branch, "resolves")
    if value["state"] not in STATES:
        invalid("state : live ou trash")
    integer(value["generation"], "generation", 1, 2**31 - 1)
    wrapped_key(value["wrapped_key"])
    binary(value["content"], "content", MAX_CONTENT, minimum=28)
    return value


def escrow(value):
    binary(value, "escrow_public", 32, exact_size=32)
    return value
