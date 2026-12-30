# -*- coding: utf-8 -*-
"""
Audit Store — Journal d'audit MCP Vault.

Enregistre toutes les opérations MCP dans :
- Ring buffer mémoire (5000 entrées, accès rapide)
- Fichier JSONL persistant (/openbao/logs/audit-mcp.jsonl)
  ⚠️ LOCAL AU VOLUME `openbao-logs`, PAS synchronisé sur S3 : l'archive S3
  ne couvre que `openbao_data_dir` (/openbao/file). La trace survit à un
  redémarrage du conteneur, pas à la perte de l'hôte.

Chaque entrée contient :
- timestamp, client_name, tool_name, vault_id, status, detail, duration_ms

Usage :
    init_audit_store()      → Au démarrage (charge les dernières entrées)
    log_audit(...)          → Après chaque opération MCP
    get_audit_entries(...)  → Lecture avec filtres
"""

import collections
import contextvars
import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import get_settings

# =============================================================================
# Audit Store singleton
# =============================================================================

_audit_store = None

# Posée par l'API REST : dit si le traitement a déjà écrit sa trace, sinon le routeur en
# écrit une générique (issue #225).
rest_trace: contextvars.ContextVar = contextvars.ContextVar("rest_trace", default=None)


def get_audit_store() -> Optional["AuditStore"]:
    """Retourne l'Audit Store (None si non initialisé)."""
    return _audit_store


def init_audit_store():
    """Initialise l'Audit Store au démarrage."""
    global _audit_store
    settings = get_settings()
    if getattr(settings, "metadata_backend", "s3") == "postgres":
        _audit_store = None
        print("📋 Audit applicatif : PostgreSQL uniquement (sans archive JSONL locale)", file=sys.stderr)
        return
    log_dir = Path(settings.openbao_data_dir).parent / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    _audit_store = AuditStore(log_dir / "audit-mcp.jsonl")
    _audit_store.load_recent()
    print(f"📋 Audit Store initialisé ({_audit_store.count()} entrées chargées)", file=sys.stderr)


def log_audit(tool_name: str, status: str, vault_id: str = "",
              detail: str = "", duration_ms: float = 0, client_name: str = ""):
    """
    Enregistre un événement d'audit.

    Args:
        tool_name: Nom de l'outil MCP (ex: "vault_create", "secret_read")
        status: Résultat ("ok", "created", "deleted", "error", "updated")
        vault_id: Vault concerné (vide si pas applicable)
        detail: Détail additionnel (ex: path du secret, message d'erreur)
        duration_ms: Durée de l'opération en ms
        client_name: Nom du client (auto-détecté si vide)
    """
    trace = rest_trace.get()
    if trace is not None:
        trace["written"] = True
    store = get_audit_store()
    if not store:
        return
    store.refusals.flush(store)

    if not client_name:
        try:
            from .auth.context import get_current_client_name
            client_name = get_current_client_name()
        except Exception:
            client_name = "unknown"

    store.log(tool_name, status, vault_id, detail, duration_ms, client_name)


class RefusalLog:
    """Refus sans identité : une ligne par motif et par minute, avec le nombre d'omis.

    Sans cela, 5000 requêtes anonymes chassaient tout l'historique du tampon et
    remplissaient le disque du journal d'audit (v0.31.0).
    """

    WINDOW_SECONDS = 60.0
    MAX_REASONS = 64

    def __init__(self):
        self._open: dict = {}  # (outil, motif) → [début, omis]

    def flush(self, store):
        """Écrit le nombre de refus omis pendant les fenêtres terminées."""
        now = time.monotonic()
        for key, (start, omitted) in list(self._open.items()):
            if now - start >= self.WINDOW_SECONDS:
                self._open.pop(key, None)
                if omitted:
                    self._write(store, key[0], f"reason={key[1]} refus supplémentaires={omitted}")

    def record(self, store, tool: str, reason: str, detail: str):
        self.flush(store)
        key = (tool, reason)
        if key not in self._open and len(self._open) >= self.MAX_REASONS:
            key = (tool, "other")
        if key in self._open:
            self._open[key][1] += 1
            return
        self._open[key] = [time.monotonic(), 0]
        self._write(store, tool, detail)

    @staticmethod
    def _write(store, tool, detail):
        if store:
            store.log(tool, "denied", detail=detail, client_name="?")
        print(f"🛡️  {tool} deny: {detail}", file=sys.stderr)


_refusals_without_store = RefusalLog()


def log_anonymous_refusal(tool: str, reason: str, detail: str = ""):
    """Refus d'un appelant sans identité vérifiée. `reason` est un code fermé, jamais une
    valeur présentée par l'appelant."""
    store = get_audit_store()
    refusals = store.refusals if store else _refusals_without_store
    refusals.record(store, tool, reason, detail or f"reason={reason}")


# =============================================================================
# AuditStore — Ring buffer + fichier JSONL
# =============================================================================

# Codepoints neutralisés → espace. Défense CENTRALE anti-injection de ligne (#78) :
# tout champ texte versé à un journal est nettoyé ici, quel que soit l'appelant.
# Couvre C0 (0x00-0x1F) + DEL (0x7F) + C1 (0x80-0x9F, dont U+0085 NEL) + séparateurs
# de ligne/paragraphe Unicode (U+2028/U+2029) — tous interprétables comme un saut de
# ligne par un terminal ou un parseur. La validation à la source (is_safe_id,
# fullmatch) reste la défense-en-profondeur.
_AUDIT_CTRL_TO_SPACE = {
    i: 0x20
    for i in list(range(0x20)) + [0x7f] + list(range(0x80, 0xa0)) + [0x2028, 0x2029]
    # Demi-codets isolés : un JSON `"\ud800"` les produit et ils ne s'écrivent pas en
    # UTF-8. L'opération se faisait, sa trace était perdue.
    + list(range(0xd800, 0xe000))
}


def sanitize_audit_field(value) -> str:
    """Neutralise les caractères de contrôle d'un champ de journal.

    Publique : utilisable hors AuditStore (lignes stderr du PEP, logs serveur) pour
    garantir qu'aucune valeur externe ne forge de saut de ligne dans un log.
    Coercition défensive des non-str via str() ; si `__str__` lève (objet hostile),
    on retombe sur une sentinelle plutôt que de propager l'exception (#78).
    """
    if not isinstance(value, str):
        try:
            value = str(value)
        except Exception:
            return "<unrepresentable>"
    return value.translate(_AUDIT_CTRL_TO_SPACE)


class AuditStore:
    """
    Journal d'audit MCP avec ring buffer mémoire + fichier JSONL persistant.

    - Ring buffer : 5000 entrées en mémoire (accès rapide, filtrage)
    - Fichier JSONL : persistant sur le volume local `openbao-logs`.
      ⚠️ NON synchronisé sur S3 — l'archive ne couvre que le file backend
      OpenBao (`openbao_data_dir`), qui est un volume DISTINCT.
    - Chargement au startup : lit les dernières entrées du fichier
    """

    BUFFER_SIZE = 5000
    MAX_DETAIL_LEN = 500  # Tronquer les détails trop longs
    MAX_FILE_BYTES = 50 * 1024 * 1024  # puis rotation : audit-mcp.jsonl.1 … .5
    MAX_ARCHIVES = 5

    def __init__(self, jsonl_path: Path):
        self._buffer = collections.deque(maxlen=self.BUFFER_SIZE)
        self._jsonl_path = jsonl_path
        self._write_errors = 0
        self._write_lock = threading.Lock()
        self.refusals = RefusalLog()

    def _archive(self, number: int) -> Path:
        return self._jsonl_path.with_name(f"{self._jsonl_path.name}.{number}")

    def _rotate(self):
        for number in range(self.MAX_ARCHIVES - 1, 0, -1):
            if self._archive(number).exists():
                os.replace(self._archive(number), self._archive(number + 1))
        os.replace(self._jsonl_path, self._archive(1))

    @staticmethod
    def _tail(path: Path, count: int) -> list[str]:
        """Dernières lignes d'un fichier, lu par blocs DEPUIS LA FIN : un journal ancien
        peut peser plusieurs Gio et serait sinon parcouru à chaque démarrage."""
        if count <= 0 or not path.exists():
            return []
        blocks, newlines = [], 0
        with open(path, "rb") as f:
            position = f.seek(0, os.SEEK_END)
            while position > 0 and newlines <= count:
                size = min(65536, position)
                position -= size
                f.seek(position)
                blocks.append(f.read(size))
                newlines += blocks[-1].count(b"\n")
        lines = b"".join(reversed(blocks)).split(b"\n")
        if position > 0:
            lines = lines[1:]  # première ligne coupée
        return [line.decode("utf-8", "replace") for line in lines if line.strip()][-count:]

    def load_recent(self):
        """Charge les dernières entrées depuis le fichier JSONL."""
        try:
            lines = self._tail(self._jsonl_path, self.BUFFER_SIZE)
            # Juste après une rotation, le fichier courant est presque vide.
            lines = self._tail(self._archive(1), self.BUFFER_SIZE - len(lines)) + lines
            for line in lines:
                line = line.strip()
                if line:
                    try:
                        entry = json.loads(line)
                        # #78 : re-sanitiser TOUTE valeur textuelle au rechargement —
                        # une entrée écrite avant le durcissement (ou par un autre
                        # writer) ne doit réintroduire AUCUN caractère de contrôle dans
                        # le buffer mémoire (couvre ts, detail, et tout champ str, pas
                        # une liste figée de clés).
                        if isinstance(entry, dict):
                            for _k, _v in entry.items():
                                if isinstance(_v, str):
                                    entry[_k] = sanitize_audit_field(_v)
                            self._buffer.append(entry)
                    except json.JSONDecodeError:
                        pass
        except Exception as e:
            print(f"⚠️  Audit load: {e}", file=sys.stderr)

    def log(self, tool_name: str, status: str, vault_id: str = "",
            detail: str = "", duration_ms: float = 0, client_name: str = ""):
        """Enregistre un événement d'audit."""
        now = datetime.now(timezone.utc)

        # #78 : neutraliser les caractères de contrôle de TOUS les champs texte AVANT
        # de construire l'entrée (anti-injection de ligne d'audit / manipulation du buffer).
        client_name = sanitize_audit_field(client_name)
        tool_name = sanitize_audit_field(tool_name)
        vault_id = sanitize_audit_field(vault_id)
        status = sanitize_audit_field(status)
        detail = sanitize_audit_field(detail)

        # Tronquer le détail si trop long
        if len(detail) > self.MAX_DETAIL_LEN:
            detail = detail[:self.MAX_DETAIL_LEN] + "…"

        # Catégoriser l'opération
        category = _categorize_tool(tool_name)

        entry = {
            "ts": now.isoformat(),
            "client": client_name,
            "tool": tool_name,
            "category": category,
            "vault_id": vault_id,
            "status": status,
            "detail": detail,
            "duration_ms": round(duration_ms, 1),
        }

        # Ring buffer
        self._buffer.append(entry)

        # Fichier JSONL (append)
        try:
            with self._write_lock:
                with open(self._jsonl_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
                    full = f.tell() >= self.MAX_FILE_BYTES
                if full:
                    self._rotate()
        except Exception as e:
            self._write_errors += 1
            print(
                f"⚠️  AuditStore write error ({self._write_errors}) "
                f"path={self._jsonl_path}: {type(e).__name__}: {e}",
                file=sys.stderr,
            )

    def count(self) -> int:
        """Nombre d'entrées dans le ring buffer."""
        return len(self._buffer)

    def get_entries(self, limit: int = 100, client: str = "",
                    vault_id: str = "", tool: str = "",
                    category: str = "", status: str = "",
                    since: str = "") -> list:
        """
        Retourne les entrées d'audit filtrées (plus récentes en premier).

        Args:
            limit: Nombre max d'entrées (défaut 100, max 1000)
            client: Filtrer par client_name
            vault_id: Filtrer par vault_id
            tool: Filtrer par tool_name (supporte wildcards via startswith)
            category: Filtrer par catégorie (system, vault, secret, ssh, policy, token)
            status: Filtrer par status (ok, error, created, deleted, updated)
            since: Entrées après cette date ISO 8601 (UTC si le fuseau est absent).
                ValueError si ce n'est pas une date.
        """
        after = _parse_date(since) if since else None
        limit = min(limit, 1000)
        results = []

        for entry in reversed(self._buffer):
            if len(results) >= limit:
                break

            # Filtres
            if client and entry.get("client") != client:
                continue
            if vault_id and entry.get("vault_id") != vault_id:
                continue
            if tool:
                if "*" in tool:
                    prefix = tool.replace("*", "")
                    if not entry.get("tool", "").startswith(prefix):
                        continue
                elif entry.get("tool") != tool:
                    continue
            if category and entry.get("category") != category:
                continue
            if status and entry.get("status") != status:
                continue
            if after:
                try:
                    if _parse_date(entry.get("ts", "")) < after:
                        continue
                except (TypeError, ValueError):
                    continue

            results.append(entry)

        return results

    def get_stats(self) -> dict:
        """Statistiques d'audit (pour le dashboard)."""
        total = len(self._buffer)
        if total == 0:
            return {"total": 0, "by_category": {}, "by_status": {}, "by_client": {}, "write_errors": self._write_errors}

        by_category = {}
        by_status = {}
        by_client = {}

        for entry in self._buffer:
            cat = entry.get("category", "other")
            by_category[cat] = by_category.get(cat, 0) + 1

            st = entry.get("status", "?")
            by_status[st] = by_status.get(st, 0) + 1

            cl = entry.get("client", "?")
            by_client[cl] = by_client.get(cl, 0) + 1

        return {
            "total": total,
            "by_category": dict(sorted(by_category.items(), key=lambda x: -x[1])),
            "by_status": dict(sorted(by_status.items(), key=lambda x: -x[1])),
            "by_client": dict(sorted(by_client.items(), key=lambda x: -x[1])),
            "write_errors": self._write_errors,
        }


# =============================================================================
# Helpers
# =============================================================================

def _parse_date(value: str) -> datetime:
    date = datetime.fromisoformat(value)
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)


def _categorize_tool(tool_name: str) -> str:
    """Catégorise un outil MCP pour le filtrage et l'affichage."""
    if tool_name.startswith("system_"):
        return "system"
    if tool_name.startswith("vault_"):
        return "vault"
    if tool_name.startswith("secret_"):
        return "secret"
    if tool_name.startswith("ssh_"):
        return "ssh"
    if tool_name.startswith("policy_"):
        return "policy"
    if tool_name.startswith("token_"):
        return "token"
    if tool_name.startswith("audit_"):
        return "audit"
    return "other"
