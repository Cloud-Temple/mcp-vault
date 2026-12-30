"""Coffres en cours d'utilisation par un travail en thread (v0.31.0).

Une opération autorisée peut attendre son tour dans un thread. Si le coffre était
supprimé puis recréé par quelqu'un d'autre pendant ce temps, elle agirait sur le
coffre du nouveau propriétaire. Un coffre en usage ne peut donc pas être supprimé, et
un coffre en suppression ne peut pas être utilisé.

Rien n'attend sur un verrou : le registre n'est tenu que quelques instructions et un
conflit rend une erreur. Il fonctionne depuis la boucle comme depuis un thread, donc
dans les deux profils de métadonnées. Portée : le processus (instance unique).
"""
import asyncio
import threading
import time
from collections import Counter
from contextlib import asynccontextmanager, contextmanager

_lock = threading.Lock()
_usages: Counter = Counter()
_deletions: set[str] = set()

DELETE_WAIT_SECONDS = 2.0


class VaultBusy(Exception):
    """Coffre en suppression, ou encore utilisé après l'attente maximale."""


@contextmanager
def in_use(vault_id: str):
    """À prendre sans point de suspension après l'autorisation, et à garder jusqu'à la fin
    RÉELLE du thread (`run_blocking` ne rend la main qu'à ce moment, même annulé)."""
    with _lock:
        if vault_id in _deletions:
            raise VaultBusy(f"Le coffre '{vault_id}' est en cours de suppression")
        _usages[vault_id] += 1
    try:
        yield
    finally:
        with _lock:
            _usages[vault_id] -= 1
            if not _usages[vault_id]:
                del _usages[vault_id]


def _reserve_deletion(vault_id: str) -> bool:
    with _lock:
        if vault_id in _deletions or vault_id in _usages:
            return False
        _deletions.add(vault_id)
        return True


@asynccontextmanager
async def deleting(vault_id: str):
    limit = time.monotonic() + DELETE_WAIT_SECONDS
    while not _reserve_deletion(vault_id):
        if time.monotonic() >= limit:
            raise VaultBusy(f"Le coffre '{vault_id}' est en cours d'utilisation, réessayez")
        await asyncio.sleep(0.05)
    try:
        yield
    finally:
        with _lock:
            _deletions.discard(vault_id)
