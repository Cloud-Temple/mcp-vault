"""Étape OpenBao explicite : résultat rendu uniquement après observation PG."""

import uuid

from .audit_pg import append, current_audit_call, current_audit_effects
from .postgres import MetadataUnavailable


async def bao_step(operation, *, compensation=False, blocking=False):
    """`blocking` : opération longue (génération de clé), exécutée dans un thread.

    Les autres restent dans la boucle, volontairement : 0,4 à 2,5 ms mesurées, et
    aucune suspension entre l'autorisation et l'accès au coffre (v0.31.0).
    """
    async def execute():
        if blocking:
            from ..async_offload import run_blocking
            return await run_blocking(operation)
        return operation()

    call = current_audit_call.get()
    if call is None:
        return await execute()  # Backend historique ou contrôle opérateur hors requête.
    step_id = str(uuid.uuid4())
    phase = "compensation_outcome" if compensation else "bao_step_outcome"
    effects = current_audit_effects.get()
    if effects is not None:
        if effects["audit_unknown"] and not compensation:
            raise MetadataUnavailable("audit_step_unconfirmed")
        effects["dispatched"] = True
        effects["steps"] += 1
    try:
        result = await execute()
    except BaseException:
        # Le transport peut avoir perdu l'ACK après l'effet ; pas de failed certain.
        try:
            await append(call, phase, "unknown", step_id=step_id)
        except BaseException:
            if effects is not None:
                effects["audit_unknown"] = True
            pass  # append attend le drainage ; priorité à l'exception initiale.
        raise
    if effects is not None:
        effects["confirmed"] += 1
    try:
        await append(call, phase, "confirmed", step_id=step_id)
    except BaseException:
        if effects is not None:
            effects["audit_unknown"] = True
        raise
    return result


def bao_step_sync(operation, *, compensation=False):
    """Même frontière dans les workers synchrones existants, jamais dans log_audit."""
    import time
    from ..config import get_settings
    from .audit_pg import _write, record_step
    call = current_audit_call.get()
    if call is None:
        return operation()
    step_id = str(uuid.uuid4())
    phase = "compensation_outcome" if compensation else "bao_step_outcome"
    effects = current_audit_effects.get()
    if effects is not None:
        if effects["audit_unknown"] and not compensation:
            raise MetadataUnavailable("audit_step_unconfirmed")
        effects["dispatched"] = True
        effects["steps"] += 1
    def record(outcome):
        end = time.monotonic()+get_settings().audit_stage_seconds
        return _write(call, end, lambda conn: record_step(conn, call, phase, outcome, step_id=step_id))
    try:
        result = operation()
    except BaseException:
        try:
            record("unknown")
        except BaseException:
            if effects is not None:
                effects["audit_unknown"] = True
        raise
    if effects is not None:
        effects["confirmed"] += 1
    try:
        record("confirmed")
    except BaseException:
        if effects is not None:
            effects["audit_unknown"] = True
        raise
    return result
