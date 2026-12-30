# -*- coding: utf-8 -*-
"""
JIT Wrap Broker — Response wrapping single-use pour mcp-mission.

Expose un contrat VaultClient pour le CredentialBrokerService :
    wrap(vault_id, secret_path, mission_id, operation_id, ttl_seconds) → WrapTokenRef
    revoke(lease_id)           → idempotent (introuvable dans un registre
                                 DISPONIBLE = succès ; registre non initialisé
                                 = error/registry_unavailable, cf. #120)
    lookup_and_revoke_by_operation_id(operation_id, mission_id) → not_found |
        found_unattached | already_revoked | revoked | ambiguous | backend_unavailable

Architecture :
- OpenBao response wrapping (cubbyhole single-use) garantit le single-use et le TTL.
- Un WrapRegistry sur S3 (`_system/wrap_registry.json`) corrèle (operation_id, mission_id)
  → accessor — un operation_id n'est PAS unique entre missions
  pour la compensation des provisions orphelines (#74).
- Pattern write-ahead : le registry est écrit en "pending" AVANT l'appel OpenBao,
  puis mis à jour en "active" avec l'accessor après succès. Si crash entre les deux,
  lookup_and_revoke_by_operation_id retourne "found_unattached" (TTL fera expirer le wrap côté Vault).
- ⚠️ v0.14.0 : une clé (operation_id, mission_id) est à USAGE UNIQUE, sans condition.
  La moindre entrée pour ce couple bloque `secret_wrap`, quel que soit son état —
  y compris une entrée corrompue. PLUS RIEN ne libère une clé. Quatre codes selon
  ce que l'appelant peut faire : operation_revocable (provision avec accessor →
  la révoquer), operation_failed (ressource possible SANS accessor), 
  operation_pending (issue inconnue), operation_terminated (rien à compenser).
  ⚠️ La garde ne porte QUE sur la création : revoke/status/lookup restent ouverts.

Invariants de sécurité :
- Le wrap_token (secret) n'est jamais loggué, stocké, ni inclus dans les erreurs.
- Le WrapRegistry ne stocke que l'accessor (non utilisable seul pour unwrap).
- revoke_wrap ne révoque que des accessors présents dans le registry (pas de révocation
  arbitraire de tokens OpenBao hors périmètre broker).
- Les erreurs sont typées et neutres (aucune valeur sensible dans le message).

Limites V1 (documentées) :
- Le WrapRegistry n'utilise pas de CAS/ETag S3 → last-write-wins en cas de deux
  brokers simultanés. Acceptable avec un seul broker en V1 ; nécessite du locking
  distribué (S3 conditional write, Redis, etc.) pour multi-instance.
"""

from ..storage.audit_bao import bao_step_sync

import asyncio
import functools
import json
import logging
import re
import sys
from datetime import datetime, timezone, timedelta
from typing import Optional

from ..async_offload import run_blocking
from ..s3_client import objet_absent
from ..store_refresh import Freshness
from ..vault_ids import is_valid_vault_id

logger = logging.getLogger("mcp-vault.wrapping")

# Chemins réservés non accessibles via wrap (cohérent avec secrets.py RESERVED_PATHS)
_RESERVED_PREFIXES = ("_vault_meta", "_init/", "_system/")

# Validation légère du operation_id / mission_id (anti-injection logs)
_SAFE_ID_RE = re.compile(r'^[a-zA-Z0-9_\-:.]{1,256}$')


def is_safe_id(value) -> bool:
    """Valide STRICTEMENT un identifiant (operation_id, mission_id, accessor/lease_id).

    Validateur centralisé (#78/D6). Utilise fullmatch et NON match : `_SAFE_ID_RE.match("op\\n")`
    renvoyait un match (le `$` autorise un `\\n` final en fin de chaîne), laissant passer une
    injection de saut de ligne dans les logs/audit. fullmatch exige que TOUTE la chaîne soit
    conforme, ce qui ferme la faille. Refuse aussi les non-str (fail-close).
    """
    return isinstance(value, str) and _SAFE_ID_RE.fullmatch(value) is not None

# =============================================================================
# Wrappers lazy — patchables dans les tests sans cascade d'imports
# =============================================================================

def _get_client():
    """Wrapper lazy autour de get_hvac_client."""
    from ..openbao.manager import get_hvac_client
    client = get_hvac_client()
    if client and getattr(_get_config(),"metadata_backend","s3")=="postgres":
        import hvac
        return hvac.Client(url=_get_config().openbao_addr,token=client.token,timeout=(1,2))
    return client


def _get_config():
    """Wrapper lazy autour de get_settings."""
    from ..config import get_settings
    return get_settings()


# =============================================================================
# WrapRegistry — Stockage S3 des corrélations operation_id ↔ accessor
# =============================================================================

_wrap_registry: Optional["WrapRegistry"] = None


def get_wrap_registry() -> Optional["WrapRegistry"]:
    """Retourne le WrapRegistry (None si S3 non configuré)."""
    if getattr(_get_config(), "metadata_backend", "s3") == "postgres":
        from ..storage.stores import _wrap_scope
        return _wrap_scope.get() or _wrap_registry
    return _wrap_registry


def init_wrap_registry():
    """Initialise le WrapRegistry au démarrage (charge depuis S3 si configuré)."""
    global _wrap_registry
    from ..config import get_settings
    settings = get_settings()
    if getattr(settings, "metadata_backend", "s3") == "postgres":
        from ..storage.stores import PGWrap
        _wrap_registry = PGWrap()
        return
    if settings.s3_endpoint_url and settings.s3_bucket_name:
        _wrap_registry = WrapRegistry(settings)
        _wrap_registry.load()
        print(f"🔐 Wrap Registry initialisé ({_wrap_registry.count()} entrées)", file=sys.stderr)
    else:
        print("🔐 Wrap Registry non configuré (S3 requis)", file=sys.stderr)


# ⚠️ v0.14.0 — PLUS AUCUN ÉTAT NE LIBÈRE UNE CLÉ. La liste libératoire
# (`revoked`, `consumed`, `unusable`) a été supprimée : elle n'existait que pour
# préserver la reprise « révoquer puis recréer » de `mcp-mission`, qui l'a
# retirée de sa conception le 15/08/2026. La plateforme a recensé les porteurs de
# jeton `wrap` en production le même jour : `mcp-mission` était le seul.
#
# Elle était aussi le dernier chemin d'exploitation de #140 : `secret_consume`
# sélectionne l'entrée par la clé puis déballe le jeton PRÉSENTÉ, sans lien entre
# les deux. Un jeton étranger marquait donc une entrée `unusable` — et LIBÉRAIT
# une clé dont le wrap réel était vivant. Ce chemin est fermé ; sa cause (jeton
# non lié à l'entrée) reste ouverte et documentée à #140.


class WrapRegistry:
    """
    Registre des wrap tokens provisionnés.

    Pattern write-ahead :
        1. register_pending(op_id, ...) AVANT l'appel OpenBao → status="pending"
        2. mark_active(op_id, mission_id, accessor)  APRÈS succès OpenBao → "active"
        3. mark_failed(op_id, mission_id)            si OpenBao échoue → "failed"

        Le COUPLE (op_id, mission_id) identifie une provision : un operation_id
        n'est pas unique entre missions (cloisonnement inter-missions).

    En cas de crash entre 1 et 2 : l'entrée reste en "pending", visible lors du
    lookup → état "found_unattached" (le TTL côté OpenBao fera expirer le wrap).

    Le registry NE stocke JAMAIS le wrap_token lui-même, uniquement l'accessor
    (non utilisable pour unwrap sans le wrap_token).

    Schéma S3 (_system/wrap_registry.json) :
        {
          "wraps": [
            {
              "operation_id": str,
              "accessor": str | null,   # null si status="pending" ou "failed"
              "mission_id": str,
              "vault_id": str,
              "secret_path": str,
              "created_at": ISO,
              "expires_at": ISO,
              "status": "pending" | "active" | "consuming" | "consumed" | "revoked"
                        | "failed" | "unusable" | "consume_outcome_unknown",
              "tenant_id": str,         # optionnel — pour binding JWT C18
              "expected_aud": str,      # optionnel — vault_ref anti-confused-deputy
            }, ...
          ]
        }

    Cycle de vie étendu (issue #26) :
        "pending" → "active" → "consuming" → "consumed"
                                            → "unusable" (jeton mort attesté)
                                            → "consume_outcome_unknown" (issue inconnue)
                            → "revoked" (révocation explicite)
                  → "failed" (échec du PROVISIONNEMENT)

    Limite V1 : pas de CAS S3 → last-write-wins en cas de deux brokers simultanés.
    """

    CACHE_TTL = 30  # secondes (court pour réduire la fenêtre de race condition)
    S3_KEY = "_system/wrap_registry.json"

    def __init__(self, settings):
        self.settings = settings
        self._wraps: list[dict] = []
        self.freshness = Freshness()
        # Verrou du magasin (#123). Tenu par le rafraîchisseur de fond ET par les
        # cinq points d'entrée wrap, qui exécutent tout leur corps hors boucle :
        # une opération wrap est donc atomique vis-à-vis d'un rechargement.
        self.refresh_lock = asyncio.Lock()
        # #77 : True tant que le dernier load() a abouti (succès ou 404 = vide connu) ;
        # False si un load() a échoué sur une panne S3 effective. Sert à la
        # consultation d'état (status_by_operation_id) pour ne pas présenter un
        # instantané périmé comme fiable. Additif — n'affecte pas le flux broker.
        self._last_load_ok: bool = True
        # #146 : poids du dernier corps sérialisé, RELEVÉ À L'ÉCRITURE.
        # Voir `volumetrie()` pour la raison de ne pas le calculer à la demande.
        self._dernier_poids: Optional[int] = None

    def volumetrie(self) -> dict:
        """Cardinalité du registre et poids de sa dernière écriture (#146).

        Le registre n'a ni purge ni écriture incrémentale : il est réécrit
        INTÉGRALEMENT à chaque transition. Le coût d'une opération croît donc
        avec le nombre d'entrées, et nous n'avons aucun chiffre. Ces deux valeurs
        sont là pour que la mesure arrive seule, avant et après la montée en
        charge, sans rien demander à personne.

        ⚠️ **La taille n'est PAS calculée ici.** La sérialisation est précisément
        le coût que #146 surveille : la recalculer à chaque appel de sonde ferait
        de la sonde une cause du problème qu'elle mesure. Elle est donc relevée
        dans `_save`, là où on sérialise de toute façon. `None` signifie « aucune
        écriture depuis le démarrage », pas « vide ».

        La cardinalité, elle, est gratuite : c'est un `len` sur l'instantané mémoire.
        """
        return {"entries": len(self._wraps), "last_write_bytes": self._dernier_poids}

    def _get_s3_data(self):
        from ..s3_client import get_s3_data_client
        return get_s3_data_client()

    @staticmethod
    def _wraps_depuis(data) -> list:
        """Les entrées du document, ou une exception si sa forme est cassée.

        Seconde moitié de la règle #69, elle aussi absente ici (#149) : un
        document **valide mais structurellement faux** — `{}`, `{"wraps": null}`,
        `{"wraps": {}}`, une liste à la racine — n'est PAS un registre vide.

        Le tolérer produisait exactement l'effet du test par sous-chaîne : un
        instantané vide déclaré fiable, donc toutes les clés de provisionnement
        redevenues vierges — sans même qu'une erreur soit levée. `PolicyStore`
        énonce la même règle : « un objet sans cette clé, ou `{}` tout court,
        n'est PAS traité comme un store vide : seul NoSuchKey l'est ».

        Levée depuis `load()`, l'exception retombe dans la branche de panne :
        l'instantané mémoire est CONSERVÉ et la création est refusée. La
        validation précède donc toute mutation d'état — un document abîmé ne
        touche jamais le cache.
        """
        if not isinstance(data, dict) or not isinstance(data.get("wraps"), list):
            raise ValueError(
                'document de registre invalide : la racine doit être {"wraps": [...]}'
            )
        return data["wraps"]

    def load(self):
        try:
            s3 = self._get_s3_data()
            resp = s3.get_object(Bucket=self.settings.s3_bucket_name, Key=self.S3_KEY)
            data = json.loads(resp["Body"].read().decode())
            wraps = self._wraps_depuis(data)  # AVANT toute mutation d'état
            self._wraps = wraps
            self.freshness.mark_success()
            self._last_load_ok = True
        except Exception as e:
            from ..storage.postgres import MetadataUnavailable
            if isinstance(e, MetadataUnavailable):
                raise
            if objet_absent(e):
                self._wraps = []
                self.freshness.mark_success()
                self._last_load_ok = True  # absence de fichier = registre vide connu
            else:
                # #77 : panne S3 effective — le cache n'est PAS rafraîchi. On le
                # signale pour que la consultation d'état (status) ne masque pas
                # l'indisponibilité en renvoyant un not_found/active trompeur.
                self._last_load_ok = False
                self.freshness.mark_failure(f"S3 GET: {type(e).__name__}")
                logger.warning("WrapRegistry S3 load: %s", type(e).__name__)

    def _save(self) -> bool:
        """
        Sauvegarde sur S3. Retourne True si succès, False si S3 indisponible.

        NOTE V1 : last-write-wins — sérialise l'état mémoire courant sans rechargement
        préalable. Un rechargement ici écraserait la mutation juste ajoutée (bug
        critique de write-ahead). Le vrai fix multi-instance nécessite un CAS/ETag
        S3 ou du locking distribué, reporté post-V1.
        """
        try:
            s3 = self._get_s3_data()
            # #164 : JSON compact. Chaque transition réécrit TOUT le registre en
            # mode S3 (O(N) par écriture) ; l'indentation n'apportait que des
            # octets (~22 %). `load()` lit les deux formes : aucune version
            # antérieure n'est cassée, le retour arrière reste libre.
            data = json.dumps({"wraps": self._wraps}, separators=(",", ":"), default=str)
            corps = data.encode()
            # #146 : relevé ICI, où la sérialisation est déjà payée. Mesure le coût
            # réel d'une transition, y compris si le PUT échoue ensuite.
            self._dernier_poids = len(corps)
            s3.put_object(
                Bucket=self.settings.s3_bucket_name,
                Key=self.S3_KEY,
                Body=corps,
                ContentType="application/json",
            )
            self.freshness.mark_success()  # un PUT réussi prouve S3 joignable
            # #77 : un save réussi prouve que S3 est joignable et que le cache mémoire
            # est persisté — on lève un éventuel _last_load_ok=False laissé par une
            # panne S3 antérieure (sinon la consultation d'état resterait bloquée en
            # backend_unavailable après reprise de S3).
            self._last_load_ok = True
            return True
        except Exception as e:
            from ..storage.postgres import MetadataUnavailable
            if isinstance(e, MetadataUnavailable):
                raise
            logger.error("WrapRegistry S3 save FAILED: %s — compensation indisponible", type(e).__name__)
            return False

    def _maybe_refresh(self):
        """
        Constate la fraîcheur de l'instantané. **MÉMOIRE PURE** — aucun appel
        réseau (#123, voir `store_refresh`).

        Avant ce lot, cette méthode faisait un GET S3 SYNCHRONE depuis la boucle,
        sur les quatre outils wrap et `secret_consume`. Le chargement appartient
        désormais au rafraîchisseur de fond.

        ⚠️ **Pas de copy-on-write ici, et c'est délibéré** (condition n°3 portée
        au commentaire d'arbitrage de #123). Les trois magasins d'autorisation
        publient leur candidat seulement après confirmation du PUT, parce que des
        gardes SYNCHRONES les lisent sans verrou. Le registre n'a aucun lecteur de
        ce type : ses cinq points d'entrée sont tous `async` et s'exécutent sous
        le verrou du magasin. Y appliquer la publication-après-PUT détruirait au
        contraire un acquis de v0.14.1 — `mark_entries_revoked` conserve
        VOLONTAIREMENT en mémoire une révocation confirmée mais non inscrite,
        parce que la mémoire y dit la vérité et que c'est le support durable qui
        est en retard.

        La péremption est signalée par `_last_load_ok`, que la consultation d'état
        traduit en `backend_unavailable` — même conduite que sur une panne de
        chargement, puisque c'en est une : personne n'a rechargé.
        """
        if self._last_load_ok and self.freshness.is_stale(self.CACHE_TTL):
            self._last_load_ok = False
            logger.warning(
                "WrapRegistry PÉRIMÉ : aucun rechargement réussi depuis plus de "
                "%.0fs — l'état consulté n'est pas présenté comme fiable",
                self.CACHE_TTL,
            )

    # ── Write-ahead methods ──────────────────────────────────────────

    def register_pending(self, operation_id: str, mission_id: str,
                         vault_id: str, secret_path: str, ttl_seconds: int,
                         tenant_id: str = "", expected_aud: str = "") -> bool:
        """
        Enregistre une intention de wrap AVANT l'appel OpenBao (status="pending").

        tenant_id et expected_aud sont optionnels — utilisés pour le binding JWT (issue #26).
        Retourne True si persisté sur S3, False si S3 indisponible (erreur à remonter).
        """
        self._maybe_refresh()
        now = datetime.now(timezone.utc)
        entry = {
            "operation_id": operation_id,
            "accessor": None,   # inconnu avant l'appel OpenBao
            "mission_id": mission_id,
            "vault_id": vault_id,
            "secret_path": secret_path,
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
            "status": "pending",
            "tenant_id": tenant_id,
            "expected_aud": expected_aud,
        }
        self._wraps.append(entry)
        if not self._save():
            self._wraps.pop()  # rollback mémoire — évite les entrées fantômes
            return False
        return True

    def _pending_unique(self, operation_id: str, mission_id: str, quoi: str):
        """
        L'UNIQUE entrée `pending` du couple `(operation_id, mission_id)`, ou None.

        Cloisonnement inter-missions. Les transitions de provisionnement
        sélectionnaient « la dernière entrée `pending` de cet `operation_id` »,
        SANS la mission — alors que la consommation et les transitions terminales
        utilisent le couple depuis toujours. Deux provisions partageant un
        identifiant d'opération pouvaient donc se croiser : le succès OpenBao de
        A écrivait l'accessor de A sur l'entrée de B.

        L'ambiguïté (plusieurs candidats) est traitée comme une ABSENCE, même
        politique que `get_by_composite_key` : on ne devine pas laquelle est la
        bonne. Aucune mutation, et surtout AUCUNE sauvegarde — un `_save()` no-op
        réécrirait l'état mémoire par-dessus une version S3 possiblement plus
        récente d'une autre instance (last-write-wins, pas de CAS : #51).
        """
        candidats = [
            e for e in self._wraps
            if _entry_well_formed(e)
            and e.get("operation_id") == operation_id
            and e.get("mission_id") == mission_id
            and e.get("status") == "pending"
        ]
        if len(candidats) == 1:
            return candidats[0]
        logger.warning(
            # %r : op/mission peuvent venir d'une entrée S3 historique.
            "⚠️ WrapRegistry.%s : %d entrée(s) pending (op=%r, mission=%r) — "
            "aucune mutation, aucune sauvegarde",
            quoi, len(candidats), operation_id[:16], mission_id[:16],
        )
        return None

    def blocking_intent_status(self, operation_id: str, mission_id: str):
        """
        L'état qui INTERDIT de (re)jouer ce couple, ou None si la clé est vierge.

        ⚠️ v0.14.0 : **une clé est à usage unique, sans condition**. La moindre
        entrée pour ce couple bloque, quel que soit son état — plus rien ne la
        libère. Auparavant `revoked`, `consumed` et `unusable` la rouvraient.

        Le blocage est DÉFINITIF : rien ne libère une clé chez nous. La reprise
        se fait avec un NOUVEL `operation_id`.

        ⚠️ Portée : cette garde n'est appelée QUE par `wrap_secret`, la création.
        `secret_revoke_wrap`, `secret_wrap_status` et `secret_wrap_lookup`
        restent ouverts sur une clé engagée — c'est la condition posée par
        `mcp-mission`, sans laquelle ils seraient enfermés avec des ressources
        qu'ils ne pourraient plus ni voir ni couper.

        ⚠️ Une entrée STRUCTURELLEMENT CORROMPUE bloque elle aussi. La sélection
        n'exige que des `operation_id`/`mission_id` lisibles et égaux : au-delà,
        une entrée illisible est une raison de refuser, jamais d'autoriser. La
        garde précédente l'écartait via `_entry_well_formed` — une entrée abîmée
        rouvrait donc la clé, ce qui reconstruisait le trou qu'on ferme ici.

        ⚠️ Ce que ce blocage NE couvre PAS, et qu'il ne faut pas croire fermé :
        la perte du fichier S3 (registre vide = toutes les clés redeviennent
        vierges) et la course entre deux instances, faute de CAS/ETag (#51). Ce
        ne sont pas des libérations métier, mais l'unicité n'est pas absolue.
        """
        self._maybe_refresh()
        vus = set()
        for e in self._wraps:
            if not isinstance(e, dict):
                continue
            if (e.get("operation_id") != operation_id
                    or e.get("mission_id") != mission_id):
                continue
            statut = e.get("status")
            vus.add(statut if isinstance(statut, str) else None)
        if not vus:
            return None
        # Du fait le plus ACTIONNABLE au moins actionnable : ce que l'appelant
        # peut faire prime sur ce qui s'est passé.
        for etat in ("active", "consuming", "consume_outcome_unknown",
                     "failed", "pending", "revoked", "consumed", "unusable"):
            if etat in vus:
                return etat
        # Statut illisible ou inconnu : bloquer sans le nommer faussement.
        return "registry_inconsistent"

    def mark_active(self, operation_id: str, mission_id: str, accessor: str) -> bool:
        """
        Passe l'entrée `pending` du couple `(operation_id, mission_id)` à `active`
        avec l'accessor reçu d'OpenBao.

        Rend **False** si aucune entrée du couple n'a pu être mise à jour, y
        compris quand la sauvegarde S3 aurait réussi. L'ancien code rendait le
        résultat de `_save()` seul : il couvrait donc déjà l'échec S3 (et
        `wrap_secret` révoquait l'accessor en urgence), mais annonçait « succès »
        quand AUCUNE entrée pending unique ne correspondait.
        """
        self._maybe_refresh()
        entry = self._pending_unique(operation_id, mission_id, "mark_active")
        if entry is None:
            return False

        avant = (entry.get("accessor"), entry.get("status"))
        entry["accessor"] = accessor
        entry["status"] = "active"
        if not self._save():
            # Restaurer l'état mémoire : sans cela l'instance garde un `active`
            # FANTÔME qu'une écriture ultérieure persisterait, alors que
            # l'appelant va révoquer l'accessor en urgence.
            entry["accessor"], entry["status"] = avant
            return False
        return True

    def mark_failed(self, operation_id: str, mission_id: str) -> None:
        """
        Marque l'entrée `pending` du couple comme `failed` (OpenBao a échoué).

        Retour `None` conservé : aucun appelant ne l'exploite, et un échec
        OpenBao ne crée pas d'accessor à compenser. Absence ou ambiguïté sont
        journalisées et n'écrivent rien.
        """
        self._maybe_refresh()
        entry = self._pending_unique(operation_id, mission_id, "mark_failed")
        if entry is None:
            return
        avant = entry.get("status")
        entry["status"] = "failed"
        if not self._save():
            entry["status"] = avant

    def mark_revoked(self, accessor: str) -> bool:
        """Marque les entrées portant cet accessor comme "revoked". Retourne True si trouvé."""
        self._maybe_refresh()
        found = False
        for entry in self._wraps:
            if entry.get("accessor") == accessor and entry["status"] in ("active", "pending"):
                entry["status"] = "revoked"
                found = True
        if found:
            self._save()
        return found

    def mark_entries_revoked(self, entries: list) -> tuple[int, bool]:
        """
        Marque comme "revoked" UNIQUEMENT les entrées passées (références vivantes
        de _wraps) puis persiste.

        SÉCURITÉ #115 : contrairement à mark_revoked(accessor) qui mute TOUTES
        les entrées d'un accessor (y compris une entrée hors du périmètre de
        l'appelant en cas de registre dupliqué/incohérent), cette méthode ne
        touche que la sélection déjà filtrée par visibilité. AUCUN
        _maybe_refresh ici : un rechargement remplacerait _wraps et détacherait
        les références passées — la mutation serait perdue silencieusement. Le
        refresh a lieu UNE fois en tête de primitive, avant la sélection.

        Rend le couple **(muees, persistee)** :
        - `muees`     — NOMBRE d'entrées passées à `revoked`. Un compte et non
          un booléen : l'appelant doit pouvoir dire combien d'entrées ne sont
          pas inscrites, et une sélection peut en contenir plus que le groupe
          actif qui l'a déclenchée (un `pending` partageant l'accessor) ;
        - `persistee` — l'écriture du registre a réussi. `True` quand il n'y
          avait rien à écrire : l'absence de mutation n'est pas un échec.

        ⚠️ LIMITE STRUCTURELLE, remontée mais NON réparée (#140). La révocation
        OpenBao a réussi ; si `_save()` échoue, la mémoire porte `revoked` alors
        que le registre persistant porte encore `active`/`pending` — **au
        redémarrage l'entrée ressuscite dans un état déjà annoncé révoqué à
        l'appelant**.

        Nous ne restaurons PAS l'état mémoire, contrairement à `mark_active` :
        ici la mémoire dit la VÉRITÉ (OpenBao a bien révoqué), c'est le support
        durable qui est en retard. La revenir à `active` remplacerait un fait
        exact par une prudence inexacte.

        ⇒ Ce que ce lot corrige : l'appelant **apprend** que le fait n'est pas
        durable, au lieu de recevoir un succès muet. Ce qu'il ne corrige pas :
        rendre le fait durable, ce qui exige un support disponible au moment
        précis où le support habituel ne l'est pas. Critère d'acceptation porté
        à #123.
        """
        muees = 0
        for entry in entries:
            if isinstance(entry, dict) and entry.get("status") in ("active", "pending"):
                entry["status"] = "revoked"
                muees += 1
        if not muees:
            return 0, True
        return muees, self._save()

    def has_accessor(self, accessor: str) -> bool:
        """Vérifie que l'accessor appartient à un wrap géré par ce registry."""
        self._maybe_refresh()
        return any(e.get("accessor") == accessor for e in self._wraps)

    def find_by_operation_id(self, operation_id: str) -> list[dict]:
        """Retourne toutes les entrées correspondant à un operation_id."""
        self._maybe_refresh()
        return [e for e in self._wraps if e["operation_id"] == operation_id]

    # ── Méthodes issue #26 (JWT binding + anti-replay) ──────────────

    def get_by_composite_key(self, operation_id: str, mission_id: str) -> Optional[dict]:
        """
        Lookup par (operation_id, mission_id) — clé composite anti-collision.

        Retourne l'entrée "active" ou "consuming" si trouvée.
        Retourne None si introuvable ou déjà consumed/revoked.

        Si plusieurs entrées correspondent (anomalie), retourne None (ambiguité → erreur).
        """
        self._maybe_refresh()
        candidates = [
            e for e in self._wraps
            if e["operation_id"] == operation_id
            and e["mission_id"] == mission_id
            and e["status"] in ("active", "consuming")
        ]
        if len(candidates) == 1:
            return candidates[0]
        if len(candidates) > 1:
            logger.warning(
                # %r : op/mission peuvent venir d'une entrée S3 historique (fins de ligne)
                # ou d'un mission_id de claim non validé (#78) — repr échappe les contrôles.
                "⚠️ WrapRegistry : %d entrées (op=%r, mission=%r) — ambiguïté",
                len(candidates), operation_id[:16], mission_id[:16],
            )
            return None
        return None

    def try_mark_consuming(self, operation_id: str, mission_id: str) -> bool:
        """
        Tente de passer l'entrée (op_id, mission_id) de "active" → "consuming".

        Pattern atomic compare-and-swap (best-effort S3 V1) :
            - Si status != "active" : return False (déjà consumed/raced)
            - Set status = "consuming"
            - Persisté sur S3 : return True
            - Si S3 fail : rollback → return False

        Le vrai backstop contre le double-consume est OpenBao single-use (le
        wrap_token ne peut être consommé qu'une fois côté OpenBao).
        """
        self._maybe_refresh()
        for entry in self._wraps:
            if (entry["operation_id"] == operation_id
                    and entry["mission_id"] == mission_id
                    and entry["status"] == "active"):
                entry["status"] = "consuming"
                if self._save():
                    return True
                # Rollback si S3 fail
                entry["status"] = "active"
                return False
        return False

    def mark_consumed(self, operation_id: str, mission_id: str) -> bool:
        """
        Finalise la consommation : "consuming" → "consumed".
        Appelé APRÈS succès de l'unwrap OpenBao.
        """
        for entry in self._wraps:
            if (entry["operation_id"] == operation_id
                    and entry["mission_id"] == mission_id
                    and entry["status"] == "consuming"):
                entry["status"] = "consumed"
                return self._save()
        return False

    def _mark_consume_terminal(self, operation_id: str, mission_id: str,
                               terminal: str) -> bool:
        """
        Fige une consommation qui n'a pas abouti : "consuming" → état TERMINAL.

        Remplace l'ancien `rollback_consuming` (issue #78, finding 2). Celui-ci
        ramenait l'entrée à "active" après TOUT échec d'unwrap — y compris
        lorsque OpenBao avait pu consommer le jeton avant que la réponse ne se
        perde. Le registre annonçait alors « disponible » une provision
        définitivement brûlée, et le contrat d'erreur invitait à réessayer.

        **Aucun retour à "active" n'est possible ici** : une fois le CAS franchi,
        l'appel a été émis, et rien ne permet plus de prouver qu'il n'a pas été
        traité. Les échecs DÉTERMINISTES (binding, entrée introuvable) sont
        détectés AVANT le CAS et n'atteignent jamais cette fonction.
        """
        for entry in self._wraps:
            if (entry["operation_id"] == operation_id
                    and entry["mission_id"] == mission_id
                    and entry["status"] == "consuming"):
                entry["status"] = terminal
                ok = self._save()
                if not ok:
                    # L'état mémoire GARDE le verdict terminal, contrairement aux
                    # transitions de provisionnement qui restaurent le leur. Ce
                    # n'est pas une incohérence : le verdict a été acquis APRÈS
                    # l'appel OpenBao, et revenir à `consuming` détruirait cette
                    # connaissance. ⚠️ S3 conserve un `consuming` périmé, et un
                    # rafraîchissement peut le RECHARGER par-dessus le verdict —
                    # rien ne le répare automatiquement. Un appel ultérieur sur ce
                    # `consuming` résiduel rend `consume_outcome_unknown`, ce qui
                    # reste honnête.
                    logger.warning(
                        "⚠️ transition terminale S3 fail (op=%r) — "
                        "état mémoire: %s, S3: stale-consuming",
                        operation_id[:16], terminal,
                    )
                return ok
        return False

    def mark_unusable(self, operation_id: str, mission_id: str) -> bool:
        """"consuming" → "unusable" : OpenBao affirme le wrap mort."""
        return self._mark_consume_terminal(operation_id, mission_id, "unusable")

    def mark_outcome_unknown(self, operation_id: str, mission_id: str) -> bool:
        """"consuming" → "consume_outcome_unknown" : issue indéterminée."""
        return self._mark_consume_terminal(
            operation_id, mission_id, "consume_outcome_unknown")

    def count(self) -> int:
        return len(self._wraps)


# =============================================================================
# Validation des inputs
# =============================================================================

def _validate_inputs(vault_id: str, secret_path: str,
                     mission_id: str, operation_id: str) -> Optional[str]:
    """
    Valide vault_id, secret_path, mission_id, operation_id.
    Retourne un message d'erreur si invalide, None si OK.
    La validation de secret_path est propre à cette fonction (indépendante de
    _validate_secret_path() dans secrets.py, pour ne pas coupler le chemin
    critique wrap au listing admin) ; elle réutilise la liste de préfixes
    réservés via _is_reserved_path.
    """
    # vault_id : source unique mcp_vault.vault_ids (découverte revue round 2
    # du fix critique isolation owner-based, 2026-07-23 : cette regex locale
    # divergeait de la canonique — plus stricte sur les underscores/tiret
    # final, sans ouvrir de bypass ici puisque secret_wrap passe déjà par
    # check_access() en amont, mais source de dérive future).
    if not is_valid_vault_id(vault_id):
        return "vault_id invalide (alphanum + tirets/underscores, 1-64 chars)"

    # secret_path : validation locale (proche de secrets.py _validate_secret_path
    # mais indépendante — le chemin critique wrap n'est pas couplé au listing admin).
    # Regex : alphanum + / _ . - uniquement, commence par alphanum
    _PATH_RE = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9/_.\-]{0,255}')
    if not isinstance(secret_path, str) or not secret_path:
        return "secret_path requis"
    # #78 : fullmatch + message SANS echo de la valeur brute (anti-reflection dans le
    # message renvoyé au client et versé à l'audit).
    if ".." in secret_path or "\\" in secret_path or not _PATH_RE.fullmatch(secret_path):
        return "secret_path invalide (caractères autorisés : alphanum / _ . -)"
    for prefix in _RESERVED_PREFIXES:
        if secret_path.startswith(prefix):
            return f"secret_path '{secret_path}' est un chemin réservé"
    # Vérification supplémentaire via secrets.py si disponible
    try:
        from .secrets import _is_reserved_path
        if _is_reserved_path(secret_path):
            return f"secret_path '{secret_path}' est un chemin réservé"
    except ImportError:
        pass

    # mission_id / operation_id : anti-injection logs
    if not is_safe_id(mission_id):
        return "mission_id invalide (alphanum + _-:., 1-256 chars)"
    if not is_safe_id(operation_id):
        return "operation_id invalide (alphanum + _-:., 1-256 chars)"

    return None


# =============================================================================
# Fonctions core wrap / revoke / lookup
# =============================================================================

async def _offload_registre(fn, mutation, *args, **kwargs):
    """
    Exécute `fn` hors de la boucle, sous le verrou du magasin (#123).

    Les cinq points d'entrée wrap sont `async` mais leur corps est ENTIÈREMENT
    synchrone : appels S3 du registre *et* appels OpenBao (hvac). Exécutés dans
    la boucle, ils la monopolisent — c'est l'incident #110, 488 s mesurées, et le
    chemin le plus lourd puisqu'une seule création de wrap fait deux PUT S3 et un
    aller-retour OpenBao.

    Le verrou rend chaque opération wrap ATOMIQUE vis-à-vis du rafraîchisseur de
    fond : aucun `load()` ne peut publier un instantané antérieur entre la
    décision et son écriture. Il n'est jamais relâché sur une écriture en vol —
    `run_blocking` ne rend la main qu'à la fin réelle du thread (lot 2, #122).

    ⚠️ Les opérations wrap deviennent donc sérialisées ENTRE ELLES sur une
    instance. C'est assumé, et c'est un gain : le registre est en
    dernier-écrivain-gagne sans CAS (#51), et deux opérations concurrentes s'y
    écrasaient déjà. La boucle, elle, reste libre — la sonde de santé répond
    pendant qu'un thread attend S3.

    Sans registre (S3 non configuré), il n'y a pas de verrou à prendre : on
    offloade quand même, parce que l'appel OpenBao reste bloquant.

    `mutation` dit si l'opération ÉCRIT (registre et/ou OpenBao). Les écritures
    sont refusées une fois le magasin fermé par l'arrêt : sans ce test, prendre
    le verrou après le drainage suffirait à écrire APRÈS l'attestation « aucune
    écriture en vol ». La consultation d'état, elle, reste ouverte — elle ne mute
    rien, et la refuser dégraderait le diagnostic pendant l'arrêt.
    """
    if getattr(_get_config(), "metadata_backend", "s3") == "postgres":
        from ..storage.stores import wrap_for_worker
        from ..storage.postgres import MetadataUnavailable, MutationUnknown
        try:
            registry = get_wrap_registry()
            from ..store_refresh import magasin_ferme
            if mutation and magasin_ferme(registry):
                raise MetadataUnavailable("shutdown")
            async with registry.refresh_lock:
                if mutation and magasin_ferme(registry):
                    raise MetadataUnavailable("shutdown")
                return await run_blocking(functools.partial(wrap_for_worker, fn, args, kwargs))
        except MutationUnknown as exc:
            return {"status":"error","error_type":"outcome_unknown","mutation_id":exc.mutation_id,
                    "message":"Résultat indéterminé ; ne pas rejouer"}
        except MetadataUnavailable:
            return {"status":"error","error_type":"backend_unavailable","message":"Métadonnées indisponibles"}
    registry = get_wrap_registry()
    if mutation and registry is not None:
        from ..store_refresh import magasin_ferme
        if magasin_ferme(registry):
            return {"status": "error", "error_type": "backend_unavailable",
                    "message": "Arrêt en cours — aucune opération de registre "
                               "acceptée (réessayer après redémarrage)"}
    appel = functools.partial(fn, *args, **kwargs)
    verrou = getattr(registry, "refresh_lock", None)
    if verrou is None:
        # Deux cas, tous deux sans rien à sérialiser : pas de registre du tout
        # (S3 non configuré), ou un double de banc qui n'est pas un
        # `WrapRegistry`. Dans les deux cas il n'y a ni rafraîchisseur de fond ni
        # écriture S3 concurrente. On offloade quand même : l'appel OpenBao, lui,
        # reste bloquant, et c'est le corps entier qui doit sortir de la boucle.
        #
        # ⚠️ Ce chemin ne doit JAMAIS être celui de la production. C'est verrouillé
        # par `test_le_vrai_registre_porte_TOUJOURS_un_verrou` : si `WrapRegistry`
        # cessait d'exposer `refresh_lock`, les opérations wrap cesseraient
        # silencieusement d'être sérialisées contre le rafraîchisseur.
        return await run_blocking(appel)
    async with verrou:
        return await run_blocking(appel)


def _wrap_secret_blocking(
    vault_id: str,
    secret_path: str,
    mission_id: str,
    operation_id: str,
    ttl_seconds: int = 300,
    tenant_id: str = "",
    expected_aud: str = "",
) -> dict:
    """
    Crée un wrap token single-use pour (vault_id, secret_path) scopé à la mission.

    Pattern write-ahead :
        1. Enregistre "pending" dans le registry AVANT d'appeler OpenBao.
        2. Appelle OpenBao avec l'API bas niveau (wrap_ttl header).
        3. Met à jour "pending" → "active" avec l'accessor.
    En cas de crash entre 2 et 3 : l'entrée reste "pending" (found_unattached lors
    du lookup) et le TTL OpenBao fera expirer le wrap automatiquement.

    Le wrap_token retourné ne doit jamais être loggué côté broker.

    Codes d'erreur et effet externe — ce que l'appelant doit pouvoir en déduire :
    - AVANT tout appel OpenBao, et rien de créé par CET appel : `invalid_input`,
      `backend_unavailable`, `registry_unavailable`.
    - AVANT tout appel OpenBao, mais une ressource ANTÉRIEURE peut subsister —
      la clé est déjà engagée et n'est plus jamais rejouable (v0.13.0) :
        `operation_pending`   intention en cours, appel OpenBao inconnu
        `operation_failed`    échec après un appel possible, SANS accessor donc
                              non compensable
        `operation_revocable` provision antérieure AVEC accessor, donc
                              compensable — la révoquer, puis nouvelle clé
        `operation_terminated` provision déjà servie et tenue pour terminée par
                              le registre — rien à compenser (v0.14.0 : ces
                              états libéraient la clé auparavant)
        `registry_inconsistent` entrée illisible — rien ne peut en être déduit
    - APRÈS l'appel, donc un wrap PEUT exister sans accessor exposé :
      `not_found`, `backend_error`.
    - APRÈS création certaine du wrap : `wrap_created_revoked` (révocation
      d'urgence confirmée, rien à compenser) et `wrap_created_orphaned`
      (révocation non confirmée, ressource possiblement active jusqu'au TTL).

    Returns:
        {status: "ok", wrap_token (SENSIBLE), secret_id, accessor, vault_url, expires_at, intended_use}
    """
    # ── Validation des inputs ────────────────────────────────────────
    from ..reserved_metadata import target_error
    reserved = target_error(vault_id)
    if reserved:
        return reserved

    err = _validate_inputs(vault_id, secret_path, mission_id, operation_id)
    if err:
        return {"status": "error", "error_type": "invalid_input", "message": err}

    # ── Vérifier la disponibilité OpenBao ────────────────────────────
    client = _get_client()
    if not client:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "OpenBao non disponible"}

    settings = _get_config()

    # ── Write-ahead : persister l'intention AVANT l'appel OpenBao ───
    registry = get_wrap_registry()
    # Registry REQUIS : sans lui la compensation (#74) est impossible → fail-close
    if registry is None:
        return {"status": "error", "error_type": "registry_unavailable",
                "message": "Registre de compensation non configuré (S3 requis)"}
    # FAIL-CLOSE sur instantané ambigu (#123). La garde d'usage unique ci-dessous
    # ne vaut que ce que vaut l'instantané qu'elle interroge : sur un registre non
    # rafraîchi, une entrée bloquante EXISTANTE peut être invisible, la clé passer
    # pour vierge, et `register_pending` écraser cette entrée en
    # dernier-écrivain-gagne avant de créer un SECOND wrap sur la même clé.
    #
    # ⚠️ Cette garde manquait déjà avant ce lot : `_maybe_refresh` tentait alors un
    # GET, mais un GET en échec laissait `wrap_secret` décider sur la mémoire
    # périmée. #123 élargit la fenêtre — l'instantané peut être périmé alors que S3
    # est joignable — donc la garde devient indispensable ici, comme elle l'est
    # déjà sur `revoke_wrap`, `secret_wrap_lookup` et `secret_wrap_status`.
    # `_maybe_refresh` est le CONSTAT de péremption (mémoire pure depuis #123) :
    # sans cet appel explicite, le drapeau ne serait posé que plus loin, par le
    # premier accès au registre — c'est-à-dire après la décision qu'il doit garder.
    registry._maybe_refresh()
    if getattr(registry, "_last_load_ok", True) is False:
        registry_status = "instantané périmé ou dernier rafraîchissement en échec"
        logger.warning("wrap_secret : registre non rafraîchi (%s) — création refusée",
                       registry_status)
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "Registre non rafraîchi (S3 injoignable ou instantané "
                           "périmé) — création refusée, aucune écriture tentée "
                           "(réessayer)"}

    # Rejeu d'une clé déjà engagée : refusé AVANT toute écriture. On ne sait pas si
    # OpenBao a déjà créé un wrap ; en rattacher un second au même couple rendrait
    # le premier orphelin ET non compensable. Les deux états bloquants portent des
    # informations DIFFÉRENTES et méritent donc deux codes (cf. #78 : ne jamais
    # fondre un fait et une ignorance sous un même nom).
    bloquant = registry.blocking_intent_status(operation_id, mission_id)
    if bloquant == "pending":
        logger.warning("wrap_secret : provision déjà en cours (op=%r, mission=%r) — refusé",
                       operation_id[:16], mission_id[:16])
        return {"status": "error", "error_type": "operation_pending",
                "message": "Une provision est déjà en cours pour cette opération et "
                           "cette mission — ne pas rejouer la même clé : repartir "
                           "avec un nouvel operation_id"}
    if bloquant == "failed":
        logger.warning("wrap_secret : clé déjà engagée et échouée (op=%r, mission=%r) — refusé",
                       operation_id[:16], mission_id[:16])
        return {"status": "error", "error_type": "operation_failed",
                "message": "Une tentative antérieure pour cette opération et cette "
                           "mission a échoué APRÈS un appel possible au coffre : une "
                           "ressource peut subsister sans accessor, donc sans être "
                           "révocable. Cette clé n'est pas rejouable — repartir avec "
                           "un nouvel operation_id"}
    if bloquant in ("revoked", "consumed", "unusable"):
        # ⚠️ v0.14.0 : ces trois états LIBÉRAIENT la clé. Ils la bloquent
        # désormais. Conduite distincte des trois autres codes : il n'y a rien à
        # compenser — mais « terminal SELON LE REGISTRE » n'est pas « prouvé
        # mort » (`revoked` est posé sur un simple 400/404 d'OpenBao, et un
        # jeton étranger peut marquer une entrée `unusable` — #140).
        logger.warning("wrap_secret : clé déjà consommée (%s) (op=%r, mission=%r) — refusé",
                       bloquant, operation_id[:16], mission_id[:16])
        return {"status": "error", "error_type": "operation_terminated",
                "message": "Cette opération et cette mission ont déjà été servies : "
                           "le registre tient la provision pour terminée, il n'y a "
                           "rien à compenser. Une clé ne sert qu'une fois — repartir "
                           "avec un nouvel operation_id"}
    if bloquant == "registry_inconsistent":
        # Entrée illisible : refuser sans rien affirmer. Une entrée abîmée est
        # une raison de bloquer, jamais d'autoriser.
        logger.error("wrap_secret : entrée de registre illisible (op=%r, mission=%r) — refusé",
                     operation_id[:16], mission_id[:16])
        return {"status": "error", "error_type": "registry_inconsistent",
                "message": "Le registre porte pour cette opération et cette mission "
                           "une entrée illisible — rien ne peut en être déduit et la "
                           "clé est refusée. Repartir avec un nouvel operation_id"}
    if bloquant is not None:  # "active" | "consuming" | "consume_outcome_unknown"
        # Le cas le PIRE à laisser passer : une ressource possiblement vivante et
        # NOMMABLE. Un rejeu créerait une seconde enveloppe sous la même clé, ce
        # que l'appelant s'interdit par contrat. Ici, contrairement aux deux refus
        # ci-dessus, il détient l'accessor : la sortie existe et elle est propre.
        #
        # ⚠️ Le code ne dit PAS « active » : il couvre aussi
        # `consume_outcome_unknown`, où le jeton n'est que POSSIBLEMENT vivant. Le
        # nommer d'après un état précis serait le même mensonge que ceux corrigés
        # en v0.12.1 — il est nommé d'après ce que l'appelant PEUT FAIRE.
        logger.warning("wrap_secret : provision %s déjà en place (op=%r, mission=%r) — refusé",
                       bloquant, operation_id[:16], mission_id[:16])
        return {"status": "error", "error_type": "operation_revocable",
                "message": "Une provision antérieure subsiste pour cette opération "
                           "et cette mission ; elle porte un accessor, donc elle "
                           "reste RÉVOCABLE. ⚠️ D'autres entrées peuvent coexister "
                           "sous cette clé, dont certaines non révocables. Ne pas "
                           "rejouer cette clé : révoquer ce qui peut l'être, puis "
                           "repartir avec un nouvel operation_id"}
    if not registry.register_pending(operation_id, mission_id, vault_id, secret_path, ttl_seconds,
                                     tenant_id=tenant_id, expected_aud=expected_aud):
        # S3 indisponible → compensation impossible → refuser le wrap
        return {"status": "error", "error_type": "registry_unavailable",
                "message": "Registre de compensation indisponible — wrap refusé pour intégrité"}

    # ── Appeler OpenBao : API bas niveau (wrap_ttl passé en header) ──
    # KV v2 : le chemin de données est "{mount_point}/data/{path}"
    kv_data_path = f"{vault_id}/data/{secret_path}"
    response = None
    audit_result_unconfirmed = False
    def receive_wrap():
        # Local au worker : conserver l'accessor pour la compensation, jamais
        # dans l'audit, une exception sérialisée ou une réponse publique.
        nonlocal response
        response = client.read(kv_data_path, wrap_ttl=f"{ttl_seconds}s")
        return response
    try:
        bao_step_sync(receive_wrap)
    except Exception as e:
        from ..storage.postgres import MetadataUnavailable
        if isinstance(e, MetadataUnavailable):
            from ..storage.audit_pg import current_audit_effects
            effects = current_audit_effects.get()
            if response is None or not effects or not effects["audit_unknown"]:
                raise
            audit_result_unconfirmed = True
        else:
            logger.warning("wrap_secret error for vault=%s path_len=%d: %s",
                           vault_id, len(secret_path), type(e).__name__)
            if registry:
                registry.mark_failed(operation_id, mission_id)
            err_type = "not_found" if any(k in str(e) for k in ("404", "Not Found", "No value")) else "backend_error"
            return {"status": "error", "error_type": err_type,
                    "message": "Impossible de créer le wrap token (voir logs serveur)"}

    wrap_info = response.get("wrap_info") if isinstance(response, dict) else None
    if not wrap_info:
        logger.warning("wrap_secret: réponse sans wrap_info pour vault=%s", vault_id)
        if registry:
            registry.mark_failed(operation_id, mission_id)
        return {"status": "error", "error_type": "backend_error",
                "message": "Réponse wrap inattendue (voir logs serveur)"}

    wrap_token = wrap_info.get("token", "")
    accessor = wrap_info.get("accessor", "")

    if not wrap_token or not accessor:
        if registry:
            registry.mark_failed(operation_id, mission_id)
        return {"status": "error", "error_type": "backend_error",
                "message": "wrap_info incomplet (voir logs serveur)"}

    # ── Mettre à jour "pending" → "active" avec l'accessor ──────────
    from ..storage.postgres import MetadataUnavailable, MutationUnknown
    metadata_result = {}
    try:
        active = False if audit_result_unconfirmed else registry.mark_active(operation_id, mission_id, accessor)
        if audit_result_unconfirmed:
            metadata_result = {"audit_status": "unknown"}
    except MutationUnknown as exc:
        active = False
        metadata_result = {"metadata_outcome":"unknown","mutation_id":exc.mutation_id}
    except MetadataUnavailable:
        active = False
        metadata_result = {"metadata_outcome":"unconfirmed"}
    if not active:
        # Le wrap_token EXISTE côté OpenBao mais n'est pas corrélé au registre
        # (échec S3, ou entrée d'intention absente/ambiguë) → révoquer
        # immédiatement pour éviter une provision non compensable.
        logger.error("wrap_secret: mark_active a échoué pour op=%r — révocation immédiate",
                     operation_id[:32])
        # L'issue de cette révocation décide s'il reste une ressource à
        # compenser côté appelant — mcp-mission et mcp-agent nous ont demandé
        # précisément cette distinction. La laisser dans un log seulement les
        # obligeait à traiter tout échec comme une fuite de provision possible.
        # Deux codes DISTINCTS, jamais l'ancien `registry_unavailable` : celui-ci
        # promettait « rien n'a été créé », ce qui est faux sur ce chemin.
        try:
            bao_step_sync(lambda: client.auth.token.revoke_accessor(accessor=accessor), compensation=True)
        except Exception as rev_e:
            from ..storage.postgres import MetadataUnavailable
            if isinstance(rev_e, MetadataUnavailable):
                raise
            logger.error("wrap_secret: révocation d'urgence échouée: %s — "
                         "wrap token orphelin possible (TTL=%ss)", type(rev_e).__name__, ttl_seconds)
            # Révocation NON CONFIRMÉE. Elle a pu aboutir malgré l'exception
            # (perte de réponse) : on annonce donc l'incertitude, pas l'orphelin
            # certain. L'appelant n'a pas l'accessor — aucune compensation
            # possible de son côté, seul le TTL borne la ressource.
            return {"status": "error", "error_type": "wrap_created_orphaned",
                    **metadata_result,
                    "message": "Wrap créé, corrélation des métadonnées non confirmée, et sa révocation "
                               f"n'est pas confirmée — il peut rester actif jusqu'à "
                               f"{ttl_seconds}s. Aucun accessor n'est exposé : "
                               "cette ressource n'est pas compensable. Ne pas "
                               "rejouer cette clé"}
        return {"status": "error", "error_type": "wrap_created_revoked",
                **metadata_result,
                "message": "Wrap créé, corrélation des métadonnées non confirmée — révocation confirmée, "
                           "aucune ressource à compenser. Ne pas rejouer cette clé"}

    expires_at_dt = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)

    return {
        "status": "ok",
        "wrap_token": wrap_token,                        # SENSIBLE — ne jamais logger
        "secret_id": f"{mission_id}:{accessor[:12]}",   # opaque, agent-facing
        "accessor": accessor,                            # lease_id pour revoke
        "vault_url": settings.openbao_addr,
        "expires_at": expires_at_dt.isoformat(),
        "intended_use": _infer_intended_use(secret_path),
        "operation_id": operation_id,
        "mission_id": mission_id,
    }


async def wrap_secret(
    vault_id: str,
    secret_path: str,
    mission_id: str,
    operation_id: str,
    ttl_seconds: int = 300,
    tenant_id: str = "",
    expected_aud: str = "",
) -> dict:
    """Point d'entrée public — `_wrap_secret_blocking` hors boucle (#123).

    Voir `_offload_registre` : le corps est inchangé, seul son lieu d'exécution
    change. Aucune logique ici, sans quoi il existerait deux comportements dont
    un seul serait couvert par les bancs.
    """
    # Pris sans suspension depuis l'autorisation : sinon le coffre pourrait être supprimé
    # puis recréé par un autre pendant l'attente du thread, et son secret livré ici.
    from .usage import VaultBusy, in_use
    try:
        with in_use(vault_id):
            return await _offload_registre(
                _wrap_secret_blocking, True, vault_id, secret_path, mission_id, operation_id,
                ttl_seconds=ttl_seconds, tenant_id=tenant_id, expected_aud=expected_aud,
            )
    except VaultBusy as e:
        return {"status": "error", "error_type": "backend_unavailable", "message": str(e)}


# ── Sélection défensive & visibilité du registre (issue #115) ────────────────
# Les trois primitives revoke/lookup/status travaillent sur une sélection
# UNIQUE, défensive (une entrée malformée n'est jamais lue par clé sans garde)
# et filtrée par l'identité courante (un token wrap ne voit que les entrées de
# son périmètre vault+chemins). Garde placée DANS la primitive (pattern
# anti-contournement du projet) — un futur point d'entrée ne peut pas
# réintroduire le bypass.

def _entry_well_formed(entry) -> bool:
    """Entrée de registre structurellement exploitable (types stricts)."""
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("operation_id"), str)
        and isinstance(entry.get("vault_id"), str)
        and isinstance(entry.get("secret_path"), str)
        and isinstance(entry.get("status"), str)
        and (entry.get("accessor") is None or isinstance(entry.get("accessor"), str))
    )


def _select_wrap_entries(wraps, *, accessor: str = None,
                         operation_id: str = None,
                         mission_id: str = None) -> tuple:
    """
    Sélection défensive : retourne (entrées_valides_matchantes, saw_malformed).

    N'accède JAMAIS à une clé d'entrée sans garde de type. saw_malformed
    signale une entrée inexploitable N'IMPORTE OÙ dans le registre (miroir du
    comportement historique : l'itération complète de find_by_operation_id
    levait sur toute entrée malformée, matchante ou non) — consommé par
    status_by_operation_id pour préserver `registry_inconsistent` côté admin.
    """
    valid, saw_malformed = [], False
    for entry in wraps or []:
        if not _entry_well_formed(entry):
            saw_malformed = True
            continue
        if accessor is not None and entry.get("accessor") != accessor:
            continue
        if operation_id is not None and entry.get("operation_id") != operation_id:
            continue
        # Cloisonnement : le filtre d'identité (#115) ne sépare PAS les missions
        # — le broker porte un seul jeton pour toutes.
        if mission_id is not None and entry.get("mission_id") != mission_id:
            continue
        valid.append(entry)
    return valid, saw_malformed


def _caller_is_admin() -> bool:
    """Identité courante admin ? token absent → False (JAMAIS traité admin)."""
    from ..auth.context import current_token_info
    token_info = current_token_info.get()
    if not isinstance(token_info, dict):
        return False
    perms = token_info.get("permissions", [])
    return isinstance(perms, list) and "admin" in perms


def _visible_entries(entries: list) -> list:
    """
    Filtre d'autorisation par entrée pour l'identité courante (issue #115).

    - admin → toutes les entrées (comportement historique inchangé) ;
    - toute autre identité (y compris contexte ABSENT — fail-close, None n'est
      jamais admin) : l'entrée n'est visible que si check_access(vault_id)
      passe ET si le chemin passe l'évaluation STRICTE de policy
      (check_wrap_path_policy — symétrie avec la création : ce qu'un token ne
      peut pas wrapper, il ne peut ni le voir ni le révoquer).
    Les entrées hors scope sont présentées comme ABSENTES (not_found en aval),
    pas comme refusées : aucune fuite d'existence inter-tenant.
    """
    from ..reserved_metadata import target_error
    entries = [e for e in entries if not target_error(e.get("vault_id"))]
    if _caller_is_admin():
        return list(entries)
    from ..auth.context import check_access, check_wrap_path_policy
    visible = []
    for entry in entries:
        if check_access(entry["vault_id"]) is not None:
            continue
        # audit=False : une entrée hors scope est un cas nominal du filtrage,
        # pas un refus d'opération — ne pas générer de faux événements denied.
        if check_wrap_path_policy(entry["vault_id"], entry["secret_path"],
                                  audit=False) is not None:
            continue
        visible.append(entry)
    return visible


def _revoke_wrap_blocking(lease_id: str) -> dict:
    """
    Révoque un wrap token de façon IDEMPOTENTE.

    lease_id = accessor du wrap token.
    - Introuvable DANS UN REGISTRE DISPONIBLE → "not_found" (OK, idempotent).
    - Registre non initialisé (S3 absent) → status="error",
      error_type="registry_unavailable" : aucune révocation n'a été tentée,
      l'appelant ne doit PAS créditer un succès (#120).
    - Déjà révoqué → "already_revoked" (OK, idempotent).
    - OpenBao dit "bad accessor" / "404" → idempotent (+ mise à jour registry).
    - Erreur réseau / 5xx → erreur réelle (broker doit retenter).

    Sécurité : ne révoque QUE des accessors présents dans le registry géré par
    ce broker (empêche la révocation arbitraire de tokens OpenBao hors scope).

    Returns:
        {status: "ok", state: "revoked" | "already_revoked" | "not_found"}
        ou {status: "error", error_type: "registry_unavailable" | "backend_unavailable"
        | "backend_error"} — aucune révocation tentée/confirmée dans ces cas.
    """
    registry = get_wrap_registry()

    # ── Fail-close si registry NON INITIALISÉ : erreur CONTRACTUELLE (#120) ──
    # Sans registre, on ne peut pas vérifier que l'accessor appartient au broker
    # → on ne touche pas à OpenBao. Mais ce cas ne doit PAS se présenter comme
    # `ok/not_found` : le contrat documente « introuvable = succès idempotent »,
    # donc un client (broker mcp-mission, leur #507) créditait une révocation
    # qui n'a jamais été TENTÉE. La `note` n'est pas contractuelle et ne doit
    # pas servir à désambiguïser. `registry_unavailable` est la même erreur que
    # celle déjà renvoyée par wrap_secret/consume_wrap_secret dans ce cas.
    if registry is None:
        return {"status": "error", "error_type": "registry_unavailable",
                "message": "Registre des wraps non initialisé (S3 requis) — "
                           "révocation impossible sans vérification de périmètre"}

    # ── Sélection défensive + visibilité (issue #115) ────────────────
    # UN SEUL refresh en tête, puis toutes les décisions, l'appel OpenBao ET
    # les mutations portent sur cette sélection : entrée malformée jamais lue
    # par clé, entrée hors du périmètre de l'appelant traitée comme ABSENTE,
    # et jamais mutée même si elle partage l'accessor d'une entrée visible.
    registry._maybe_refresh()
    # FAIL-CLOSE (revue pré-commit #115) : si le refresh S3 a échoué, le cache
    # est un instantané AMBIGU — aucune décision destructive (revoke OpenBao,
    # _save last-write-wins qui écraserait un état S3 plus récent) ne doit être
    # prise dessus. Le broker retente (contrat : erreur réseau = erreur réelle).
    if getattr(registry, "_last_load_ok", True) is False:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "Registre non rafraîchi (S3 injoignable) — révocation refusée (réessayer)"}
    entries, _ = _select_wrap_entries(registry._wraps, accessor=lease_id)
    from ..reserved_metadata import entries_error
    reserved = entries_error(entries)
    if reserved:
        return reserved
    visible = _visible_entries(entries)
    if not visible:
        return {"status": "ok", "state": "not_found", "accessor": lease_id[:12] + "..."}

    # ── Vérifier si déjà révoqué dans le registry ────────────────────
    if all(e["status"] == "revoked" for e in visible):
        return {"status": "ok", "state": "already_revoked", "accessor": lease_id[:12] + "..."}

    return _revoke_accessor_selected(registry, lease_id, visible)


async def revoke_wrap(lease_id: str) -> dict:
    """Point d'entrée public — `_revoke_wrap_blocking` hors boucle (#123)."""
    return await _offload_registre(_revoke_wrap_blocking, True, lease_id)


def _revoke_accessor_selected(registry, accessor: str, selection: list) -> dict:
    """
    Révoque un accessor côté OpenBao et marque UNIQUEMENT la sélection passée.

    AUCUN refresh ici (revue pré-commit #115) : la sélection a été établie par
    l'appelant après SON refresh fail-close — un rechargement intercalé
    détacherait les références et invaliderait la décision de visibilité.
    Mapping idempotent : accessor inconnu/expiré côté OpenBao → already_revoked.
    """
    from ..reserved_metadata import entries_error
    reserved = entries_error(selection)
    if reserved:
        return reserved
    client = _get_client()
    if not client:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "OpenBao non disponible"}

    def _rendre(etat: str) -> dict:
        """Réponse de révocation, augmentée du sort de la PERSISTANCE (#140).

        La révocation OpenBao est tenue pour acquise quand on arrive ici. Si le
        registre n'a pas pu l'inscrire, l'appelant doit le savoir : l'état
        durable devient INDÉTERMINÉ, et l'entrée peut réapparaître au
        redémarrage dans un état que nous venons de lui annoncer révoqué.
        Le champ n'apparaît QUE dans ce cas — une réponse nominale reste
        identique à celle des versions antérieures.
        """
        muees, persistee = registry.mark_entries_revoked(selection)
        r = {"status": "ok", "state": etat, "accessor": accessor[:12] + "..."}
        if not persistee:
            r["count_not_persisted"] = muees
            logger.error(
                "revoke : révocation OpenBao confirmée mais registre NON persisté "
                "(accessor=%r) — état durable INDÉTERMINÉ, l'entrée peut "
                "ressusciter au redémarrage", accessor[:12])
            r["registry_persisted"] = False
            # ⚠️ Condition n°4 de l'arbitrage de #123 : ne JAMAIS promettre l'état
            # durable. Un échec d'écriture ne prouve pas que rien n'a été écrit —
            # un délai d'attente peut suivre un PUT accepté — et le registre est
            # en dernier-écrivain-gagne. Le seul fait certain est l'incertitude.
            r["warning"] = ("Révocation effectuée côté coffre, mais son inscription "
                            "au registre a échoué : l'état durable est INDÉTERMINÉ "
                            "et l'entrée peut réapparaître non révoquée au "
                            "redémarrage. Rejouer la compensation plus tard")
        return r

    try:
        bao_step_sync(lambda: client.auth.token.revoke_accessor(accessor=accessor), compensation=True)
        return _rendre("revoked")
    except Exception as e:
        from ..storage.postgres import MetadataUnavailable
        if isinstance(e, MetadataUnavailable):
            raise
        err_str = str(e).lower()
        # OpenBao : "bad accessor" ou token déjà révoqué/expiré → idempotent
        if any(k in err_str for k in ("bad accessor", "not found", "invalid accessor")):
            # Marquer comme révoqué dans le registry (est expiré ou déjà révoqué côté Vault)
            return _rendre("already_revoked")
        # Distinguer HTTP 4xx (client error, idem already_revoked) vs 5xx/réseau
        if any(k in err_str for k in ("404", "400")):
            return _rendre("already_revoked")
        # 5xx / réseau → erreur réelle (broker doit retenter)
        logger.warning("revoke_wrap backend_error: %s", type(e).__name__)
        return {"status": "error", "error_type": "backend_error",
                "message": "Erreur de révocation (réessayer)"}


def _lookup_and_revoke_blocking(operation_id: str, mission_id: str) -> dict:
    """
    Retrouve et révoque les wraps du couple `(operation_id, mission_id)`.

    ⚠️ `mission_id` est REQUIS : sans lui, compenser un orphelin d'une mission
    révoquait la provision VIVANTE d'une autre. Un paramètre optionnel aurait
    laissé cette révocation croisée comme comportement par DÉFAUT sur un outil
    destructif.

    États retournés (idempotent) :
        not_found        — aucune provision pour ce couple
        found_unattached — provision "pending" trouvée sans accessor (crash window) ;
                           pas de révocation possible, le TTL Vault gérera l'expiration
        already_revoked  — toutes les provisions déjà révoquées
        revoked          — révocation effectuée (1 entrée)
        ambiguous        — plusieurs entrées pour le couple. La révocation part
                           des seules entrées `active` MUNIES d'un accessor ; une
                           `pending` n'est marquée que si elle partage cet accessor

    Returns:
        {status, state, operation_id, count_revoked, entries_found}
    """
    registry = get_wrap_registry()
    if not registry:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "WrapRegistry non disponible (S3 requis)"}

    # Sélection défensive + visibilité (issue #115) : états et comptages
    # calculés sur les SEULES entrées visibles par l'identité courante — les
    # entrées hors scope ou malformées sont traitées comme absentes.
    # UN SEUL refresh (les révocations passent ensuite par
    # _revoke_accessor_selected, qui ne refresh pas).
    registry._maybe_refresh()
    # FAIL-CLOSE (revue pré-commit #115) : cache ambigu après échec de refresh
    # → aucune révocation ni _save (voir revoke_wrap).
    if getattr(registry, "_last_load_ok", True) is False:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "Registre non rafraîchi (S3 injoignable) — compensation refusée (réessayer)"}
    all_matching, _ = _select_wrap_entries(registry._wraps, operation_id=operation_id,
                                           mission_id=mission_id)
    from ..reserved_metadata import entries_error
    reserved = entries_error(all_matching)
    if reserved:
        return reserved
    entries = _visible_entries(all_matching)

    if not entries:
        return {
            "status": "ok", "state": "not_found",
            "operation_id": operation_id, "count_revoked": 0, "entries_found": 0,
        }

    # Détecter les intentions sans accessor (fenêtre de plantage).
    #
    # `failed` compte AUTANT que `pending` : un échec de provisionnement survenu
    # APRÈS l'appel OpenBao (délai dépassé, coupure, réponse sans `wrap_info`)
    # marque l'intention `failed` alors qu'un wrap a pu être créé — et nous n'en
    # avons pas l'accessor. Sans cette ligne, une entrée `failed` seule tombait en
    # `already_revoked` : le contrat AFFIRMAIT une révocation qui n'a jamais eu
    # lieu, sur le chemin même que l'appelant emprunte pour compenser. Même
    # famille de mensonge que celle fermée par #78 pour les états terminaux de
    # consommation, restée ouverte ici.
    #
    # `found_unattached` est PESSIMISTE pour un `failed` dont OpenBao a réellement
    # refusé la lecture (404, rien de créé) : il annonce une ressource possible là
    # où il n'y en a aucune. C'est le sens du compromis — nous ne distinguons pas
    # les deux, et une prudence inutile coûte moins qu'une fausse assurance.
    sans_accessor = [e for e in entries
                     if e["status"] in ("pending", "failed") and not e.get("accessor")]
    if sans_accessor and all(e["status"] in ("pending", "failed") for e in entries):
        return {
            "status": "ok", "state": "found_unattached",
            "operation_id": operation_id, "count_revoked": 0,
            "entries_found": len(entries),
            "note": "Provision orpheline sans accessor — le TTL Vault gérera l'expiration",
        }

    count_already = sum(1 for e in entries if e["status"] == "revoked")
    active_entries = [e for e in entries if e["status"] == "active" and e.get("accessor")]

    if not active_entries:
        # #78 : ne PAS annoncer `already_revoked` sur un état terminal de
        # consommation. `unusable` et `consume_outcome_unknown` ne sont pas des
        # révocations attestées — le premier constate un jeton mort côté
        # OpenBao, le second ne constate rien du tout. Les confondre ferait
        # croire à une révocation qui n'a jamais eu lieu.
        terminaux = [e for e in entries
                     if e.get("status") in _CONSUME_TERMINAL_STATUSES]
        if terminaux:
            # `status: "error"` DÉLIBÉRÉMENT (revue de diff #78). Un appelant
            # existant qui assimile tout `status: "ok"` à « compensation
            # achevée » conclurait à tort que la ressource est neutralisée —
            # alors qu'aucune révocation n'est attestée et que le jeton peut
            # être encore vivant. Le rendre en erreur force la prudence chez un
            # consommateur qui n'a pas encore été adapté.
            #
            # Vaut AUSSI quand d'autres entrées sont réellement révoquées : dire
            # `already_revoked` affirmerait que TOUT l'a été.
            return {
                "status": "error", "error_type": "consume_terminal",
                "operation_id": operation_id, "count_revoked": 0,
                "entries_found": len(entries), "count_already_revoked": count_already,
                "count_consume_terminal": len(terminaux),
                "message": "Au moins une entrée est figée sur un état terminal "
                           "de consommation : elle n'est ni révoquée ni "
                           "attestée. Le TTL OpenBao gérera son expiration si "
                           "le jeton est encore vivant ; ne pas conclure que la "
                           "ressource est entièrement neutralisée",
            }
        return {
            "status": "ok", "state": "already_revoked",
            "operation_id": operation_id, "count_revoked": 0, "entries_found": len(entries),
        }

    # Révoquer toutes les entrées actives — DIRECTEMENT sur la sélection déjà
    # établie et filtrée ci-dessus (pas de re-lookup ni de second refresh :
    # F4 revue pré-commit #115). GROUPÉES PAR ACCESSOR AVANT la boucle (revue
    # pré-commit R2) : un accessor partagé n'est révoqué qu'une fois ; le
    # compteur n'avance que sur résultat ok, de la taille du groupe — en cas
    # d'échec OpenBao, AUCUNE entrée du groupe n'est comptée révoquée.
    count_revoked = 0
    non_persistees = 0
    errors = []
    groups: dict = {}
    for entry in active_entries:
        groups.setdefault(entry["accessor"], []).append(entry)
    for accessor, group in groups.items():
        # La sélection marquée couvre TOUTES les entrées visibles de cet
        # accessor (y compris un éventuel "pending" incohérent qui le
        # partagerait) — même sémantique que l'historique mark_revoked par
        # accessor, mais bornée à la visibilité de l'appelant.
        selection = [e for e in entries if e.get("accessor") == accessor]
        result = _revoke_accessor_selected(registry, accessor, selection)
        if result["status"] == "ok":
            count_revoked += len(group)
            # #140 : le helper signale une révocation CONFIRMÉE mais non
            # inscrite. La jeter ici la rendrait muette sur le verbe même que
            # l'appelant emploie pour compenser — c'est-à-dire là où elle
            # compte le plus.
            if result.get("registry_persisted") is False:
                # Le compte vient du registre, PAS de `len(group)` : la
                # sélection couvre toutes les entrées visibles de l'accessor,
                # y compris un `pending` qui le partagerait — le groupe actif
                # en compterait une de moins.
                non_persistees += result.get("count_not_persisted", len(group))
        else:
            errors.append(result.get("error_type", "backend_error"))


    def _avec_persistance(r: dict) -> dict:
        """Ajoute l'avertissement #140 si une révocation confirmée n'a pas été
        inscrite. Champ ABSENT sinon — sans quoi il cesserait d'être un signal.
        """
        if non_persistees:
            r["registry_persisted"] = False
            r["count_not_persisted"] = non_persistees
            # ⚠️ Même règle que ci-dessus (condition n°4 de #123) : incertitude,
            # jamais certitude.
            r["warning"] = (
                f"{non_persistees} révocation(s) effectuée(s) côté coffre mais dont "
                "l'inscription au registre a échoué : l'état durable est INDÉTERMINÉ "
                "et ces entrées peuvent réapparaître non révoquées au redémarrage. "
                "Rejouer la compensation plus tard")
        return r

    if errors:
        # #78 : ce chemin porte AUSSI les compteurs. Sans eux, un appelant
        # verrait « révocations échouées, réessayer » sans savoir qu'une entrée
        # est en outre figée sur un état terminal — qu'aucun retry ne résoudra.
        terminaux_partiels = [e for e in entries
                              if e.get("status") in _CONSUME_TERMINAL_STATUSES]
        message = f"{len(errors)} révocations échouées (réessayer)"
        if terminaux_partiels:
            message += (f" ; {len(terminaux_partiels)} entrée(s) figée(s) sur un "
                        "état terminal de consommation, qu'un nouvel essai ne "
                        "résoudra pas")
        return _avec_persistance({
            "status": "error", "error_type": "partial_revocation",
            "operation_id": operation_id, "count_revoked": count_revoked,
            "entries_found": len(entries), "count_already_revoked": count_already,
            "count_consume_terminal": len(terminaux_partiels),
            "message": message,
        })

    # #78, revue de diff : le mélange TERMINAL + ACTIF ne doit pas non plus
    # sortir en succès. On vient de révoquer les entrées actives, mais une
    # entrée figée sur un état terminal reste NON ATTESTÉE — un consommateur
    # non adapté lirait ce `status: ok` comme « compensation achevée ».
    # Le comptage reste fidèle : `count_revoked` dit ce qui a réellement été
    # révoqué à l'instant.
    terminaux_restants = [e for e in entries
                          if e.get("status") in _CONSUME_TERMINAL_STATUSES]
    if terminaux_restants:
        return _avec_persistance({
            "status": "error", "error_type": "consume_terminal",
            "operation_id": operation_id, "count_revoked": count_revoked,
            "entries_found": len(entries), "count_already_revoked": count_already,
            "count_consume_terminal": len(terminaux_restants),
            "message": "Révocations effectuées, mais au moins une entrée est "
                       "figée sur un état terminal de consommation : elle n'est "
                       "ni révoquée ni attestée. Ne pas conclure que la "
                       "ressource est entièrement neutralisée",
        })

    total_entries = len(entries)
    if total_entries > 1:
        state = "ambiguous"
    elif count_already > 0:
        state = "ambiguous"
    else:
        state = "revoked"

    return _avec_persistance({
        "status": "ok", "state": state,
        "operation_id": operation_id, "count_revoked": count_revoked,
        "entries_found": total_entries,
    })


async def lookup_and_revoke_by_operation_id(operation_id: str, mission_id: str) -> dict:
    """Point d'entrée public — `_lookup_and_revoke_blocking` hors boucle (#123)."""
    return await _offload_registre(_lookup_and_revoke_blocking, True, operation_id, mission_id)


# États d'entrée reconnus du registre (transitions register_pending → mark_active
# → try_mark_consuming → mark_consumed, + mark_revoked / mark_failed).
#
# Issue #78 (finding 2) : DEUX états TERMINAUX supplémentaires, posés après le
# CAS `active → consuming` lorsque l'unwrap n'aboutit pas. Ils remplacent le
#   `unusable`                — OpenBao atteste le wrap mort (invalide, expiré,
#                               déjà consommé).
#   `consume_outcome_unknown` — toute exception SAUF un `InvalidRequest` portant
#                               le motif exact : timeout, réseau, 5xx, 403, 404,
#                               400 au motif non reconnu. Un retour NORMAL de
#                               `unwrap()` sans secret exploitable rend
#                               `empty_secret`, pas cet état.
#
# Ni `failed` (échec de PROVISIONNEMENT) ni `revoked` (révocation attestée).
_KNOWN_WRAP_STATUSES = frozenset({
    "pending", "active", "consuming", "consumed", "revoked", "failed",
    "unusable", "consume_outcome_unknown",
})

# États terminaux d'une consommation qui n'a pas abouti : plus aucune transition
# n'en sort, et aucune primitive de révocation ne doit les muter.
_CONSUME_TERMINAL_STATUSES = frozenset({"unusable", "consume_outcome_unknown"})


def _openbao_says_wrap_is_dead(exc: BaseException) -> bool:
    """
    L'exception prouve-t-elle que le wrap est DÉFINITIVEMENT inutilisable ?

    Issue #78, finding 3. Le mapping historique cherchait « 403 » / « 404 » dans
    `str(e)` — fragile par nature, et surtout aveugle au cas réel : OpenBao
    répond **400** avec « wrapping token is not valid or does not exist » pour un
    jeton invalide, expiré ou déjà consommé.

    **Un seul signal est assez étroit** : `InvalidRequest` (400) portant le motif
    exact d'OpenBao. Tout le reste est INDÉTERMINÉ, y compris 403 et 404.

    ⚠️ 403 et 404 ont d'abord été classés « certitude » ici, puis RETIRÉS en
    revue. Ils ne prouvent que le code HTTP, pas le sort du jeton : un proxy, un
    routage ou un namespace erroné, ou un refus de l'infrastructure lèvent les
    mêmes classes **avec un wrap encore vivant**. Les classer « mort » ferait
    annoncer inutilisable une provision valide — et pousserait l'appelant à en
    reprovisionner une pour rien, en abandonnant celle qui marchait.

    Ne JAMAIS élargir cette fonction par confort. Un faux positif ici est plus
    coûteux qu'un faux « indéterminé » : le second fait reprovisionner, le
    premier fait jeter du bon.
    """
    try:
        import hvac as _hvac
        exceptions = _hvac.exceptions
    except Exception:  # noqa: BLE001 — hvac absent/stubbé : on ne conclut rien
        return False

    invalid_request = getattr(exceptions, "InvalidRequest", None)

    if isinstance(invalid_request, type) and isinstance(exc, invalid_request):
        # `errors` est la liste structurée renvoyée par OpenBao ; `str(exc)` la
        # reprend quand elle est présente. On exige le motif connu.
        parts = []
        erreurs = getattr(exc, "errors", None)
        if isinstance(erreurs, (list, tuple)):
            parts.extend(str(x) for x in erreurs)
        parts.append(str(exc))
        blob = " ".join(parts).lower()
        return "wrapping token is not valid or does not exist" in blob

    return False


def _usable_kv2_secret(unwrap_response) -> Optional[dict]:
    """
    Rend l'enveloppe KV v2 si elle porte un secret EXPLOITABLE, sinon `None`.

    Issue #78. `wrap_secret` enveloppe une lecture KV v2
    (`{vault_id}/data/{secret_path}`) et `hvac.sys.unwrap()` **n'aplatit pas** la
    réponse : la forme réelle est

        {"data": {"data": <paires>, "metadata": {...}}}

    Le secret en clair est donc à `data.data`, jamais à `data`.

    ⚠️ NE JAMAIS revenir à un test sur `data` seul. L'enveloppe porte TOUJOURS
    `metadata`, donc `unwrap_response["data"]` est toujours vrai en production :
    c'est ce qui rendait la garde `empty_secret` **inatteignable**. Une version
    sans aucune paire, ou supprimée (KV v2 rend alors `data: null`), sortait en
    `status: "ok"` — l'appelant lisait « succès » sans avoir de secret. Même
    famille que le finding 3, où `invalid_wrap_token`/`wrap_expired` étaient
    inatteignables faute de correspondre à la réalité d'OpenBao.

    Toute forme non conforme est traitée FAIL-CLOSED (`None`), y compris une
    réponse qui n'est pas un dict : OpenBao A RÉPONDU, donc le jeton à usage
    unique est brûlé de toute façon. Un refus honnête vaut mieux qu'un succès
    sans secret, et cette décision-là est CERTAINE — ne pas la confondre avec
    l'issue indéterminée d'un appel qui a échoué.
    """
    if not isinstance(unwrap_response, dict):
        return None
    envelope = unwrap_response.get("data")
    if not isinstance(envelope, dict):
        return None
    pairs = envelope.get("data")
    if not isinstance(pairs, dict) or not pairs:
        return None
    return envelope


def _status_by_operation_id_blocking(operation_id: str, mission_id: str) -> dict:
    """
    ⚠️ `mission_id` est REQUIS : sans lui, cette lecture divulguait l'état des
    provisions d'une AUTRE mission.

    Consulte l'état des wraps d'un operation_id — **lecture seule, aucune
    révocation ni écriture durable** (issue #77). À l'inverse de
    `lookup_and_revoke_by_operation_id`, cette fonction ne modifie rien.

    ⚠️ Contrat = **instantané best-effort du registre**, PAS une vérité OpenBao :
    - le registre a un cache (`CACHE_TTL`) et S3 est *last-write-wins* ;
    - `active` signifie « actif dans l'instantané » — **pas** une garantie de
      consommabilité (un wrap expiré côté OpenBao peut encore ressortir `active`,
      et une consommation concurrente peut invalider l'instantané) ;
    - la lecture appelle `registry._maybe_refresh()` directement, mais n'écrit
      jamais sur S3 et ne révoque jamais ;
    - `backend_unavailable` signale que le DERNIER rafraîchissement S3 a échoué,
      OU que l'instantané a dépassé son TTL sans rechargement réussi (#123).
      ⚠️ La détection n'est pas INSTANTANÉE : une panne survenant juste après un
      rafraîchissement réussi reste invisible jusqu'à la tentative suivante du
      rafraîchisseur de fond (mi-TTL, puis toutes les 10 s après un échec).
      L'état renvoyé peut donc être périmé d'au plus cette fenêtre — best-effort
      assumé, mais plus « jamais détecté » comme avant #123.

    États : `not_found | pending | active | consuming | consumed | revoked |
    failed | unusable | consume_outcome_unknown | ambiguous |
    registry_inconsistent` (OK) ; `backend_unavailable`
    (status=error). Ne renvoie **jamais** d'`accessor` ni de `wrap_token`.
    """
    registry = get_wrap_registry()
    if not registry:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "WrapRegistry non disponible (S3 requis)"}

    # Lecture DÉFENSIVE (#77, refondue #115) : la sélection n'accède jamais à
    # une clé d'entrée sans garde — un registre corrompu ne produit JAMAIS
    # d'exception MCP. Pour un ADMIN, toute entrée malformée dans le registre
    # signale `registry_inconsistent` (comportement historique : l'itération
    # complète levait sur l'entrée malformée). Pour une identité non-admin,
    # une entrée malformée est simplement INVISIBLE (fail-close → not_found),
    # comme une entrée hors de son périmètre vault+chemins.
    registry._maybe_refresh()
    all_matching, saw_malformed = _select_wrap_entries(
        registry._wraps, operation_id=operation_id, mission_id=mission_id)

    is_admin = _caller_is_admin()
    if is_admin and saw_malformed:
        logger.warning("status_by_operation_id : registre illisible (op=%r)", operation_id[:16])
        return {"status": "ok", "state": "registry_inconsistent"}

    # #77 : si le dernier rafraîchissement S3 a échoué (panne effective), l'instantané
    # est indéterminé — ne pas le présenter comme fiable (not_found/active trompeur).
    if getattr(registry, "_last_load_ok", True) is False:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "Registre non rafraîchi (S3 injoignable) — état indéterminé"}

    from ..reserved_metadata import entries_error
    reserved = entries_error(all_matching)
    if reserved:
        return reserved
    entries = all_matching if is_admin else _visible_entries(all_matching)

    if not entries:
        return {"status": "ok", "state": "not_found"}
    if len(entries) > 1:
        # Anomalie (duplication) — on ne divulgue pas le compte (activité interne).
        return {"status": "ok", "state": "ambiguous"}

    # Une seule entrée. PROJECTION NEUVE : la sélection renvoie des références
    # VIVANTES du registre — on ne mute jamais l'entrée (un pop/masquage
    # corromprait la mémoire, puis S3 au prochain _save). On lit, on construit un
    # dict neuf, sans jamais exposer accessor/wrap_token.
    entry = entries[0]
    raw_status = entry.get("status")
    # Contrôle de TYPE avant le test d'appartenance : un status non-str (liste/dict,
    # non hashable) ferait lever `in frozenset`. Registre corrompu → état neutre.
    if not isinstance(raw_status, str) or raw_status not in _KNOWN_WRAP_STATUSES:
        return {"status": "ok", "state": "registry_inconsistent"}

    result = {"status": "ok", "state": raw_status}
    # expires_at INDICATIF pour les états vivants (aide le consommateur à jauger la
    # fraîcheur) — le TTL faisant foi reste côté OpenBao. Validé STRICTEMENT comme
    # ISO-8601 avant d'être reflété : une entrée de registre corrompue pourrait sinon
    # y cacher une valeur arbitraire (ex. un secret) qui ressortirait au client (#77).
    if raw_status in ("pending", "active", "consuming"):
        expires_at = entry.get("expires_at")
        if isinstance(expires_at, str) and expires_at:
            try:
                datetime.fromisoformat(expires_at)
            except ValueError:
                pass  # non-ISO → on n'expose rien
            else:
                result["expires_at"] = expires_at
    return result


async def status_by_operation_id(operation_id: str, mission_id: str) -> dict:
    """Point d'entrée public — `_status_by_operation_id_blocking` hors boucle (#123)."""
    # `mutation=False` : la consultation ne mute ni le registre ni OpenBao.
    return await _offload_registre(_status_by_operation_id_blocking, False, operation_id, mission_id)


def _infer_intended_use(secret_path: str) -> str:
    """Déduit l'intended_use depuis le chemin du secret (heuristique)."""
    path_lower = secret_path.lower()
    if any(k in path_lower for k in ("ssh", "id_rsa", "id_ed25519", "id_ecdsa")):
        return "ssh_key"
    if any(k in path_lower for k in ("cert", "tls", "pem", "crt")):
        return "cert"
    if any(k in path_lower for k in ("api", "key", "token", "apikey")):
        return "api_key"
    return "password"


# =============================================================================
# Consommation médiée (issue #26 — anti-confused-deputy C18)
# =============================================================================

def _consume_wrap_secret_blocking(
    wrap_token: str,
    operation_id: str,
    mission_id: str,
    tenant_id: str = "",
    expected_aud: str = "",
    enforce: bool = False,
) -> dict:
    """
    Libère un secret via le wrap_token après vérification du binding mission complet.

    Appelé depuis server.secret_consume APRÈS validation du JWT mission_token.
    La validation JWT (ES256/JWKS, iss/aud/exp) est faite en amont par le serveur.

    Flux :
    1. Lookup registry par (operation_id, mission_id) — clé composite
    1b. Vérification binding C18 complet : tenant_id + expected_aud (P1 — issue #29)
    2. try_mark_consuming() — atomic best-effort (backstop : OpenBao single-use)
    3. Unwrap OpenBao cubbyhole avec wrap_token
    4. mark_consumed() — anti-replay
    5. Retourner le secret (jamais wrap_token dans le retour)

    ⚠️ AUCUN RETOUR ARRIÈRE APRÈS L'ÉTAPE 2 (issue #78, finding 2). Une fois le
    CAS franchi et l'appel émis, rien ne prouve plus que le jeton n'a pas été
    consommé : tout échec fige l'entrée sur un état TERMINAL — `unusable` si
    OpenBao affirme le wrap mort, `consume_outcome_unknown` sinon. Le retour
    arrière ne subsiste QU'AVANT l'étape 2, quand la persistance du CAS échoue
    et que rien n'est parti.

    Sécurité :
    - wrap_token jamais loggué (paramètre SENSIBLE)
    - Binding mismatch détecté AVANT try_mark_consuming (pas d'état orphelin)
    - mission_id dans tous les logs (non-sensible, corrélation)
    """
    registry = get_wrap_registry()
    if registry is None:
        return {"status": "error", "error_type": "registry_unavailable",
                "message": "Registre non disponible"}

    client = _get_client()
    if not client:
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "OpenBao non disponible"}

    settings = _get_config()

    # FAIL-CLOSE sur instantané ambigu (#123), même raison que `wrap_secret`.
    # La sélection par clé composite, le binding lu et les transitions persistées
    # (`consuming` → `consumed`/`unusable`) reposent toutes sur cet instantané. Sur
    # un registre non rafraîchi, on choisirait l'entrée sur un état incertain PUIS
    # on écraserait S3 en dernier-écrivain-gagne. L'usage unique d'OpenBao borne le
    # double déballage, pas la corruption du registre.
    registry._maybe_refresh()   # constat de péremption AVANT toute sélection
    if getattr(registry, "_last_load_ok", True) is False:
        logger.warning("consume : registre non rafraîchi — consommation refusée")
        return {"status": "error", "error_type": "backend_unavailable",
                "message": "Registre non rafraîchi (S3 injoignable ou instantané "
                           "périmé) — consommation refusée, aucun déballage tenté "
                           "(réessayer)"}

    # ── 1. Lookup par clé composite ─────────────────────────────────
    entry = registry.get_by_composite_key(operation_id, mission_id)
    if entry is None:
        # Chercher si l'entrée est consumed ou revoked (anti-replay)
        all_entries = registry.find_by_operation_id(operation_id)
        miennes = [e for e in all_entries if e.get("mission_id") == mission_id]

        # #78 : un retry sur un état TERMINAL doit rendre l'erreur terminale
        # correspondante — jamais `already_consumed`, qui affirmerait une
        # consommation aboutie, et surtout jamais un second unwrap.
        if any(e.get("status") == "unusable" for e in miennes):
            return {"status": "error", "error_type": "wrap_unusable",
                    "message": "Wrap inutilisable (invalide, expiré ou déjà "
                               "consommé) — ne pas réessayer"}
        if any(e.get("status") == "consume_outcome_unknown" for e in miennes):
            return {"status": "error", "error_type": "consume_outcome_unknown",
                    "message": "Issue de la consommation indéterminée — le wrap "
                               "a pu être consommé. Ne pas réessayer ; "
                               "provisionner un nouveau wrap si nécessaire"}

        if any(e.get("status") in ("consumed", "revoked") for e in miennes):
            return {"status": "error", "error_type": "already_consumed",
                    "message": "Ce wrap a déjà été consommé"}
        return {"status": "error", "error_type": "not_found",
                "message": "Wrap introuvable (opération inconnue ou expirée)"}

    from ..reserved_metadata import entries_error
    reserved = entries_error([entry])
    if reserved:
        return reserved

    # ── 1b. Vérification binding C18 complet (P1 — issue #29) ───────
    # Vérification AVANT try_mark_consuming : pas d'état "consuming" orphelin si mismatch.
    # Hors enforce : les deux champs sont optionnels (rétrocompat wraps legacy).
    # En enforce=True : tenant_id ET expected_aud sont requis, non blancs.
    # La COMPLÉTUDE passe AVANT les mismatches : sinon une entrée dont le champ
    # vaut des espaces blancs sort en `binding_mismatch`, ce qui envoie chercher
    # une erreur d'appel là où l'entrée n'atteste rien et où il faut
    # reprovisionner.
    if enforce:
        # N'exiger que `expected_aud` rendait le contrôle d'appartenance au
        # locataire inopérant précisément quand le champ manque. Un champ
        # d'espaces blancs n'atteste rien : il compte comme absent.
        manquants = [c for c in ("tenant_id", "expected_aud")
                     if not (entry.get(c) or "").strip()]
        if manquants:
            logger.warning(
                "⚠️ consume_wrap_secret : binding incomplet en mode enforced "
                "op=%r — %s manquant(s), rejeté",
                operation_id[:16], ", ".join(manquants),
            )
            return {"status": "error", "error_type": "binding_incomplete",
                    "message": "binding incomplet en mode enforced "
                               f"({', '.join(manquants)} manquant(s)) — "
                               "reprovisionner un wrap"}

    if entry.get("tenant_id") and tenant_id != entry["tenant_id"]:
        logger.warning(
            "⚠️ consume_wrap_secret : binding mismatch (tenant_id) op=%r — confused-deputy rejeté",
            operation_id[:16],
        )
        return {"status": "error", "error_type": "binding_mismatch",
                "message": "binding mismatch"}
    if entry.get("expected_aud") and expected_aud != entry["expected_aud"]:
        logger.warning(
            "⚠️ consume_wrap_secret : binding mismatch (aud) op=%r — confused-deputy rejeté",
            operation_id[:16],
        )
        return {"status": "error", "error_type": "binding_mismatch",
                "message": "binding mismatch"}

    # ── 2. Atomic try_mark_consuming ────────────────────────────────
    if not registry.try_mark_consuming(operation_id, mission_id):
        # `try_mark_consuming` rend False dans PLUSIEURS cas : aucune entrée
        # `active` pour le couple (absente, `pending`, terminale, `failed`,
        # `consumed`, `revoked`), ou échec S3. Avec plusieurs entrées `active`
        # elle prend la PREMIÈRE et peut rendre True. On relit l'état pour
        # distinguer ce qui est indéterminé du reste.
        courant = registry.get_by_composite_key(operation_id, mission_id) or {}
        if courant.get("status") == "consuming":
            # L'entrée est RESTÉE en `consuming`. Soit une tentative précédente
            # a été interrompue, soit sa transition terminale n'a pas pu être
            # persistée. Dans les deux cas OpenBao a pu consommer le jeton :
            # l'issue est inconnue, et le dire `already_consuming` laisserait
            # croire à une simple concurrence passagère.
            return {"status": "error", "error_type": "consume_outcome_unknown",
                    "message": "Issue de la consommation indéterminée — une "
                               "tentative précédente n'a pas abouti et le wrap "
                               "a pu être consommé. Ne pas réessayer ; "
                               "provisionner un nouveau wrap si nécessaire"}
        # Sinon : rien n'a été envoyé à OpenBao. Un nouvel essai n'est prouvé sûr
        # que si l'état relu est `active` — les autres cas (entrée absente ou non
        # active) ne garantissent pas un wrap disponible.
        return {"status": "error", "error_type": "already_consuming",
                "message": "Wrap en cours de consommation ou déjà consommé"}

    # ── 3. Unwrap OpenBao cubbyhole ─────────────────────────────────
    # À PARTIR D'ICI, AUCUN RETOUR À "active" (issue #78, finding 2). Le CAS est
    # franchi et l'appel part : quoi qu'il advienne, on ne peut plus prouver que
    # le jeton n'a pas été consommé côté OpenBao.
    # Le `try` ne couvre QUE l'appel (issue #78). Mêler l'inspection du CONTENU
    # à la capture d'exception rangeait une réponse illisible en « issue
    # indéterminée » alors que l'issue est CONNUE : OpenBao a répondu.
    try:
        # Utiliser un client éphémère avec le wrap_token comme token d'auth
        import hvac as _hvac
        ephemeral_client = _hvac.Client(url=settings.openbao_addr, token=wrap_token,
            timeout=(1,2) if getattr(settings,"metadata_backend","s3")=="postgres" else 30)
        unwrap_response = bao_step_sync(lambda: ephemeral_client.sys.unwrap())

    except Exception as e:
        from ..storage.postgres import MetadataUnavailable
        if isinstance(e, MetadataUnavailable):
            raise
        # Classification par CLASSE d'exception hvac (`InvalidRequest`) PUIS motif
        # OpenBao exact, recherché dans `errors` et `str(exc)`. L'ancien mapping
        # cherchait « 403 »/« 404 » sans contrainte de classe ; OpenBao répond
        # **400** pour un jeton mort, qui tombait donc en `backend_error`.
        certain = _openbao_says_wrap_is_dead(e)

        if certain:
            registry.mark_unusable(operation_id, mission_id)
            logger.info("consume_wrap_secret : wrap mort (op=%r, %s)",
                        operation_id[:16], type(e).__name__)
            return {"status": "error", "error_type": "wrap_unusable",
                    "message": "Wrap inutilisable (invalide, expiré ou déjà "
                               "consommé) — ne pas réessayer"}

        # Issue INDÉTERMINÉE : timeout, réseau, 5xx, ou 400 inattendu. OpenBao a
        # pu consommer le jeton avant que la réponse ne se perde. On fige, on ne
        # promet rien, et on n'invite PAS à réessayer.
        registry.mark_outcome_unknown(operation_id, mission_id)
        logger.error("consume_wrap_secret : issue indéterminée (op=%r, %s)",
                     operation_id[:16], type(e).__name__)
        return {"status": "error", "error_type": "consume_outcome_unknown",
                "message": "Issue de la consommation indéterminée — le wrap a "
                           "pu être consommé. Ne pas réessayer ; provisionner "
                           "un nouveau wrap si l'accès reste nécessaire"}

    # ── 3b. Verdict sur le CONTENU de la réponse (issue #78) ────────
    # L'appel a abouti : le jeton à usage unique est brûlé, quoi que porte la
    # réponse. Il reste à dire honnêtement s'il y a un secret EXPLOITABLE. Un
    # « succès » sans secret est un mensonge de contrat, pas une commodité.
    secret_data = _usable_kv2_secret(unwrap_response)
    if secret_data is None:
        registry.mark_consumed(operation_id, mission_id)
        logger.warning(
            "consume_wrap_secret : réponse sans secret exploitable (op=%r) — "
            "jeton brûlé, marqué consommé", operation_id[:16],
        )
        return {"status": "error", "error_type": "empty_secret",
                "message": "Le wrap n'a retourné aucun secret exploitable "
                           "(consommé, non réessayable)"}

    # ── 4. Marquer consumed ─────────────────────────────────────────
    registry.mark_consumed(operation_id, mission_id)
    # #78 : %r (repr échappe les caractères de contrôle) — vault_id/secret_path
    # proviennent du registre S3, qui a pu être écrit avec des fins de ligne par une
    # version antérieure (validation .match+$). Évite l'injection de ligne au log.
    logger.info(
        "✅ consume_wrap_secret : op=%r mission=%r vault=%r path=%r",
        operation_id[:16], mission_id[:16],
        entry.get("vault_id", "?"), entry.get("secret_path", "?"),
    )

    return {
        "status": "ok",
        "data": secret_data,
        "operation_id": operation_id,
        "mission_id": mission_id,
        "vault_id": entry.get("vault_id", ""),
        "secret_path": entry.get("secret_path", ""),
    }


async def consume_wrap_secret(
    wrap_token: str,
    operation_id: str,
    mission_id: str,
    tenant_id: str = "",
    expected_aud: str = "",
    enforce: bool = False,
) -> dict:
    """Point d'entrée public — `_consume_wrap_secret_blocking` hors boucle (#123)."""
    return await _offload_registre(
        _consume_wrap_secret_blocking, True, wrap_token, operation_id, mission_id,
        tenant_id=tenant_id, expected_aud=expected_aud, enforce=enforce,
    )
