# -*- coding: utf-8 -*-
"""
OpenBao Lifecycle — Init, Unseal, Seal (Option C — Sécurité renforcée).

Gère le cycle de vie complet d'OpenBao avec séparation physique données/clés :

    1. Init (première fois) — crée les clés, les chiffre, les uploade sur S3
    2. Unseal — télécharge les clés chiffrées depuis S3, déchiffre en mémoire
    3. Seal — scelle OpenBao et efface les clés de la mémoire
    4. Status — état courant

INVARIANTS DE SÉCURITÉ (Option C) :
    - Les clés unseal ne sont JAMAIS écrites en clair sur le filesystem local
    - Elles sont stockées chiffrées (AES-256-GCM) sur S3 uniquement
    - Pendant le runtime, elles ne vivent qu'en mémoire Python (_in_memory_keys)
    - Un crash du processus efface automatiquement les clés (garbage collection)
    - 3 facteurs nécessaires : données (barrier) + clés enc (S3) + bootstrap key (env)

MIGRATION :
    Si un ancien fichier init_keys.json (en clair) est détecté au startup,
    il est automatiquement migré vers S3 chiffré puis supprimé localement.
"""

import json
import logging
from pathlib import Path
from typing import Optional

import hvac

from ..async_offload import run_blocking
from ..s3_client import objet_absent
from ..config import get_settings
from .crypto import encrypt_with_bootstrap_key, decrypt_with_bootstrap_key
from .manager import HVAC_TIMEOUT, get_hvac_client

logger = logging.getLogger("mcp-vault.openbao")

# ─────────────────────────────────────────────────────────────────────────────
# Clés en mémoire uniquement — jamais sur le filesystem
# ─────────────────────────────────────────────────────────────────────────────

_in_memory_keys: Optional[dict] = None
"""
Stockage en mémoire des clés unseal + root token.
Structure : {"keys": [...], "keys_base64": [...], "root_token": "..."}
Effacé au seal/shutdown. Garbage collected au crash.
"""

# Chemin S3 des clés chiffrées (aligné sur DESIGN §5)
_S3_INIT_KEY = "_init/init_keys.json.enc"
_S3_PROBE_KEY = "_init/write_probe"
_KEYS_UPLOAD_ATTEMPTS = 5


class UnsealKeysUnrecoverable(RuntimeError):
    """Les clés d'unseal existent mais sont INEXPLOITABLES (issue #121).

    Levée plutôt que retournée : ce cas doit provoquer un ÉCHEC BRUYANT du
    démarrage (le service refuse de servir) et non un mode dégradé. Un coffre
    qui ne peut pas s'ouvrir n'a aucune raison d'accepter du trafic, et le mode
    dégradé retarde le diagnostic au moment où chaque minute compte pour
    retrouver l'ancienne valeur d'ADMIN_BOOTSTRAP_KEY.

    ⚠️ Situation RÉCUPÉRABLE tant que l'objet chiffré n'est pas réécrit :
    mauvaise clé + objet intact = on retrouve l'ancienne clé et tout revient.
    Mauvaise clé + objet réécrit (réinitialisation) = perte définitive.
    """


class VaultInitRefused(UnsealKeysUnrecoverable):
    """Premier démarrage refusé pour ne perdre aucun jeu de clés (v0.31.0).

    Même traitement que son parent : échec bruyant, le service ne démarre pas.
    """


class KeysAlreadyPresent(RuntimeError):
    """L'emplacement des clés contient un autre jeu de clés ; il n'a pas été touché."""


def _openbao_data_exists() -> bool:
    """Le file backend OpenBao contient-il des données ? (issue #121)

    Sert à ne JAMAIS suggérer `initialize_vault()` quand un coffre existe :
    l'initialisation génère de nouvelles clés d'unseal et écrase l'objet
    chiffré — c'est le geste irréversible. Fail-close : en cas de doute
    (erreur de lecture), on répond True (« il y a peut-être des données »).
    """
    from pathlib import Path
    # Artefacts qui ne constituent PAS des données de coffre (cohérent avec le
    # durcissement de `_check_local_data_status` côté s3_sync).
    _ARTEFACTS = {".gitkeep", ".DS_Store", ".s3_sync_restore_staging",
                  ".s3_sync_restore_in_progress", "lost+found"}
    try:
        data_dir = Path(get_settings().openbao_data_dir)
        if not data_dir.exists():
            return False
        return any(entry.name not in _ARTEFACTS for entry in data_dir.iterdir())
    except Exception:
        return True

# Ancien fichier local (v0.1.x) — pour migration uniquement
_LEGACY_INIT_FILE = "init_keys.json"


# ─────────────────────────────────────────────────────────────────────────────
# Opérations S3 pour les clés chiffrées
# ─────────────────────────────────────────────────────────────────────────────

def _put_if_absent(s3, key: str, body: bytes) -> None:
    """PUT refusé (412) si l'objet existe, sauf déclaration contraire de l'exploitant."""
    settings = get_settings()
    condition = {"IfNoneMatch": "*"} if settings.s3_conditional_writes else {}
    s3.put_object(Bucket=settings.s3_bucket_name, Key=key, Body=body,
                  ContentType="application/octet-stream", **condition)


def _check_keys_storage_ready() -> None:
    """Contrôles faits AVANT de créer la moindre clé (v0.31.0).

    1. Aucun jeu de clés ne doit exister : l'écraser rendrait inouvrable le coffre
       auquel il appartient (deux instances sur un même bucket). Une panne n'est
       pas une absence : elle refuse aussi.
    2. Le stockage doit accepter une écriture ET honorer `If-None-Match`. Sans cela,
       deux premiers démarrages simultanés s'écraseraient l'un l'autre.
    """
    from ..s3_client import get_s3_data_client
    settings = get_settings()
    s3 = get_s3_data_client()
    try:
        s3.get_object(Bucket=settings.s3_bucket_name, Key=_S3_INIT_KEY)
    except Exception as e:
        if not objet_absent(e):
            raise VaultInitRefused(
                "Premier démarrage refusé : impossible de savoir si des clés de coffre "
                f"existent déjà sur le stockage ({type(e).__name__}). Aucune clé n'a été "
                "créée. Rétablir l'accès S3 puis relancer.") from e
    else:
        raise VaultInitRefused(
            f"Premier démarrage refusé : des clés de coffre existent déjà ({_S3_INIT_KEY}) "
            "alors que le coffre local est vierge. Soit ce bucket appartient à une AUTRE "
            "instance (un bucket par instance), soit les données de ce coffre n'ont pas été "
            "restaurées. ⚠️ NE PAS supprimer cet objet : il est nécessaire pour ouvrir le "
            "coffre auquel il appartient.")

    try:
        s3.put_object(Bucket=settings.s3_bucket_name, Key=_S3_PROBE_KEY, Body=b"probe",
                      ContentType="application/octet-stream")
    except Exception as e:
        raise VaultInitRefused(
            f"Premier démarrage refusé : écriture impossible sur le stockage S3 "
            f"({type(e).__name__}). Aucune clé n'a été créée.") from e
    if not settings.s3_conditional_writes:
        logger.warning("⚠️ S3_CONDITIONAL_WRITES=false : l'exploitant garantit qu'un seul "
                       "premier démarrage a lieu à la fois sur ce bucket")
        return
    try:
        _put_if_absent(s3, _S3_PROBE_KEY, b"probe")
    except Exception as e:
        if _precondition_failed(e):
            return  # objet présent, écriture refusée : la condition est honorée
        cause = f"l'écriture conditionnelle est rejetée ({type(e).__name__})"
    else:
        cause = "l'écriture conditionnelle est ignorée"
    raise VaultInitRefused(
        f"Premier démarrage refusé : sur ce stockage S3, {cause}. Aucune clé n'a été créée. "
        "Si un seul premier démarrage a lieu à la fois sur ce bucket, le déclarer avec "
        "S3_CONDITIONAL_WRITES=false.")


def _precondition_failed(error: Exception) -> bool:
    response = getattr(error, "response", None)
    if not isinstance(response, dict):
        return False
    return (response.get("ResponseMetadata") or {}).get("HTTPStatusCode") == 412


def _upload_encrypted_keys_to_s3(init_data: dict) -> bool:
    """
    Chiffre les clés unseal avec ADMIN_BOOTSTRAP_KEY et les dépose sur S3, sans
    jamais remplacer un objet existant.

    Le MÊME objet chiffré est représenté à chaque essai : après une erreur, y
    compris un 412, une relecture dit si l'écriture avait en fait réussi (réponse
    perdue) ou si l'objet appartient à une autre instance.

    Raises:
        KeysAlreadyPresent : un autre jeu de clés occupe l'emplacement.
        Exception          : dernière erreur après `_KEYS_UPLOAD_ATTEMPTS` essais.
    """
    import time
    from ..s3_client import get_s3_data_client
    settings = get_settings()

    # AES-256-GCM (clé dérivée de ADMIN_BOOTSTRAP_KEY via PBKDF2)
    body = encrypt_with_bootstrap_key(
        json.dumps(init_data), settings.admin_bootstrap_key).encode("ascii")
    s3 = get_s3_data_client()
    for attempt in range(1, _KEYS_UPLOAD_ATTEMPTS + 1):
        try:
            _put_if_absent(s3, _S3_INIT_KEY, body)
            break
        except Exception as e:
            logger.warning("⚠️ Dépôt des clés chiffrées : essai %d/%d en échec (%s)",
                           attempt, _KEYS_UPLOAD_ATTEMPTS, type(e).__name__)
            try:
                present = s3.get_object(Bucket=settings.s3_bucket_name,
                                        Key=_S3_INIT_KEY)["Body"].read()
            except Exception:
                present = None  # absent ou illisible : nouvel essai
            if present == body:
                break
            if present is not None:
                raise KeysAlreadyPresent(_S3_INIT_KEY) from e
            if attempt == _KEYS_UPLOAD_ATTEMPTS:
                raise
            time.sleep(min(2 ** (attempt - 1), 8))

    logger.info(f"🔐 Clés unseal chiffrées déposées sur S3 ({_S3_INIT_KEY})")
    return True


def _download_encrypted_keys_from_s3() -> Optional[dict]:
    """
    Télécharge et déchiffre les clés unseal depuis S3.

    Returns:
        Dictionnaire des clés ou None si non trouvé
    """
    settings = get_settings()

    try:
        from ..s3_client import get_s3_data_client
        s3 = get_s3_data_client()
        response = s3.get_object(
            Bucket=settings.s3_bucket_name,
            Key=_S3_INIT_KEY,
        )
        encrypted_b64 = response["Body"].read().decode("ascii")
    except Exception as e:
        # #149 : `None` signifie ici « aucune clé n'a jamais été déposée », ce que
        # l'appelant traduit en « coffre vierge, initialisation possible ». Le
        # déduire du TEXTE de l'erreur faisait annoncer « clés introuvables,
        # restaurez l'objet chiffré » sur une simple panne de stockage — un
        # diagnostic faux, qui envoie l'exploitant réparer la mauvaise chose.
        # La garde #121 (`_openbao_data_exists`) empêchait la destruction ; elle
        # ne corrigeait pas le message. Une panne remonte désormais telle quelle.
        if objet_absent(e):
            logger.debug(f"Pas de clés chiffrées sur S3 ({_S3_INIT_KEY})")
            return None
        raise

    # Déchiffrer avec ADMIN_BOOTSTRAP_KEY
    plaintext = decrypt_with_bootstrap_key(encrypted_b64, settings.admin_bootstrap_key)
    init_data = json.loads(plaintext)

    logger.info(f"🔓 Clés unseal déchiffrées depuis S3 ({_S3_INIT_KEY})")
    return init_data


# ─────────────────────────────────────────────────────────────────────────────
# Migration ancien format (v0.1.x → Option C)
# ─────────────────────────────────────────────────────────────────────────────

def _check_and_migrate_legacy_keys() -> Optional[dict]:
    """
    Vérifie si un ancien fichier init_keys.json (en clair) existe.

    Si oui :
    1. Le charge en mémoire
    2. Le chiffre et l'uploade sur S3
    3. Supprime le fichier local (plus jamais de clé en clair sur disque)

    Returns:
        Les clés migrées ou None si pas de fichier legacy
    """
    settings = get_settings()
    legacy_path = Path(settings.openbao_data_dir) / _LEGACY_INIT_FILE

    if not legacy_path.exists():
        return None

    logger.warning(
        f"⚠️ Ancien fichier de clés en clair détecté : {legacy_path}\n"
        f"   Migration automatique vers S3 chiffré (Option C)..."
    )

    # 1. Charger les clés en clair
    init_data = json.loads(legacy_path.read_text())

    # 2. Chiffrer et uploader sur S3, sauf si des clés y sont déjà. La lecture préalable
    #    protège aussi les stockages sans écriture conditionnelle.
    try:
        try:
            deposited = _download_encrypted_keys_from_s3()
            if deposited is None:
                _upload_encrypted_keys_to_s3(init_data)
                deposited = init_data
        except KeysAlreadyPresent:  # déposées par un autre entre la lecture et l'écriture
            deposited = _download_encrypted_keys_from_s3() or {}
    except ValueError as e:  # objet présent mais indéchiffrable
        raise UnsealKeysUnrecoverable(
            "Migration refusée : le stockage S3 contient déjà des clés que ADMIN_BOOTSTRAP_KEY "
            "ne déchiffre pas. Rien n'a été modifié ni supprimé.") from e
    except Exception as e:
        logger.error(f"❌ Échec migration vers S3 : {e}")
        logger.error("   Les clés en clair sont conservées localement (fallback)")
        return init_data  # On retourne quand même les clés pour ne pas bloquer

    # Migration interrompue avant la suppression du fichier : mêmes clés, on termine.
    # Autres clés : ne rien choisir à la place de l'exploitant.
    if deposited.get("keys") != init_data.get("keys"):
        raise UnsealKeysUnrecoverable(
            "Migration refusée : le stockage S3 contient déjà un AUTRE jeu de clés que "
            "le fichier local historique. Rien n'a été modifié ni supprimé. ⚠️ NE PAS "
            "supprimer l'un ou l'autre : identifier d'abord lequel ouvre ce coffre.")

    # 3. Supprimer le fichier local en clair
    legacy_path.unlink()
    logger.info(
        f"✅ Migration terminée — fichier local supprimé ({legacy_path})\n"
        f"   Les clés sont désormais chiffrées sur S3 uniquement"
    )

    return init_data


# ─────────────────────────────────────────────────────────────────────────────
# Cycle de vie : Init, Unseal, Seal
# ─────────────────────────────────────────────────────────────────────────────

async def initialize_vault() -> dict:
    """
    Initialise OpenBao (première fois uniquement).

    - shares=1, threshold=1 (single operator pour embedded)
    - Chiffre les clés avec ADMIN_BOOTSTRAP_KEY (AES-256-GCM)
    - Upload sur S3 uniquement — JAMAIS de fichier local en clair
    - Stocke en mémoire pour l'unseal immédiat

    Returns:
        {"status": "initialized", ...} ou {"status": "already_initialized"}

    Raises:
        VaultInitRefused : clés déjà présentes, stockage inapte ou dépôt en échec.
    """
    global _in_memory_keys
    settings = get_settings()
    client = hvac.Client(url=settings.openbao_addr, timeout=HVAC_TIMEOUT)

    if client.sys.is_initialized():
        logger.info("✅ OpenBao déjà initialisé")
        return {"status": "already_initialized"}

    # Offloadé (issue #122) : lectures et écritures S3 bloquantes.
    await run_blocking(_check_keys_storage_ready)

    logger.info(
        f"🔧 Initialisation OpenBao "
        f"(shares={settings.openbao_shares}, threshold={settings.openbao_threshold})..."
    )
    result = client.sys.initialize(
        secret_shares=settings.openbao_shares,
        secret_threshold=settings.openbao_threshold,
    )

    init_data = {
        "root_token": result["root_token"],
        "keys": result["keys"],
        "keys_base64": result.get("keys_base64", []),
    }

    # ── Chiffrer et déposer sur S3 (Option C) ──
    try:
        # Offloadé hors de la boucle d'événements (issue #122) : PUT S3 ET
        # dérivation PBKDF2 (600 000 itérations) sont bloquants — le second
        # gèle la boucle même quand le réseau va bien.
        await run_blocking(_upload_encrypted_keys_to_s3, init_data)
    except Exception as e:
        # Un coffre dont les clés ne sont pas sauvegardées ne s'ouvre JAMAIS : il
        # accepterait des secrets définitivement perdus au premier redémarrage.
        raise VaultInitRefused(
            "Premier démarrage interrompu : le coffre vient d'être initialisé mais ses clés "
            f"n'ont pas pu être sauvegardées sur S3 ({type(e).__name__}). Il n'a JAMAIS été "
            "ouvert et ne contient aucun secret. Rétablir le stockage S3, puis repartir "
            "d'un volume de données vierge pour CETTE instance.") from None

    # ── Stocker en mémoire uniquement (pas sur disque) ──
    _in_memory_keys = init_data

    logger.info("✅ OpenBao initialisé — clés chiffrées sur S3, mémoire seule au runtime")
    # SÉCURITÉ V3-07 : ne pas retourner root_token/keys dans la réponse
    return {"status": "initialized", "s3_persisted": True}


async def unseal_vault() -> dict:
    """
    Déverrouille OpenBao avec les clés Shamir.

    Ordre de résolution des clés :
    1. Mémoire (_in_memory_keys) — si déjà chargées (post-init)
    2. Migration legacy — ancien fichier local en clair → S3 chiffré
    3. S3 chiffré — télécharge et déchiffre avec ADMIN_BOOTSTRAP_KEY

    Les clés ne touchent JAMAIS le filesystem en clair.

    Returns:
        {"status": "unsealed"} ou {"status": "error", "message": "..."}
    """
    global _in_memory_keys
    settings = get_settings()
    client = hvac.Client(url=settings.openbao_addr, timeout=HVAC_TIMEOUT)

    # Déjà déverrouillé ?
    if not client.sys.is_sealed():
        logger.info("✅ OpenBao déjà déverrouillé")
        return {"status": "already_unsealed"}

    # ── Résolution des clés (3 sources, par priorité) ──

    init_keys = None

    # Source 1 : déjà en mémoire (post-init dans la même session)
    if _in_memory_keys:
        init_keys = _in_memory_keys
        logger.info("🔑 Clés trouvées en mémoire (session courante)")

    # Source 2 : migration ancien fichier local → S3 chiffré
    if not init_keys:
        # Offloadé (issue #122) : lit un fichier local puis chiffre et uploade.
        init_keys = await run_blocking(_check_and_migrate_legacy_keys)
        if init_keys:
            logger.info("🔑 Clés récupérées par migration legacy → S3")

    # Source 3 : téléchargement depuis S3 (cas nominal)
    if not init_keys:
        try:
            # Offloadé (issue #122) : GET S3 + déchiffrement PBKDF2.
            init_keys = await run_blocking(_download_encrypted_keys_from_s3)
            if init_keys:
                logger.info("🔑 Clés déchiffrées depuis S3")
        except ValueError as e:
            # #121 : cause la PLUS probable en tête, et surtout ce qu'il ne faut
            # PAS faire. Une réinitialisation « pour repartir propre » écrase
            # l'objet chiffré et rend les données définitivement inaccessibles.
            raise UnsealKeysUnrecoverable(
                "Les clés d'unseal sont présentes sur S3 mais INDÉCHIFFRABLES. "
                "Deux causes possibles : ADMIN_BOOTSTRAP_KEY incorrecte "
                "(régénérée par un déploiement ?) OU objet chiffré corrompu. "
                "⚠️ NE PAS réinitialiser le coffre, NE PAS effacer le volume, "
                "NE PAS supprimer ni réécrire l'objet chiffré. "
                "Le file backend n'a PAS été modifié par cet échec. La "
                "récupération exige une ancienne clé CORRESPONDANTE **et** une "
                "copie ou version intacte de l'objet chiffré : si l'objet est "
                "corrompu, restaurer la clé ne suffira pas — il faudra une "
                "sauvegarde de l'objet. "
                "Procédure de rotation : scripts/rotate_bootstrap_key.py. "
                f"[{e}]"
            ) from e
        except Exception as e:
            return {
                "status": "error",
                "message": f"Erreur téléchargement clés S3 : {e}",
            }

    if not init_keys:
        # #121 : NE JAMAIS suggérer l'initialisation quand un coffre existe —
        # elle génère de nouvelles clés d'unseal et écrase l'objet chiffré,
        # rendant les données existantes définitivement inaccessibles.
        if _openbao_data_exists():
            raise UnsealKeysUnrecoverable(
                "Clés d'unseal INTROUVABLES (ni en mémoire, ni en local, ni sur "
                "S3) alors que le coffre CONTIENT DES DONNÉES. "
                "⚠️ NE PAS initialiser, NE PAS effacer le volume : "
                "l'initialisation détruirait l'accès à ces données. "
                "Causes probables : objet chiffré des clés supprimé/déplacé, "
                "mauvais bucket S3, ou credentials S3 pointant vers un autre "
                "environnement. Action : restaurer l'objet chiffré et la valeur "
                "d'ADMIN_BOOTSTRAP_KEY d'origine."
            )
        return {
            "status": "error",
            "message": (
                "Clés unseal introuvables — ni en mémoire, ni en local (legacy), "
                "ni sur S3. Aucune donnée existante détectée : initialiser avec "
                "initialize_vault()."
            ),
        }

    # ── Unseal OpenBao ──
    logger.info("🔓 Déverrouillage d'OpenBao...")
    keys = init_keys["keys"]
    for key in keys[:settings.openbao_threshold]:
        response = client.sys.submit_unseal_key(key)
        if not response["sealed"]:
            break

    if client.sys.is_sealed():
        return {"status": "error", "message": "Échec du déverrouillage"}

    # ── Configurer le client hvac avec le root token ──
    from .manager import set_hvac_client
    client.token = init_keys["root_token"]
    set_hvac_client(client)

    # ── Stocker en mémoire (pas sur disque) ──
    _in_memory_keys = init_keys

    logger.info("✅ OpenBao déverrouillé — clés en mémoire uniquement")
    return {"status": "unsealed"}


async def seal_vault() -> dict:
    """
    Scelle (verrouille) OpenBao et efface les clés de la mémoire.

    Après le seal :
    - Les données du file backend sont illisibles sans les clés
    - Les clés n'existent plus qu'en version chiffrée sur S3
    - Prochain unseal = re-téléchargement depuis S3

    Returns:
        {"status": "sealed"}
    """
    global _in_memory_keys
    client = get_hvac_client()

    if not client:
        return {"status": "error", "message": "OpenBao non connecté"}

    logger.info("🔒 Scellement d'OpenBao...")
    try:
        client.sys.seal()

        # ── Effacer les clés de la mémoire ──
        _in_memory_keys = None
        logger.info("🗑️ Clés unseal effacées de la mémoire")

        logger.info("✅ OpenBao scellé — clés uniquement sur S3 (chiffrées)")
        return {"status": "sealed"}

    except Exception as e:
        logger.error(f"❌ Erreur au scellement: {e}")
        return {"status": "error", "message": str(e)}


def clear_in_memory_keys():
    """
    Efface explicitement les clés unseal de la mémoire.

    Appelé par le lifecycle orchestrateur au shutdown pour garantir
    que les clés ne restent pas en mémoire même en cas d'erreur.
    """
    global _in_memory_keys
    if _in_memory_keys:
        _in_memory_keys = None
        logger.info("🗑️ Clés unseal effacées de la mémoire (shutdown)")


# ─────────────────────────────────────────────────────────────────────────────
# Accesseurs
# ─────────────────────────────────────────────────────────────────────────────

async def get_vault_status() -> tuple[bool, str]:
    """
    Retourne l'état d'OpenBao pour le health check.

    Returns:
        (ok, detail)
    """
    from .manager import health_check
    return await health_check()


def get_root_token() -> Optional[str]:
    """
    Retourne le root token depuis la mémoire.

    En Option C, les clés ne sont JAMAIS lues depuis le filesystem.
    Elles ne vivent qu'en mémoire pendant le runtime.

    Returns:
        Le root token ou None si pas déverrouillé
    """
    if _in_memory_keys:
        return _in_memory_keys.get("root_token")
    return None
