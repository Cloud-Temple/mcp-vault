# -*- coding: utf-8 -*-
"""Configuration du service MCP Vault via pydantic-settings."""

import re
from functools import lru_cache
from pydantic_settings import BaseSettings
from pydantic import Field, model_validator


# Un domaine ajouté entre dans le nom de ses rôles OpenBao (`csr-servers.<domaine>`),
# bornés à 128 caractères par `pki_ca_role_info` : 128 - len("csr-servers.").
PKI_CSR_ADDED_DOMAIN_MAX = 116


def is_fqdn(value) -> bool:
    """FQDN en minuscules, sans joker ni point final."""
    label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    return (isinstance(value, str) and len(value) <= 253
            and re.fullmatch(rf"{label}(\.{label})*\.[a-z]{{2,}}", value) is not None)


def split_pki_csr_domains(value: str) -> list[str]:
    """PKI_CSR_DOMAIN → domaines, le premier étant le domaine historique ; vide = aucun."""
    return [d.strip() for d in value.split(",")] if value.strip() else []


class Settings(BaseSettings):
    """Configuration chargée depuis les variables d'env / .env."""

    # --- Serveur MCP ---
    mcp_server_name: str = "mcp-vault"
    mcp_server_host: str = "0.0.0.0"
    mcp_server_port: int = 8030
    mcp_server_debug: bool = False
    technical_log_directory: str = ""

    # --- WAF ---
    # Port externe du WAF Caddy (variable partagée avec docker-compose). Déclaré ici
    # pour que le .env mutualisé ne soit pas rejeté tout en gardant extra="forbid"
    # (toute autre variable inconnue = typo → erreur explicite au démarrage).
    waf_port: int = 8085

    # --- Transport security (protection anti-DNS-rebinding du SDK MCP) ---
    # FQDN publics autorisés pour le header Host sur /mcp, séparés par des virgules.
    # Le loopback (localhost/127.0.0.1) est TOUJOURS autorisé en plus (health checks
    # internes, tests e2e via WAF localhost). Surchargeable via MCP_ALLOWED_HOSTS.
    mcp_allowed_hosts: str = "vault.mcp.cloud-temple.app,my.vault.mcp.cloud-temple.app"
    # Origins HTTP supplémentaires, séparés par des virgules. "https://<fqdn>" est de
    # toute façon dérivé pour chaque FQDN ci-dessus ; cette variable AJOUTE d'autres
    # origins (ne les remplace pas). Surchargeable via MCP_ALLOWED_ORIGINS.
    mcp_allowed_origins: str = ""

    # --- Auth ---
    admin_bootstrap_key: str = "change_me_in_production"

    # Métadonnées applicatives : une seule autorité, sans fallback.
    metadata_backend: str = "s3"
    metadata_instance_id: str = ""
    metadata_pg_vault_id: str = ""
    metadata_pg_secret_path: str = ""
    metadata_pg_provisioner_secret_path: str = ""
    metadata_pg_database: str = ""
    metadata_pg_owner_role: str = ""
    metadata_pg_app_role: str = ""
    metadata_pg_provisioner_role: str = ""
    metadata_pg_ca_file: str = ""
    metadata_operator_mode: str = "disabled"
    metadata_sql_concurrency: int = Field(default=4, ge=1, le=16)
    metadata_sql_connect_seconds: int = Field(default=3, ge=1, le=30)
    metadata_sql_statement_seconds: int = Field(default=5, ge=1, le=60)
    metadata_sql_lock_seconds: int = Field(default=2, ge=1, le=30)
    metadata_sql_cancel_seconds: int = Field(default=2, ge=1, le=10)
    # Places communes du lecteur KV OpenBao (storage/reader.py) : métadonnées
    # propriétaire, opérateur, provisionneur. La relecture de fond du login PG a
    # sa place à part. Les lectures des requêtes passent par l'exécuteur asyncio
    # par défaut (32 workers au plus) : au-delà de 32, aucune de plus en parallèle.
    metadata_reader_concurrency: int = Field(default=4, ge=1, le=32)
    # Login PG app gardé en mémoire et relu en fond (storage/pg_login.py).
    # Les deux à 0 : lecture du coffre à chaque connexion (retour arrière).
    metadata_pg_login_refresh_seconds: int = Field(default=30, ge=0, le=300)
    metadata_pg_login_validity_seconds: int = Field(default=60, ge=0, le=900)

    # Audit applicatif PG : budget de dispatch/étape, pas SLA de drainage.
    audit_retention_days: int = Field(default=365, ge=1, le=36500)
    audit_stage_seconds: int = Field(default=30, ge=10, le=300)
    audit_maintenance_role: str = Field(default="vault_audit_maintenance", pattern=r"^[a-z][a-z0-9_]{0,62}$")
    audit_maintenance_secret_path: str = "sql/audit-maintenance"
    audit_mission_retention_enabled: bool = False
    mission_retention_issuer: str = ""
    mission_retention_audience: str = ""
    mission_retention_callback_seconds: float = Field(default=5, ge=1, le=10)
    metadata_readiness_ttl_seconds: float = Field(default=2, ge=0.1, le=30)
    metadata_batch_max_ids: int = Field(default=50, ge=1, le=100)
    metadata_initial_admin_hours: int = Field(default=24, ge=1, le=24)
    metadata_pg_durability: str = "standalone"
    # Coffres personnels (v0.40.0) : exigent le profil PostgreSQL et leur propre schéma,
    # créé par l'action opérateur `personal-schema-init`.
    personal_vaults_enabled: bool = False
    personal_sql_concurrency: int = Field(default=8, ge=1, le=32)

    @model_validator(mode="after")
    def validate_metadata(self):
        from .vault_ids import is_valid_vault_id
        import re
        if self.personal_vaults_enabled and self.metadata_backend != "postgres":
            raise ValueError("PERSONAL_VAULTS_ENABLED exige METADATA_BACKEND=postgres")
        if self.metadata_backend not in {"s3", "postgres"}:
            raise ValueError("METADATA_BACKEND invalide")
        if self.metadata_operator_mode not in {
            "disabled",
            "install",
            "restore",
            "retention-only",
        }:
            raise ValueError("METADATA_OPERATOR_MODE invalide")
        if self.metadata_pg_durability not in {"standalone", "ha"}:
            raise ValueError("METADATA_PG_DURABILITY invalide")
        refresh, validity = self.metadata_pg_login_refresh_seconds, self.metadata_pg_login_validity_seconds
        if (refresh == 0) != (validity == 0) or refresh and (refresh < 5 or validity <= refresh):
            raise ValueError("METADATA_PG_LOGIN_REFRESH_SECONDS et METADATA_PG_LOGIN_VALIDITY_SECONDS : "
                             "tous deux 0, ou relecture 5..300 s et validité strictement supérieure")
        if self.audit_mission_retention_enabled and (self.metadata_backend != "postgres" or self.audit_retention_days < 365):
            raise ValueError("Mission retention requires annual PostgreSQL audit")
        if self.metadata_backend == "postgres":
            if not all(is_valid_vault_id(v) for v in (
                self.metadata_instance_id, self.metadata_pg_vault_id,
                self.metadata_pg_database, self.metadata_pg_owner_role, self.metadata_pg_app_role,
                self.metadata_pg_provisioner_role,
            )):
                raise ValueError("Identités PostgreSQL requises et canoniques")
            segment = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")
            paths = (self.metadata_pg_secret_path, self.metadata_pg_provisioner_secret_path, self.audit_maintenance_secret_path)
            if (len(set(paths)) != 3 or any(
                not p or len(p) > 256 or p.startswith("_vault_meta")
                or not all(segment.fullmatch(s) for s in p.split("/")) for p in paths
            )):
                raise ValueError("Chemins de connexion distincts et canoniques requis")
            if len({self.metadata_pg_owner_role, self.metadata_pg_app_role, self.metadata_pg_provisioner_role}) != 3:
                raise ValueError("Rôles propriétaire, app et provisionneur distincts requis")
            if not self.metadata_pg_ca_file:
                raise ValueError("CA PostgreSQL requise")
        return self

    # Lecture hub842 optionnelle ; aucun droit ou dépendance Mission en standalone.
    hub_vault_enabled: bool = False
    hub_vault_issuer: str = ""
    hub_vault_audience: str = ""
    hub_vault_jwks_url: str = ""
    hub_vault_check_url: str = ""
    hub_vault_ca_file: str = ""
    hub_vault_timeout_seconds: float = Field(default=5, gt=0, le=10)
    hub_vault_total_seconds: float = Field(default=20, gt=0, le=30)
    hub_vault_max_inflight: int = Field(default=1, ge=1, le=16)
    hub_vault_max_pending: int = Field(default=4, ge=0, le=64)
    hub_vault_max_response_bytes: int = Field(default=1048576, ge=1024, le=1048576)

    @model_validator(mode="after")
    def validate_hub_vault(self):
        if self.hub_vault_enabled:
            from .auth.hub_vault_activity import https_url
            if (self.metadata_backend != "postgres" or self.mcp_auth_mode not in {"bearer", "dual-stack"}
                    or not 10 <= self.mission_jwks_cache_ttl <= 60 or not self.hub_vault_audience
                    or not self.hub_vault_ca_file or not all(https_url(v) for v in
                        (self.hub_vault_issuer, self.hub_vault_jwks_url, self.hub_vault_check_url))):
                raise ValueError("Configuration hub Vault incomplète")
        return self

    # --- Accès SSH JIT opérateur ---
    # Objet JSON profile_id -> profil nominatif. Vide = fonctionnalité désactivée.
    # Les profils contiennent uniquement des données publiques/de policy : identité
    # bearer, policy_id, empreinte(s) de clé pré-enrôlée, vault/role/principal/cible et TTL.
    ssh_operator_profiles_json: str = ""
    # Variante Base64 URL-safe du même JSON pour les renderers .env qui refusent
    # volontairement les accolades et guillemets. Mutuellement exclusive du JSON.
    ssh_operator_profiles_b64: str = ""
    ssh_operator_jit_max_config_chars: int = 65536
    ssh_operator_jit_min_ttl_seconds: int = 60
    ssh_operator_jit_max_ttl_seconds: int = 900
    ssh_operator_jit_max_reason_chars: int = 512
    ssh_operator_jit_max_public_key_chars: int = 16384
    ssh_operator_jit_max_profiles: int = 32
    # Plafond de durée de vie RESTANTE d'un bearer pour être utilisable sur ce
    # parcours (jours, granularité de TokenStore.create()). Un bearer sans
    # expiration (expires_in_days=0) ou dont l'expiration dépasse ce plafond
    # est refusé — cf. décision produit dans la docstring de ssh_operator.py.
    ssh_operator_jit_max_bearer_expires_days: int = 1

    # --- S3 Token Store (optionnel — si vide, tokens en mémoire uniquement) ---
    s3_endpoint_url: str = ""
    s3_access_key_id: str = ""
    s3_secret_access_key: str = ""
    s3_bucket_name: str = ""
    s3_region_name: str = "fr1"
    # Bornes réseau des appels S3 (issue #110, lot 1). Les défauts botocore
    # (60 s connexion + 60 s lecture, retries "adaptive") laissent un appel
    # lent monopoliser la boucle asyncio pendant plusieurs minutes — 488 s
    # mesurées en production. Ces bornes plafonnent l'attente ; le retrait des
    # appels S3 de la boucle est traité séparément (lots 2 et 3).
    # `s3_max_attempts` = nombre TOTAL de tentatives (botocore
    # `total_max_attempts`), pas un nombre de retries additionnels.
    s3_connect_timeout: int = 5
    s3_read_timeout: int = 30
    s3_max_attempts: int = 2
    # Premier démarrage : les clés du coffre sont déposées avec `If-None-Match: *`,
    # pour ne jamais écraser celles d'une autre instance. À `false` seulement si le
    # stockage ne le prend pas en charge ET qu'un seul premier démarrage a lieu à la fois.
    s3_conditional_writes: bool = True

    # Plafond du pré-drain des connexions ASGI par uvicorn à l'arrêt (issue
    # #110) : au-delà, uvicorn passe à la phase de shutdown du lifespan, où le
    # coffre exécute seal + effacement des clés + sauvegarde finale. Sans
    # plafond, des connexions clientes qui traînent consomment tout le délai de
    # grâce du conteneur.
    uvicorn_graceful_timeout: int = 10

    # --- OpenBao ---
    openbao_addr: str = "http://127.0.0.1:8200"
    openbao_shares: int = 1
    openbao_threshold: int = 1
    openbao_data_dir: str = "/openbao/file"
    openbao_config_dir: str = "/openbao/config"
    # Listener natif opérateur optionnel ; aucun accès aux fichiers à la lecture
    # des Settings (scripts partageant le .env sans les mounts du serveur).
    openbao_operator_tls_address: str = ""
    openbao_operator_tls_cert_file: str = ""
    openbao_operator_tls_key_file: str = ""

    @model_validator(mode="after")
    def validate_openbao_operator_tls(self):
        import ipaddress
        import re
        from pathlib import PurePosixPath

        values = (self.openbao_operator_tls_address,
                  self.openbao_operator_tls_cert_file,
                  self.openbao_operator_tls_key_file)
        if values == ("", "", ""):
            return self
        if not all(values) or self.openbao_addr != "http://127.0.0.1:8200":
            raise ValueError("Configuration TLS opérateur OpenBao incomplète ou incohérente")
        match = re.fullmatch(r"([0-9.]+):([1-9][0-9]{3,4})", values[0])
        if not match:
            raise ValueError("Adresse TLS opérateur OpenBao invalide")
        try:
            ip = ipaddress.IPv4Address(match[1])
        except ipaddress.AddressValueError:
            raise ValueError("Adresse TLS opérateur OpenBao invalide") from None
        networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        port = int(match[2])
        if (not any(ip in ipaddress.IPv4Network(n) for n in networks)
                or not 1024 <= port <= 65534
                or {port, port + 1} & {8200, 8201, self.mcp_server_port}):
            raise ValueError("Adresse TLS opérateur OpenBao invalide")
        for value in values[1:]:
            path = PurePosixPath(value)
            if (not re.fullmatch(r"/[A-Za-z0-9_./-]+", value)
                    or str(path) != value or ".." in path.parts
                    or path == PurePosixPath("/")
                    or path.is_relative_to(PurePosixPath(self.openbao_data_dir))
                    or path == PurePosixPath(self.openbao_config_dir) / "server.hcl"):
                raise ValueError("Chemin TLS opérateur OpenBao invalide")
        if values[1] == values[2]:
            raise ValueError("Certificat et clé TLS opérateur doivent être distincts")
        return self

    def check_openbao_operator_tls(self) -> tuple[bool, str]:
        """Préflight serveur uniquement, avant S3/startup ; aucun correctif de droits."""
        if not self.openbao_operator_tls_address:
            return True, ""
        import os
        import ssl
        import stat
        from pathlib import Path

        def refuse_password():
            # Sans ce callback OpenSSL peut ouvrir un prompt interactif.
            raise ValueError("Clé TLS chiffrée non acceptée")

        try:
            for value, is_key in ((self.openbao_operator_tls_cert_file, False),
                                  (self.openbao_operator_tls_key_file, True)):
                path = Path(value)
                if (path.is_relative_to(Path(self.openbao_data_dir).resolve())
                        or path == (Path(self.openbao_config_dir) / "server.hcl").resolve()):
                    raise ValueError("Fichier TLS dans le backend ou la configuration")
                for component in (*reversed(path.parents), path):
                    if stat.S_ISLNK(component.lstat().st_mode):
                        raise ValueError("Lien TLS interdit")
                info = path.stat()
                parent = path.parent.stat()
                mode = stat.S_IMODE(info.st_mode)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or parent.st_uid != os.geteuid()
                        or stat.S_IMODE(parent.st_mode) != 0o700
                        or (is_key and mode not in (0o400, 0o600))
                        or (not is_key and mode & 0o022)):
                    raise ValueError("Droits TLS invalides")
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self.openbao_operator_tls_cert_file,
                                    self.openbao_operator_tls_key_file,
                                    password=refuse_password)
        except (OSError, ValueError):
            return False, "Fichiers TLS opérateur OpenBao invalides ou indisponibles"
        return True, ""

    # Borne de la sonde de santé OpenBao (issue #103). `/health` est PUBLIC et
    # non authentifié : sans borne, un OpenBao qui accepte la connexion sans
    # répondre immobiliserait un thread de l'exécuteur par sonde. Cette valeur
    # borne À LA FOIS l'appel hvac (`timeout=`) et l'attente de l'appelant.
    openbao_health_timeout: int = 2

    # --- S3 Vault Storage Sync ---
    vault_s3_prefix: str = "_storage"
    vault_s3_sync_interval: int = 60

    # --- PKI ---
    # URL publique de base pour les CDP ACME, CRL et cluster path OpenBao PKI.
    # Si vide (défaut) : déduite automatiquement du premier FQDN non-loopback
    # de mcp_allowed_hosts. Override utile en test Docker (ex: http://mcp-vault:8030).
    # Doit commencer par http:// ou https:// — validé au démarrage.
    pki_base_url: str = ""
    # Signature de CSR (`pki_sign_csr`, issue #206). Domaine parent sous lequel
    # le rôle `csr-servers` signe, un seul nom DNS par certificat, sous-domaine
    # strict. VIDE = fonction désactivée (l'outil refuse) : signer des identités
    # TLS n'est ouvert que sur l'instance qui le déclare. Ex. instance DBaaS :
    # `dbaas.cloud-temple.app`. Durée des certificats signés : PKI_CSR_TTL.
    # Plusieurs domaines (#211) : séparés par des virgules, sous la même autorité.
    # Le PREMIER est le domaine historique : ses rôles gardent leur nom, et une
    # policy sans `pki_rules` ne signe que pour lui. Ajouter à la fin.
    pki_csr_domain: str = ""
    pki_csr_ttl: str = "2160h"

    @model_validator(mode="after")
    def validate_pki_csr(self):
        domains = split_pki_csr_domains(self.pki_csr_domain)
        if not all(is_fqdn(d) for d in domains):
            raise ValueError("PKI_CSR_DOMAIN invalide : FQDN en minuscules, sans joker ni point final")
        if len(set(domains)) != len(domains):
            raise ValueError("PKI_CSR_DOMAIN invalide : domaine en double")
        if any(len(d) > PKI_CSR_ADDED_DOMAIN_MAX for d in domains[1:]):
            raise ValueError("PKI_CSR_DOMAIN invalide : un domaine ajouté dépasse "
                             f"{PKI_CSR_ADDED_DOMAIN_MAX} caractères")
        match = re.fullmatch(r"(\d{1,6})([smhd])", self.pki_csr_ttl.strip())
        if not match or int(match.group(1)) == 0:
            raise ValueError("PKI_CSR_TTL invalide (ex. 2160h, 90d)")
        return self

    # --- Mission token enforcement (issue #26, anti-confused-deputy C18) ---
    # Désactivé par défaut : zéro impact sur les déploiements standalone (sans mcp-mission).
    # Activer sur l'environnement E2E pour prouver C18.
    enforce_mission_token_validation: bool = False

    # URL du JWKS public de mcp-mission. Vide = validation JWT désactivée.
    # Ex: https://mcp-mission.cloud-temple.app/.well-known/jwks.json
    mission_jwks_url: str = ""

    # Audience attendue dans le mission_token (anti-confused-deputy).
    # Doit correspondre à l'aud JWT : ex "mcp-vault:prod:v1" ou l'instance_id Vault.
    # Alias legacy de mcp_instance_id (cf. resolved_mission_aud). Vide = secret_consume
    # (C18) rejette explicitement toute validation JWT (misconfigured_expected_aud,
    # issue #86) — plus un mode permissif où la vérification aud serait désactivée.
    mission_token_aud: str = ""

    # TTL du cache JWKS en secondes (défaut 60s — compromis révocation/performance).
    mission_jwks_cache_ttl: int = 60

    # ⚠️ RÉGLAGE SANS EFFET — #86 finding 4. Il était documenté comme un
    # « rate-limit refresh JWKS (anti-DoS) » et n'a JAMAIS été appliqué : le
    # validateur l'accepte puis l'ignore. Ce qui protège réellement, ce sont le
    # throttle des refresh « kid inconnu » (10 s) et le backoff exponentiel sur
    # échec — plus le déport hors boucle de #148.
    # ⚠️ CONSERVÉ, PAS SUPPRIMÉ : le modèle est en extra="forbid", donc retirer le
    # champ ferait ÉCHOUER LE DÉMARRAGE de tout déploiement qui pose encore la
    # variable. Un avertissement au boot le signale à l'exploitant (lifecycle.py).
    # Ne pas le « câbler » en dérivant 60/valeur du throttle : ce serait mélanger
    # deux politiques et retarder l'adoption d'une clé fraîchement rotée.
    mission_jwks_max_refresh_per_min: int = 3

    # Leeway JWT en secondes (tolérance clock skew inter-services).
    mission_token_leeway_seconds: int = 10

    # URL de vérification du statut de mission (mcp-mission status endpoint).
    # Vide = vérification mission active désactivée.
    # Ex: https://mcp-mission.cloud-temple.app/api/v1/missions/{mission_id}/status
    mission_status_url: str = ""

    # TTL du cache de statut de mission en secondes (court : fail-close rapide).
    mission_status_cache_ttl: int = 5

    # --- PEP mission JWT (issue #47) — validation du bearer entrant sur /mcp ---
    # Mode d'authentification de l'endpoint MCP :
    #   "bearer"     : bearer opaque VALIDE EXIGÉ (défaut) — sans jeton, ou jeton
    #                  invalide, refus 401 au middleware (issue #116).
    #   "bearer-anonymous" : ⚠️ MODE D'EXCEPTION — ancien comportement de "bearer" :
    #                  un appelant sans identité atteint les outils. CRITICAL au
    #                  démarrage. Repli temporaire uniquement.
    #   "jwt"        : mission_token JWT ES256 obligatoire sur /mcp (bearer opaque refusé).
    #   "dual-stack" : accepte un JWT valide OU un bearer opaque (mode de migration).
    mcp_auth_mode: str = "bearer"

    # Identifiant d'instance de CE Vault, attendu dans l'aud du mission_token ET dans
    # component_id[mcp_component_kind]. Ex: "mcp-vault:prod:v1". Source unique de
    # l'audience PEP (cf. resolved_mission_aud) — mission_token_aud est un alias legacy.
    mcp_instance_id: str = ""

    # Type de composant pour la validation component_id[kind] == instance_id (contrat mcp-mission).
    mcp_component_kind: str = "vault"

    @property
    def mission_pep_active(self) -> bool:
        """Le PEP mission JWT est-il actif ? (modes `jwt` et `dual-stack` SEULS)

        Cette propriété existe parce que la formulation historique
        `mcp_auth_mode != "bearer"` était un PIÈGE LATENT (issue #116) : elle
        range du côté « PEP actif » TOUT mode qui n'est pas exactement
        `bearer`. L'ajout de `bearer-anonymous` aurait donc exigé de lui un
        JWKS, une audience et `ENFORCE_MISSION_TOKEN_VALIDATION=true` — rendant
        inutilisable le seul geste de repli offert à un exploitant dont un
        client anonyme se casse.

        Nommer l'intention ferme le piège pour tout mode futur : c'est une
        appartenance à un ensemble explicite, jamais une négation.
        """
        return self.mcp_auth_mode in {"jwt", "dual-stack"}

    @property
    def resolved_mission_aud(self) -> str:
        """Audience attendue du mission_token — source unique de vérité.

        mcp_instance_id (issue #47) est la valeur canonique ; mission_token_aud
        (issue #26) est conservé comme alias legacy. La cohérence entre les deux est
        garantie par un fail-fast au démarrage (cf. check_mission_pep_config) : si
        les deux sont renseignés et divergent, le service refuse de démarrer.
        """
        return self.mcp_instance_id or self.mission_token_aud

    def reglages_sans_effet(self) -> list[str]:
        """Réglages exposés à l'exploitant qui n'ont AUCUN effet (#86 finding 4).

        Un réglage offert et inerte est pire qu'absent : il laisse croire à une
        protection. Ils ne sont pas SUPPRIMÉS parce que le modèle refuse les variables
        inconnues — retirer le champ ferait échouer le démarrage de tout déploiement qui
        le pose encore. Le démarrage journalise donc ce que rend cette méthode.
        """
        inertes = []
        # Documenté comme « rate-limit refresh JWKS (anti-DoS) », jamais appliqué : le
        # validateur l'accepte puis l'ignore. La protection réelle est le throttle des
        # refresh « kid inconnu » plus le backoff exponentiel.
        #
        # ⚠️ Le critère est « l'exploitant l'a POSÉ », PAS « la valeur diffère du
        # défaut » — trouvaille de revue. Un déploiement qui écrit
        # `MISSION_JWKS_MAX_REFRESH_PER_MIN=3` a posé la variable, garde la fausse
        # assurance anti-DoS, et une comparaison au défaut resterait muette : le lot
        # aurait manqué exactement le cas qu'il prétend traiter.
        # `model_fields_set` porte les champs fournis par une source (env, .env,
        # argument), même quand leur valeur coïncide avec le défaut.
        if "mission_jwks_max_refresh_per_min" in self.model_fields_set:
            inertes.append("MISSION_JWKS_MAX_REFRESH_PER_MIN")
        return inertes

    def check_mission_pep_config(self) -> tuple[bool, str]:
        """Valide la cohérence de la config mission JWT (fail-fast au boot).

        La validation du mission_token peut être active par DEUX portes indépendantes
        (issue #86, finding 1 — trouvé par revue de plan Codex) :
          - le PEP transport /mcp (mcp_auth_mode ∈ {jwt, dual-stack}) ;
          - l'enforcement C18 de secret_consume seul (enforce_mission_token_validation=
            true en mode bearer — mécanisme historique #26, indépendant de #47).
        Les DEUX portes exigent les mêmes garanties (clés JWKS, audience, statut
        mission) : sans cela, activer le PEP transport n'empêche pas secret_consume
        de rester permissif (c'était exactement le scénario du finding CRITIQUE).

        Règles :
          1. mcp_auth_mode ∈ {bearer, bearer-anonymous, jwt, dual-stack}.
          2. mcp_instance_id et mission_token_aud, si tous deux renseignés, doivent
             être identiques (une seule vérité d'audience — anti config-drift).
          3. Si une des deux portes est active : mission_jwks_url ET
             resolved_mission_aud requis (sinon aucun mission_token n'est vérifiable).
          4. Si le PEP transport est actif (mode ∈ {jwt, dual-stack}) : l'enforcement C18 doit
             l'être aussi (sinon secret_consume reste permissif malgré le PEP).
          5. Si une des deux portes est active : mission_status_url requis (sinon une
             mission abortée garde l'accès jusqu'à expiration du token, jusqu'à 1h),
             doit contenir le placeholder littéral '{mission_id}' (sinon une URL
             statique validerait silencieusement n'importe quelle mission comme
             active), et mission_status_cache_ttl doit être dans [0,30]s (0 = pas de
             cache ; recommandation mcp-mission ≤30s).

        Returns:
            (True, "") si OK, (False, message) sinon.
        """
        valid_modes = {"bearer", "bearer-anonymous", "jwt", "dual-stack"}
        if self.mcp_auth_mode not in valid_modes:
            return False, (
                f"MCP_AUTH_MODE invalide : '{self.mcp_auth_mode}' — "
                f"valeurs autorisées : {', '.join(sorted(valid_modes))}"
            )

        if self.mcp_instance_id and self.mission_token_aud \
                and self.mcp_instance_id != self.mission_token_aud:
            return False, (
                "MCP_INSTANCE_ID et MISSION_TOKEN_AUD divergent "
                f"('{self.mcp_instance_id}' != '{self.mission_token_aud}') — "
                "une seule audience mission doit être configurée (config drift)."
            )

        pep_active = self.mission_pep_active
        mission_validation_active = pep_active or self.enforce_mission_token_validation

        if mission_validation_active:
            if not self.mission_jwks_url:
                return False, (
                    "MISSION_JWKS_URL requis dès que la validation mission_token est "
                    "active (MCP_AUTH_MODE ∈ {jwt, dual-stack}, ou "
                    "ENFORCE_MISSION_TOKEN_VALIDATION=true) — URL du JWKS public de "
                    "mcp-mission."
                )
            if not self.resolved_mission_aud:
                return False, (
                    "MCP_INSTANCE_ID (ou MISSION_TOKEN_AUD) requis dès que la "
                    "validation mission_token est active, pour vérifier l'audience "
                    "du mission_token."
                )

        if pep_active and not self.enforce_mission_token_validation:
            return False, (
                f"MCP_AUTH_MODE='{self.mcp_auth_mode}' requiert "
                "ENFORCE_MISSION_TOKEN_VALIDATION=true — sans cela, secret_consume "
                "reste en mode permissif (mission_token invalide ou mission inactive "
                "ignorés) même si le PEP /mcp est actif."
            )

        if mission_validation_active:
            if not self.mission_status_url:
                return False, (
                    "MISSION_STATUS_URL requis dès que la validation mission_token "
                    "est active (MCP_AUTH_MODE ∈ {jwt, dual-stack}, ou "
                    "ENFORCE_MISSION_TOKEN_VALIDATION=true) — sans cela, une mission "
                    "abortée garde l'accès jusqu'à expiration du mission_token "
                    "(jusqu'à 1h). Doit contenir le placeholder '{mission_id}', ex : "
                    "https://mcp-mission.example/api/v1/missions/{mission_id}/status"
                )
            if "{mission_id}" not in self.mission_status_url:
                return False, (
                    f"MISSION_STATUS_URL='{self.mission_status_url}' ne contient pas "
                    "le placeholder littéral '{mission_id}' — une URL statique "
                    "validerait silencieusement n'importe quelle mission comme "
                    "active."
                )
            if not (10 <= self.mission_jwks_cache_ttl <= 60):
                return False, (
                    f"MISSION_JWKS_CACHE_TTL={self.mission_jwks_cache_ttl} hors bornes "
                    "[10,60] secondes. ⚠️ Ce TTL est la FENÊTRE DE PROPAGATION D'UNE "
                    "RÉVOCATION de clé de signature — une clé révoquée disparaît du "
                    "JWKS de mcp-mission. Trop grand, une clé révoquée reste acceptée ; "
                    "trop petit (ou nul), chaque validation peut déclencher un fetch et "
                    "transforme le service en amplificateur de charge sur un endpoint "
                    "mono-instance (#86 finding 4)."
                )
            if not (0 <= self.mission_status_cache_ttl <= 30):
                return False, (
                    f"MISSION_STATUS_CACHE_TTL={self.mission_status_cache_ttl} hors "
                    "bornes [0,30] secondes (0 = pas de cache) — une valeur négative "
                    "est invalide, une valeur trop grande retarde la détection d'une "
                    "mission abortée."
                )

        return True, ""

    def check_s3_timeouts(self) -> tuple[bool, str]:
        """Valide les bornes réseau S3 au démarrage (fail-fast, issue #110).

        Une valeur nulle ou négative signifierait « pas de borne » côté
        botocore (ou lèverait à l'usage) : c'est exactement le défaut que ce
        lot corrige. On refuse donc de démarrer plutôt que de servir avec des
        appels S3 non bornés.
        """
        if self.s3_connect_timeout <= 0:
            return False, (f"S3_CONNECT_TIMEOUT={self.s3_connect_timeout} invalide "
                           "— doit être > 0 (secondes)")
        if self.s3_read_timeout <= 0:
            return False, (f"S3_READ_TIMEOUT={self.s3_read_timeout} invalide "
                           "— doit être > 0 (secondes)")
        if self.s3_max_attempts < 1:
            return False, (f"S3_MAX_ATTEMPTS={self.s3_max_attempts} invalide — doit "
                           "être >= 1 (nombre TOTAL de tentatives, 1 = aucun retry)")
        return True, ""

    def check_openbao_health_bounds(self) -> tuple[bool, str]:
        """Valide la borne de la sonde de santé OpenBao (fail-fast, issue #103).

        Même raisonnement que `check_s3_timeouts` : une valeur nulle ou négative
        signifierait « pas de borne ». Or `/health` est servi SANS
        authentification — une sonde non bornée y est une prise directe sur
        l'exécuteur. On refuse de démarrer plutôt que de servir une sonde
        publique illimitée.
        """
        if self.openbao_health_timeout <= 0:
            return False, (f"OPENBAO_HEALTH_TIMEOUT={self.openbao_health_timeout} "
                           "invalide — doit être > 0 (secondes)")
        return True, ""

    def check_operator_ssh_jit_config(self) -> tuple[bool, str]:
        """Valide les profils SSH opérateur au démarrage (fail-fast)."""
        try:
            from .ssh_operator import parse_operator_profiles
            parse_operator_profiles(self)
        except (ValueError, TypeError) as exc:
            return False, str(exc)
        return True, ""

    @property
    def pki_base_url_validated(self) -> str:
        """Retourne pki_base_url validé ou lève ValueError si malformé."""
        url = self.pki_base_url.strip()
        if url and not url.startswith(("http://", "https://")):
            raise ValueError(
                f"PKI_BASE_URL invalide : '{url}' — doit commencer par http:// ou https://"
            )
        return url.rstrip("/")

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8"}

    @property
    def allowed_hosts_list(self) -> list[str]:
        """FQDN publics autorisés (CSV), normalisés en minuscules (DNS insensible à la casse)."""
        return [h.strip().lower() for h in self.mcp_allowed_hosts.split(",") if h.strip()]

    @property
    def allowed_origins_list(self) -> list[str]:
        """Origins HTTP supplémentaires (CSV), normalisées en minuscules."""
        return [o.strip().lower() for o in self.mcp_allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    """Singleton pour la config (cachée en mémoire)."""
    return Settings()
