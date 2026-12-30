# 🔐 MCP Vault

> Coffre-fort de secrets pour agents IA, fondé sur OpenBao et exposé via le Model Context Protocol (MCP).

> 🇬🇧 [English version](README.en.md)

Profil PostgreSQL standalone : [installation, quatre parcours et retour contrôlé](docs/standalone-postgres.md).

MCP Vault centralise les secrets, les politiques d’accès et les accès temporaires dont ont besoin des agents IA. Il embarque [OpenBao](https://openbao.org/) pour le chiffrement et le stockage, ajoute une API MCP protégée par authentification et politiques, puis fournit une console d’administration et une CLI.

**Version** : 0.40.0 · **Licence** : [Apache-2.0](LICENSE)

L’image embarque OpenBao 2.6.6 sur Linux amd64 et arm64. Pour tout nouveau
montage d’authentification, les alias d’entités et de groupes sont sensibles à
la casse par défaut. Vérifiez leur correspondance avec le fournisseur d’identité
avant sa mise en service.

Le WAF embarque Caddy 2.11.9, Coraza 3.8.1 et OWASP CRS 4.25.2 LTS. Pour mettre à niveau une installation existante, reconstruisez et recréez les deux services avec `docker compose up -d --build mcp-vault waf`.

> [!IMPORTANT]
> MCP Vault est un composant de sécurité à exploiter dans un environnement maîtrisé. Lisez le [modèle de sécurité](#modèle-de-sécurité) et le [rapport d’audit](DESIGN/mcp-vault/SECURITY_AUDIT.md) avant toute mise en production.

## Console d’administration

| Dashboard | Vaults et secrets | Audit et alertes |
| :---: | :---: | :---: |
| ![Dashboard de MCP Vault](screenshoots/screen1.png) | ![Gestion des vaults et secrets](screenshoots/screen2.png) | ![Audit et alertes](screenshoots/screen3.png) |

## Fonctionnalités

- Coffres isolés et secrets versionnés dans OpenBao KV v2.
- Authentification bearer obligatoire par défaut, politiques par outil, coffre et chemin.
- Mode Mission JWT optionnel avec validation du jeton, binding local et refus *fail-close*.
- Accès temporaires : wrapping à usage unique, certificats SSH et PKI interne.
- Coffres personnels et [application de bureau](client/README.md) : chaque personne a son coffre, que le serveur ne peut pas lire (0.40.0, profil PostgreSQL).
- Console web, CLI et journal d’audit JSONL.
- WAF Caddy/Coraza fourni par Docker Compose.
- Persistance locale avec synchronisation vers un stockage S3 compatible.

## Architecture

```text
Client MCP / CLI / navigateur
              │
              ▼
       Caddy + Coraza WAF
              │
              ▼
     MCP Vault (ASGI / MCP)
       │       │        │
       │       │        └── Authentification, politiques et audit
       │       └─────────── Console d’administration
       └─────────────────── OpenBao embarqué (KV, SSH, PKI)
                                  │
                                  ├── Volume Docker local
                                  └── Synchronisation S3
```

Le conteneur applicatif n’est pas publié directement par la configuration Docker Compose : le trafic passe par le WAF. L’architecture complète et les contrats d’exploitation sont décrits dans [ARCHITECTURE.md](DESIGN/mcp-vault/ARCHITECTURE.md).

## Démarrage rapide

### Prérequis

- Docker avec le plugin Compose ;
- un stockage S3 compatible ;
- une clé bootstrap d’administration générée et conservée comme un secret.

### Installation

```bash
git clone https://github.com/Cloud-Temple/mcp-vault.git
cd mcp-vault
cp .env.example .env
```

Avant de démarrer, renseignez au minimum dans `.env` :

- `ADMIN_BOOTSTRAP_KEY` avec une valeur aléatoire forte conforme aux exigences documentées dans `.env.example` ;
- `S3_ENDPOINT_URL`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_BUCKET_NAME` et `S3_REGION_NAME` ;
- les noms d’hôte autorisés si le service est exposé derrière votre propre domaine.

Ne commitez jamais le fichier `.env`.

```bash
docker compose up -d --build

# Liveness du processus
curl -fsS http://localhost:8085/healthz

# Disponibilité du coffre et readiness
curl -fsS http://localhost:8085/health
curl -fsS http://localhost:8085/ready
```

Points d’entrée par défaut :

| Interface | URL | Protection |
| --- | --- | --- |
| MCP Streamable HTTP | `http://localhost:8085/mcp` | Bearer requis |
| Console | `http://localhost:8085/admin` | API d’administration authentifiée |
| Santé | `/healthz`, `/health`, `/ready` | Réponses publiques sans détail sensible |

La CLI et ses prérequis Python locaux sont documentés dans
[scripts/README.md](scripts/README.md).

## Outils MCP

Pour un dépôt en création seule, appelez `secret_write` avec `create_only: true`. OpenBao applique le CAS 0. Un chemin avec des métadonnées KV existantes, même après suppression logique, retourne `status: "conflict"` sans nouvelle version. Vérifiez la présence de `create_only` dans le schéma renvoyé par `tools/list` avant tout dépôt. Si l’option manque, interrompez le dépôt. La limite du corps JSON sur `/mcp` est de 64 Kio.

La version actuelle expose **41 outils MCP**. Le [catalogue canonique](src/mcp_vault/tool_catalog.py) est contrôlé automatiquement contre les outils enregistrés par le serveur.

| Domaine | Nombre | Capacités principales |
| --- | ---: | --- |
| Système | 2 | Informations de service et état de santé |
| Vaults | 6 | Création, inventaire, métadonnées et suppression |
| Secrets | 6 | Écriture, lecture, inventaire, suppression, types et génération |
| Wrapping JIT | 5 | Livraison à usage unique, consommation, état et révocation |
| SSH | 7 | CA SSH, rôles, signature et accès opérateur temporaire |
| Politiques | 4 | Création, lecture, inventaire et suppression |
| Tokens | 1 | Cycle de vie d’un token |
| PKI | 9 | CA, rôles, émission, signature de CSR, inventaire, révocation et rotation |
| Audit | 1 | Consultation filtrée du journal d’audit |

> [!CAUTION]
> `secret_wrap_lookup` n’est pas une simple consultation : cette compensation peut **révoquer** les wraps correspondants, tandis que certains états peuvent rester non révoqués ou indéterminés. Utilisez `secret_wrap_status` pour une inspection sans révocation.

## Modèle de sécurité

- Les secrets sont chiffrés au repos par la barrière cryptographique d’OpenBao.
- Le matériel d’unseal est chiffré en AES-256-GCM avant son stockage sur S3 ; la clé bootstrap reste séparée.
- Le mode `bearer` exige un jeton valide. Les modes Mission JWT et dual-stack sont disponibles pour les intégrations qui appliquent leur contrat complet.
- Les politiques limitent les outils, les coffres et les chemins accessibles. La création et la modification d’un coffre, la configuration de sa CA SSH et la signature SSH appliquent la permission d’écriture de la première règle qui correspond au coffre.
- Les magasins de policies, de bindings Mission et de wraps refusent les décisions fondées sur un instantané périmé lorsque S3 ne permet plus leur rafraîchissement. Exception documentée : le Token Store peut continuer à authentifier son cache bearer périmé, tandis que `/health` et `/ready` signalent l’instance indisponible.
- Le WAF filtre l’entrée HTTP, mais ne remplace ni la segmentation réseau ni la gestion des secrets d’infrastructure.
- Depuis 0.24.0, les appels MCP sur `/mcp` dans sa forme exacte ne passent plus par les règles OWASP du WAF : leurs arguments sont des données opaques (secrets, CSR, certificats) que ces règles refusaient au hasard. Les variantes d’écriture du chemin (`//mcp`, `/MCP`…) restent filtrées. `/mcp` reste borné à 64 Kio et limité en débit ; en mode `bearer`, l’authentification précède toute lecture du corps. Les autres surfaces (console, API d’administration, PKI, santé) restent filtrées. Un refus du WAF en 403 porte l’en-tête `X-MCP-Vault-Block: waf` ; un refus de taille (413) ne le porte pas.

### Limites à connaître

- **Déploiement mono-instance** : OpenBao est embarqué et la synchronisation S3 est de type *last-write-wins*. MCP Vault n’est pas un cluster active-active et ne doit pas être répliqué horizontalement tel quel.
- **Durabilité asynchrone** : le volume local est la copie active ; S3 sert à la restauration et à la synchronisation. Un arrêt brutal peut laisser la dernière copie distante en retard.
- **Audit local** : le journal JSONL vit sur un volume local. Il n’est ni synchronisé vers S3, ni immuable, ni WORM, et sa rotation ne garde que 300 Mio environ. Exportez-le vers votre système de journalisation si ces propriétés ou une durée de conservation sont requises.
- **Un bucket S3 par instance** : les clés d’ouverture y ont un chemin fixe. Une nouvelle instance refuse de démarrer sur le bucket d’une autre.
- **Confiance S3** : limitez l’écriture des objets de métadonnées aux identités d’exploitation autorisées à administrer le coffre.
- **PKI** : lors de l’initialisation, OpenBao génère et conserve la racine dans le coffre, y compris en mode production.
- **Wrapping** : le TTL borne l’enveloppe de livraison, pas la durée de vie du credential externe qu’elle contient.
- **Mémoire et réponses** : un secret autorisé existe nécessairement en clair dans la mémoire du processus et dans la réponse remise au client autorisé.
- **Clé bootstrap** : présentée au service, elle donne un accès d’administration total ; sa compromission est déjà un incident majeur. Combinée à celle du stockage S3, elle compromet aussi la protection des données persistées et du matériel d’unseal.

Consultez le [rapport d’audit](DESIGN/mcp-vault/SECURITY_AUDIT.md) pour les risques résiduels et les mesures de réduction associées.

## Configuration

Le fichier [`.env.example`](.env.example) est la référence exhaustive et testée. Les principaux groupes sont :

| Groupe | Rôle |
| --- | --- |
| Bootstrap | Protection du matériel d’unseal et administration initiale |
| S3 | Persistance, restauration et magasins d’autorisation |
| Réseau et WAF | Port public, hôtes autorisés, TLS et filtrage HTTP |
| Authentification | Bearer opaque, Mission JWT ou transition dual-stack |
| OpenBao | Processus embarqué, stockage local et cycle de vie |
| SSH / PKI / wrapping | Accès temporaires et autorités de certification |
| Audit et rétention | Journalisation et purge des objets révoqués ou expirés |

Les valeurs sensibles doivent être injectées au déploiement, jamais intégrées dans une image ni commitées dans Git.

Le proxy ACME supporte aussi les endpoints clients natifs liés à un rôle.
La publication réseau, l'admission EAB et les restrictions du rôle restent à
configurer côté opérateur : voir le [contrat PKI](DESIGN/mcp-vault/TECHNICAL.md#311b-vaultpki_capy--pki-certificate-authority-v051).

Pour une PKI dédiée à la signature de CSR, `pki setup --prod --no-acme` ferme ACME.
`pki_sign_csr` signe une CSR sans jamais voir la clé privée, sous un rôle
restreint à un seul nom DNS sous `PKI_CSR_DOMAIN` (désactivé tant que cette
variable est vide). Les durées de la racine et de l'intermédiaire se règlent au
setup et à la rotation (`root_ttl`, `int_ttl`) ; un certificat plus court que
demandé est refusé au lieu d'être tronqué en silence.

Une même autorité peut signer pour plusieurs domaines :
`PKI_CSR_DOMAIN=lan.exemple.fr,prod.exemple.fr`. Une policy ne signe que pour le
premier, sauf si ses `pki_rules` en nomment d'autres, usage par usage
(`policy create … --pki-rules '[{"domain":"prod.exemple.fr","usages":["server"]}]'`).
Règles complètes et domaines emboîtés : voir le
[contrat PKI](DESIGN/mcp-vault/TECHNICAL.md#311b-vaultpki_capy--pki-certificate-authority-v051).

La signature de CSR et l'administration de la PKI sont disponibles sur toutes
les surfaces : outil MCP `pki_sign_csr`, CLI (`pki sign-csr FICHIER --cert-out
… --chain-out …`, `pki status`), API admin (`POST /admin/api/pki/sign-csr`,
réservée aux admins) et console. `pki status` et la console affichent la
prochaine mise à jour de la CRL. Dans la console, « Rejouer la configuration »
fait ce que fait `pki setup` sur une PKI existante : les autorités et les
certificats émis sont conservés, la configuration ACME, les adresses de
publication et la CRL sont réécrites (un écran de confirmation le rappelle).

Depuis 0.30.0, `pki_sign_csr` signe aussi des certificats **client** et
**pair** pour le TLS mutuel (par exemple etcd) : option `usage` (`server` par
défaut, `client`, `peer` ; CLI `--usage`). Les contrôles de la CSR sont les
mêmes. Pour `client` et `peer`, la policy doit nommer en toutes lettres
`pki_sign_csr:client` ou `pki_sign_csr:peer`, en plus de `pki_sign_csr` : un
jeton existant ne gagne pas ce droit tout seul. La réponse indique l'usage
appliqué ; un serveur antérieur l'ignore, et la CLI comme la console le
détectent.

### Coffres personnels (profil PostgreSQL, optionnel)

Depuis 0.40.0, chaque personne peut avoir son coffre, ouvert par une application pour macOS, Windows et
Linux. Le chiffrement se fait sur le poste ; l'organisation garde une clé de récupération partagée entre
plusieurs porteurs. Désactivé par défaut. Mise en service, départs, récupération et restauration :
[docs/coffres-personnels.md](docs/coffres-personnels.md). La cryptographie n'a pas encore été relue par un
cryptologue et les paquets ne sont pas signés.

### Métadonnées PostgreSQL (profil opt-in)

Le [guide public](docs/postgres-metadata.md) décrit l'installation Vault-first,
les deux topologies autonomes, les credentials/rôles séparés, les lectures
metadata bornées et la reprise logique. En ce profil, la clé bootstrap garde
le comportement du mode S3 : admin total sur les routes ordinaires et sur /mcp.
En mode `METADATA_OPERATOR_MODE=install`, elle n'autorise que les actions
opérateur finies du groupe `metadata`.
Les secrets et backups OpenBao conservent leur mécanisme existant.
Le serveur garde le login PostgreSQL applicatif en mémoire, relu en fond toutes
les 30 s et valable 60 s au plus (`METADATA_PG_LOGIN_REFRESH_SECONDS`,
`METADATA_PG_LOGIN_VALIDITY_SECONDS`, les deux à 0 pour relire le coffre à
chaque connexion). Les droits et la révocation des tokens restent vérifiés à
chaque requête. Les métadonnées propriétaire des coffres sont relues dans
OpenBao à chaque appel, avec au plus `METADATA_READER_CONCURRENCY` lectures
simultanées (4 par défaut, de 1 à 32). Une lecture sans place après 1 s donne
un 503, journalisé avec `raison=reader_admission_timeout`.

### Listener TLS natif pour un opérateur

Le listener HTTP `127.0.0.1:8200` reste inchangé. Un deuxième listener natif
OpenBao peut être activé explicitement avec les trois variables
`OPENBAO_OPERATOR_TLS_ADDRESS`, `OPENBAO_OPERATOR_TLS_CERT_FILE` et
`OPENBAO_OPERATOR_TLS_KEY_FILE` (toutes vides par défaut). L'adresse est une IPv4
RFC1918 littérale avec port explicite, par exemple `172.16.80.9:8420` ; cet exemple
n'alloue aucun réseau. L'interface doit exister dès la création du conteneur,
avant le démarrage Bao. Garder `OPENBAO_ADDR` à `http://127.0.0.1:8200`.

Déposer certificat PEM et clé non chiffrée hors du backend, dans un répertoire
0700 appartenant à l'UID serveur ; même propriétaire pour les fichiers, clé
0400/0600, certificat non inscriptible par groupe/autres, aucun lien symbolique.
Le serveur vérifie les fichiers et la paire avant son startup ; les scripts
peuvent charger les Settings sans ces mounts. TLS minimum 1.2 est imposé.
Ne publier aucun port hôte ni route WAF : ce listener donne accès à l'API native,
dont les policies sont distinctes des permissions MCP. Réserver son réseau aux
acteurs opérateur explicitement autorisés, avec CA et nom de serveur vérifiés.

Activer sur un coffre déjà initialisé, ou n'attacher avant init que des acteurs
opérateur de confiance : `sys/init` est non authentifié pendant le bootstrap
Source. Aucun outil MCP n'active ce listener. Une ancienne image peut ignorer
ces nouvelles variables d'environnement ; vérifier la révision et la health
HTTPS réelle. Si le manager réutilise un Bao déjà joignable, sa configuration
n'est pas régénérée : TLS peut manquer, le client doit refuser sans repli HTTP.
Les [limites d'architecture](DESIGN/mcp-vault/ARCHITECTURE.md#listener-tls-opérateur-optionnel)
précisent les responsabilités ; aucun déploiement automatique n'est ajouté.

## Développement et tests

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

Certaines suites d’intégration nécessitent Docker, S3 et un serveur en fonctionnement. Le [guide des tests](tests/README.md) décrit les niveaux, prérequis et commandes ciblées ; le [catalogue E2E](tests/TEST_CATALOG.md) documente les scénarios couverts.

## Documentation

| Document | Contenu |
| --- | --- |
| [Architecture](DESIGN/mcp-vault/ARCHITECTURE.md) | Architecture, persistance, sécurité et contrats détaillés |
| [Documentation technique](DESIGN/mcp-vault/TECHNICAL.md) | Modules, dépendances, déploiement et maintenance |
| [Audit de sécurité](DESIGN/mcp-vault/SECURITY_AUDIT.md) | Constats consolidés, corrections et risques résiduels |
| [Guide CLI](scripts/README.md) | Commandes d’administration et d’exploitation |
| [Guide des tests](tests/README.md) | Exécution locale, live et Docker |
| [Changelog](CHANGELOG.md) | Historique des versions |

## Licence

MCP Vault est distribué sous licence [Apache License 2.0](LICENSE).
