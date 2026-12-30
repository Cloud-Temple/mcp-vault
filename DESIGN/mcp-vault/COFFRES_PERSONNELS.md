# Coffres personnels, client de bureau et PKI multi-domaine

> **Statut** : proposition pour la 0.40.0, **non validée, rien n'est développé**.
> **Décidé par le pilote** : chiffrement sur le poste avec clé de recouvrement d'entreprise ; accès par
> code d'invitation d'abord, SSO en option ; prévoir une PKI multi-domaine.
> **À décider** : section 9.

## 1. Ce qui est construit

Chaque personne a son coffre. Un client pour macOS, Windows et Linux l'ouvre, le tient à jour hors
connexion et fait le lien avec MCP Vault. Le serveur stocke et synchronise, sans pouvoir lire.

Il y aura donc **deux sortes de coffres**, à ne pas confondre :

| | Coffre de service (aujourd'hui) | Coffre personnel (nouveau) |
|---|---|---|
| Pour qui | Agents, missions, applications | Une personne |
| Qui peut lire | Le serveur, puis tout jeton autorisé | Les postes de la personne, ou le séquestre |
| Un agent distant peut lire | Oui, selon sa policy | **Non, c'est impossible par construction** |
| Un administrateur peut lire | Oui | Non |

Conséquence : pour confier un secret personnel à un agent distant, il faut le **copier** dans un coffre de
service. Le client le propose, dit clairement que le serveur pourra lire cette copie, et la trace.

## 2. Contre quoi on protège

| Attaque | Protégé | Comment |
|---|---|---|
| Vol de la base, d'une sauvegarde S3 ou du disque serveur | Oui | Le serveur n'a que du chiffré |
| Administrateur de la plateforme curieux | Oui | Idem |
| Mot de passe maître faible, essayé hors ligne depuis le serveur | Oui | Clé de compte de 128 bits en plus, jamais envoyée |
| Serveur compromis qui remplace une clé publique | Oui, si l'empreinte est vérifiée | Empreinte du séquestre transportée par l'invitation (§4) |
| Serveur compromis qui rend une ancienne version | Détecté | Numéro de révision signé, mémorisé par le client |
| Poste compromis, coffre ouvert | **Non** | Aucun gestionnaire de mots de passe ne le peut |
| Assez de porteurs du séquestre qui s'entendent | **Non** | C'est le principe du séquestre ; la trace couvre l'accès au chiffré |

Le serveur voit toujours : qui, quand, combien de fiches et leur taille. Noms, adresses et étiquettes sont
chiffrés avec le contenu.

## 3. Identité

**Le modèle actuel ne convient pas.** Un coffre appartient à celui dont le `client_name` est égal à
`_vault_meta.created_by`. Or ce nom est un texte choisi à la création du jeton, sans contrôle d'unicité :
deux jetons créés au même nom partagent les mêmes coffres. Acceptable pour des services gérés par un
administrateur, pas pour des personnes.

- **Personne** : `principal_id` aléatoire, définitif, jamais réutilisé. Nom et adresse sont des attributs.
- **Appareil** : chaque poste a son identifiant et son jeton, révocables séparément.
- **Coffre** : `owner_id` désigne la personne. Les coffres existants gardent `created_by`, sans migration.

**Invitation.** L'administrateur crée la personne ; le serveur rend un code à usage unique (128 bits, 24 h,
seule l'empreinte est stockée). Le client l'échange contre un jeton d'appareil. Un deuxième poste est
ajouté depuis un poste déjà ouvert, sans administrateur.

**SSO.** OpenID Connect, code d'autorisation avec PKCE dans le navigateur du système. La personne est
reconnue par `(émetteur, sub)`, jamais par son adresse, qui peut être réattribuée. Le SSO **ouvre la
session, il ne déchiffre pas** : le mot de passe maître reste demandé. Sinon, qui contrôle le SSO lit tout.

## 4. Clés et séquestre

```
mot de passe maître ─ Argon2id ─┐
clé de compte (128 bits) ───────┴─ HKDF ─► ouvre la clé privée de la personne
clé privée de la personne ──────────────► ouvre la clé du coffre
clé du coffre ──────────────────────────► ouvre la clé de chaque fiche ─► contenu
clé publique du séquestre ─ chiffre aussi la clé du coffre
```

- Chaque version de fiche a sa propre clé. Les données liées au chiffrement comprennent le coffre, la fiche,
  la révision et la version de format : le serveur ne peut ni échanger deux fiches ni en rejouer une.
- Chaque objet porte sa version de format et ses algorithmes, pour pouvoir en changer.
- **Algorithmes à faire valider par un cryptologue** au regard du guide ANSSI. Point de départ : AES-256-GCM,
  Argon2id, HPKE (RFC 9180), Ed25519. Hybridation post-quantique à examiner : un coffre volé aujourd'hui
  peut être conservé des années.

**Séquestre.** La clé privée est créée hors ligne, partagée entre plusieurs personnes (proposition : 3 sur
5), et ne touche **jamais** le serveur. Une récupération :

1. demande motivée et deux approbateurs distincts, enregistrés par le serveur ;
2. remise du seul coffre visé, chiffré, à durée limitée, avec un événement d'audit ;
3. déchiffrement sur un poste isolé, avec les porteurs ;
4. la personne est avertie, et son coffre reçoit de nouvelles clés.

**Point faible à fermer** : si le serveur choisit la clé publique du séquestre, un serveur compromis y met
la sienne et lit tout. L'invitation contient donc l'empreinte de cette clé, le client refuse toute autre, et
un changement exige une signature de l'ancienne.

Le client affiche en permanence que l'entreprise peut récupérer le coffre. L'information des salariés est à
valider avec le DPO **avant** la mise en service.

## 5. Stockage : pas dans OpenBao

Position proposée : **PostgreSQL**, profil qui existe déjà.

- Un secret personnel arrive déjà chiffré : la protection d'OpenBao n'ajoute rien.
- En profil S3, tout le stockage d'OpenBao est archivé **en mémoire** à chaque sauvegarde. 1 000 personnes,
  500 fiches de 2 Kio : environ 1 Gio reconstruit et renvoyé à chaque cycle.
- Une fiche exige une révision par objet et un remplacement conditionnel, donc une transaction.

Conséquence à accepter : les coffres personnels exigent le profil PostgreSQL. Une instance en S3 garde
toutes les fonctions actuelles, sans eux.

## 6. Synchronisation

- Copie locale chiffrée : le coffre s'ouvre sans réseau.
- Écriture avec la révision attendue. En cas de conflit, **les deux versions sont gardées** et la personne
  choisit. Jamais d'écrasement silencieux.
- Suppression : 30 jours en corbeille, puis effacement réel, y compris des clés.
- Appareil révoqué : plus de synchronisation et nouvelles clés de coffre. Ce qu'il avait déjà lu doit être
  considéré comme connu : le client propose la liste des mots de passe à changer.

## 7. Client

Tauri 2, cœur en Rust. Les clés et le chiffrement restent dans le cœur Rust ; l'affichage ne reçoit que la
valeur demandée, au moment où elle l'est.

| Version | Contenu |
|---|---|
| 1 | Identifiants, notes, cartes, clés ; recherche ; générateur ; copie effacée après 30 s ; verrouillage ; Touch ID et Windows Hello ; import 1Password, Bitwarden, CSV ; coffres de service visibles selon les droits |
| 2 | **Lien avec les agents locaux** : serveur MCP local, approbation par la personne à chaque accès ; `run` qui place un secret dans l'environnement d'une commande sans le montrer au modèle ; agent SSH |
| 3 | Extension de navigateur, partage entre personnes |

**À savoir** : le remplissage dans le navigateur est l'usage quotidien de 1Password. Sans la version 3, le
client complète 1Password mais ne le remplace pas.

Distribution : signature et notarisation Apple, certificat de signature Windows, mises à jour signées. Les
comptes et les certificats sont à obtenir par Cloud Temple, avec un délai.

## 8. PKI multi-domaine (#211)

Deux besoins différents, à ne pas mélanger :

| | Plusieurs domaines, une autorité | Plusieurs autorités |
|---|---|---|
| Exemple | `lan.exemple` et `prod.exemple` pour les mêmes clients | Un client ou un environnement isolé |
| Isolation | Droits seulement | Cryptographique : racines distinctes |
| Confiance à distribuer | Rien de nouveau | Une racine de plus |
| Coût | Faible | Rotation, CRL, ACME et supervision par autorité |

**Risque vérifié dans le code** : `check_pki_sign_permission` contrôle l'outil et l'usage, pas le domaine.
Faire de `PKI_CSR_DOMAIN` une liste laisserait tout jeton signataire émettre pour **tous** les domaines.

Proposition :

- Une policy reçoit `pki_rules` : autorité, domaines, usages. Sans `pki_rules`, elle garde exactement ses
  droits actuels, sur l'autorité et le domaine actuels.
- Un rôle OpenBao par domaine et par usage : OpenBao refuse aussi, même si la policy se trompe.
- Comparaison par étiquettes, jamais par fin de texte (`faux-prod.exemple` n'est pas sous `prod.exemple`).
  Avec des domaines emboîtés, la règle du domaine le plus précis s'applique.
- Tous les noms d'une demande doivent être autorisés, sinon tout est refusé.
- Autorité par défaut : montages, rôles, outils et adresses de publication actuels, inchangés.
- Le `tenant` rattache autorités, jetons et personnes. La même notion sert aux deux chantiers : la définir
  une seule fois.

Ordre : plusieurs domaines d'abord, plusieurs autorités ensuite.

## 9. À décider

| # | Question | Position proposée |
|---|---|---|
| 1 | PostgreSQL exigé pour les coffres personnels ? | Oui |
| 2 | Combien de porteurs du séquestre, et qui ? | 3 sur 5, dont au moins un hors de l'exploitation |
| 3 | Domaines sous une autorité, ou une autorité par domaine ? | Selon l'isolation voulue ; commencer par la première |
| 4 | Le tenant couvre-t-il aussi coffres et CA SSH ? | Oui dans le modèle, appliqué d'abord à la PKI |
| 5 | Extension de navigateur dans la 0.40.0 ? | Non, version 3 |
| 6 | Client dans ce dépôt ou un autre ? | Autre dépôt : cycles de version et de signature distincts |
| 7 | Quel fournisseur SSO en premier ? | Celui déjà utilisé par Cloud Temple |

## 10. Avant de développer

1. Décisions de la section 9.
2. Relecture de la section 4 par un cryptologue, de l'information des salariés par le DPO.
3. Format des objets publié avec des vecteurs de test, vérifiés par deux implémentations.

Tests d'abus exigés dès le premier lot : clé de séquestre remplacée par le serveur, fiche échangée ou
rejouée, invitation utilisée deux fois, deux personnes au même nom, appareil révoqué, conflit de
synchronisation, récupération sans les deux approbateurs.
