# Coffres personnels, client de bureau et PKI multi-domaine

> **Statut** : développé pour la 0.40.0. Ce document garde la conception ; l'exploitation est dans
> [docs/coffres-personnels.md](../../docs/coffres-personnels.md).
> **Non fait** : relecture par un cryptologue, avis du DPO, périmètre de conformité (§9), SSO, signature des paquets.

**Écarts entre cette conception et la 0.40.0**

| Sujet | Conception | 0.40.0 |
|---|---|---|
| Journal des retraits (§5) | Deux exemplaires dans deux zones | **Un seul**, dans OpenBao, sauvegardé sur S3 toutes les 60 s. Une base et un OpenBao restaurés ensemble à une date antérieure perdent les retraits faits depuis, sans que rien ne le signale |
| Réouverture sans preuve (§5) | Deux approbateurs | Une action de l'exploitant ; tous les postes sont retirés |
| Changement de clé du séquestre (§4) | Signé par l'ancienne | Impossible : la clé d'une organisation ne change pas |
| Sauvegarde de la base (§5) | 5 minutes de perte, 4 h de reprise | À la charge de l'exploitation ; rien n'est fourni ni mesuré |
| Liste des mots de passe à changer (§3, §6) | Proposée par le client | Absente ; le client conseille seulement de les changer |
| Client (§7) | Touch ID, Windows Hello | Absents |
| Client (§10) | Autre dépôt | Dans ce dépôt, dossier `client/` |
| SSO (§3) | En option | Absent |
| Poste ajouté pendant les minutes perdues (§6) | Réenregistré en gardant sa copie | À oublier puis relier ; l'application avertit que l'oubli efface la copie |

## 1. Ce qui est construit

Chaque personne a son coffre. Un client pour macOS, Windows et Linux l'ouvre, le tient à jour hors
connexion et fait le lien avec MCP Vault. Le serveur stocke et synchronise, sans détenir de quoi lire.

Il y aura donc **deux sortes de coffres**, à ne pas confondre :

| | Coffre de service (aujourd'hui) | Coffre personnel (nouveau) |
|---|---|---|
| Pour qui | Agents, missions, applications | Une personne |
| Qui peut lire | Le serveur, puis tout jeton autorisé | Les postes de la personne, ou le séquestre |
| Un agent distant peut lire | Oui, selon sa policy | **Non, c'est impossible par construction** |
| Un administrateur peut lire | Oui | Pas par ce seul rôle. S'il est aussi porteur du séquestre, il peut participer à une récupération (§4) |

Conséquence : pour confier un secret personnel à un agent distant, il faut le **copier** dans un coffre de
service. Le client le propose, dit clairement que le serveur pourra lire cette copie, et la trace.

## 2. Contre quoi on protège

| Attaque | Protégé | Comment |
|---|---|---|
| Vol de la base, d'une sauvegarde S3 ou du disque serveur | Oui | Le serveur n'a que du chiffré |
| Administrateur de la plateforme curieux | Oui | Idem |
| Mot de passe maître faible, essayé hors ligne depuis le serveur | Oui | Clé de compte de 128 bits en plus, jamais envoyée |
| Serveur compromis qui remplace une clé publique | Oui, si l'empreinte est vérifiée | Empreinte du séquestre transportée par l'invitation (§4) |
| Serveur compromis qui rend une ancienne version | Détecté | Chaque version chiffrée nomme celles qu'elle remplace (§6). Une version disparue sans y figurer est proposée à la personne ; un changement d'époque est toujours affiché |
| Serveur compromis qui cherche à saturer le poste | Oui | Copie locale, propositions, versions en conflit et textes bornés ; une synchronisation qui dépasse est refusée en entier |
| Demande lente qui aboutit après un verrouillage ou une fermeture | Oui | Chaque commande appartient à une session, revérifiée juste avant tout effet hors du programme (presse-papiers, navigateur, jeton de service, copie vers un coffre de service). Exception voulue : un coffre en cours de création est enregistré, puis laissé verrouillé, car ses clés n'existent nulle part ailleurs |
| Poste compromis, coffre ouvert | **Non** | Aucun gestionnaire de mots de passe ne le peut |
| Clés de la personne connues d'un tiers (coffre ouvert chez lui) | **Non** | Voir « Limite : l'identité n'est jamais renouvelée » (§4) |
| Récupération utilisée comme preuve | **Non** | L'export n'est pas authentifié : un serveur compromis peut fabriquer, retirer ou vieillir une fiche |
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

### Départ d'une personne

| Étape | Effet | Qui décide |
|---|---|---|
| **Suspension** (le jour même) | Jetons de tous ses appareils et invitations révoqués, SSO refusé, plus de synchronisation. Rien n'est effacé, réversible | Administrateur |
| **Récupération** (si besoin) | Procédure du séquestre sur le coffre entier ; les porteurs n'en extraient que les fiches professionnelles nécessaires | Deux approbateurs (§4) |
| **Rotation** | Liste des identifiants professionnels à changer chez leur émetteur, copies en coffre de service comprises. Chacun a un responsable et un état | Responsable de la personne |
| **Clôture** (proposition : 90 jours) | Coffre et clés effacés selon les délais du §6. `principal_id` reste réservé, l'audit est conservé | Automatique, sauf gel motivé |

Fermer le compte n'efface ni la mémoire de la personne, ni un poste gardé hors ligne : seule la rotation
retire réellement l'accès. Les copies en coffre de service ne sont pas supprimées, un agent peut en dépendre.
Le serveur ne connaît pas le contenu : la liste de rotation vient du client avant le départ, ou de la
récupération.

### Rattachement : instance, tenant d'entreprise, tenant Mission

Trois notions, à fixer avant le premier schéma car elles entrent dans les clés de la base :

| Notion | Aujourd'hui | Dans ce projet |
|---|---|---|
| `instance_id` | Une installation de MCP Vault, première colonne de toutes les clés PostgreSQL | Inchangée |
| `tenant_id` | Vient du jeton Mission ; désigne à qui on délègue un périmètre de coffres | Inchangé, sans rapport avec les personnes |
| `org_id` | N'existe pas | **Nouveau** : une entreprise dans une instance, identifiant aléatoire et définitif |

- Une personne, un coffre personnel et une autorité PKI appartiennent à **une** organisation, dès leur
  création et pour toujours. Changer d'organisation, c'est créer une nouvelle personne.
- Clés : `(instance_id, org_id, …)`. Chaque organisation a son propre séquestre.
- `org_id` et `tenant_id` ne sont **jamais** déduits l'un de l'autre. Si un lien devient utile, ce sera une
  table explicite, écrite par un administrateur.
- L'existant (jetons, coffres de service, PKI actuelle) va dans une organisation par défaut, sans changement
  de comportement.

## 4. Clés et séquestre

```
mot de passe maître ─ Argon2id ─┐
clé de compte (128 bits) ───────┴─ HKDF ─► ouvre la clé privée de la personne
clé privée de la personne ──────────────► ouvre la clé du coffre
clé du coffre ──────────────────────────► ouvre la clé de chaque fiche ─► contenu
clé publique du séquestre ─ chiffre aussi la clé du coffre
```

- Chaque version de fiche a sa propre clé. Les données liées au chiffrement comprennent le coffre, la fiche,
  l'identifiant de la version, son parent et le format : le serveur ne peut ni échanger deux fiches ni en rejouer une.
- La clé du coffre et le trousseau chiffré de la personne portent un numéro de format. Les algorithmes sont
  fixés par ce format et par l'étiquette `mcp-vault/personal/1/` de chaque contexte : en changer demande un
  nouveau numéro.
- Le trousseau chiffré porte un **rang**, augmenté à chaque changement de mot de passe et signé par la personne
  avec le reste. Un poste garde toujours le rang le plus haut qu'il a vu, même si le serveur annonce une
  restauration, et le lui rend : un ancien mot de passe ne peut pas redevenir valide. À rang égal, possible
  seulement après une restauration, la signature départage les deux, de la même façon sur tous les postes.
- **Algorithmes à faire valider par un cryptologue** au regard du guide ANSSI. Point de départ : AES-256-GCM,
  Argon2id, HPKE (RFC 9180), Ed25519. Hybridation post-quantique à examiner : un coffre volé aujourd'hui
  peut être conservé des années.

**Limite : l'identité n'est jamais renouvelée.** Les clés X25519 et Ed25519 de la personne sont créées avec le
coffre et pour toujours. Changer de mot de passe les rechiffre, retirer un poste change la clé du **coffre** : qui a
connu les clés de la personne ouvre aussi la nouvelle clé du coffre, s'il obtient le chiffré. Le seul remède est un
nouveau coffre. De plus, la clé des données locales dérive de la clé X25519. Un renouvellement signé par l'ancienne
identité, et des clés d'usages séparés, sont **à soumettre au cryptologue** avec le reste.

**Séquestre.** La clé privée est créée hors ligne, partagée entre plusieurs personnes (proposition : 3 sur
5), et ne touche **jamais** le serveur. Une récupération :

1. demande motivée et deux approbateurs distincts, enregistrés par le serveur ;
2. remise du seul coffre visé, chiffré, avec un événement d'audit ; le **téléchargement** expire en 24 h ;
3. déchiffrement sur un poste isolé, avec les porteurs ;
4. effacement de l'export et de tout ce que le poste a produit, le jour même, avec un procès-verbal signé
   des porteurs. Cet effacement repose sur la procédure : le serveur ne peut pas retirer un fichier remis ;
5. la personne est avertie, et son coffre reçoit de nouvelles clés.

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

### Sauvegarde : à construire, elle n'existe pas

PostgreSQL ne porte aujourd'hui que des métadonnées, et `docs/postgres-metadata.md` précise qu'aucune
sauvegarde globale n'est fournie. Avec ce projet, perdre la base, c'est perdre les coffres.

| | Proposition, à valider avec l'exploitation |
|---|---|
| Contenu | Fiches chiffrées, clés enveloppées, personnes, appareils, marqueurs de suppression, audit, dans une même sauvegarde cohérente |
| Perte admissible | 5 minutes (archivage continu des journaux PostgreSQL) |
| Délai de reprise | 4 heures |
| Conservation | 35 jours |
| Emplacement | Autre zone que la base ; chiffrée ; droits distincts de ceux de l'exploitation courante |

Ordre de restauration, écritures fermées :

1. OpenBao et ses clés, puis PostgreSQL.
2. Rejeu du **journal des retraits** (ci-dessous) : sinon un appareil révoqué redevient valable.
3. Contrôle : comptes, révisions, lecture d'un coffre témoin.
4. Réouverture sous une **nouvelle époque** (§6).

**Journal des retraits.** Les cinq minutes de perte admissible ne valent pas pour lui : aucun retrait confirmé
ne doit être perdu.

- Événements couverts : révocation d'appareil ou d'invitation, suspension, clôture, purge d'une fiche,
  changement de clés.
- Il est stocké hors de la base, en **deux exemplaires dans deux zones**. L'événement est écrit dans les deux
  **avant** d'être confirmé. Si l'un manque, le retrait s'applique tout de suite mais reste « non confirmé ».
- Les événements portent un numéro continu, et chaque exemplaire garde à part le numéro du dernier confirmé.
  Un numéro continu seul ne suffit pas : il ne montre pas que la **fin** du journal manque.
- Après restauration, le journal est réputé complet si un exemplaire va sans trou jusqu'au plus grand dernier
  numéro connu des deux. Sinon, ou si un seul exemplaire est lisible, sa complétude est inconnue et le service
  personnel **reste fermé**. Les coffres de service rouvrent normalement.
- En 0.40.0, une entrée du journal que la base n'a pas ferme le service, même si la tête a disparu ou est en retard.
  À l'inverse, un journal en retard sur la base (OpenBao restauré avec quelques secondes de moins) ne ferme rien : la
  base lui rend les retraits qui manquent. Sans aucune tête alors que la base en a recopié, il est réputé perdu.
  La réouverture rejoue à partir du dernier retrait connu de la base, et refuse si le début manque.
- Si la preuve est définitivement perdue, la réouverture est une décision exceptionnelle, à deux approbateurs :
  chaque compte est revu un par un, tous les appareils sont enregistrés à nouveau, et chaque personne est
  prévenue que des fiches purgées ont pu revenir. C'est alors une perte, annoncée comme telle.

Condition de livraison : une restauration réussie depuis un environnement vide, chronométrée, puis refaite
deux fois par an.

## 6. Synchronisation

- Copie locale chiffrée : le coffre s'ouvre sans réseau.
- Appareil révoqué : plus de synchronisation et nouvelles clés de coffre. Ce qu'il avait déjà lu doit être
  considéré comme connu : le client propose la liste des mots de passe à changer.

### Contrat d'écriture

Chaque écriture porte `mutation_id` (UUID créé par le client, gardé jusqu'à l'accusé), `item_id`,
`parent_revision` et le contenu chiffré. Le serveur décide dans une seule transaction :

| Cas | Réponse du serveur |
|---|---|
| `parent_revision` est la révision courante | Nouvelle révision |
| `mutation_id` déjà appliqué, même contenu | Résultat d'origine, rien n'est réécrit. **C'est le cas « écriture réussie, réponse perdue »** |
| `mutation_id` déjà vu, contenu différent | Refus : erreur du client |
| `parent_revision` dépassée | Version gardée comme **branche** de la fiche, avec son parent et son appareil |
| `parent_revision` inconnue (perdue par une restauration) | Même traitement : branche, jamais un remplacement |
| Fiche purgée | Refus. Le client propose de la recréer comme **nouvelle** fiche, après confirmation |

Une révision se désigne par le couple (époque, numéro) : la révision 9 d'avant une restauration n'est jamais
confondue avec la 9 d'après.

- La fiche garde sa révision courante ; les branches s'y ajoutent, 10 au plus. Au-delà, l'écriture est
  refusée et reste sur le poste, signalée.
- La personne choisit ou fusionne. La résolution est une écriture ordinaire, qui nomme la révision courante
  **et** les branches qu'elle remplace. Si l'une a changé entre-temps, elle est refusée et rejouée.
- Une fiche garde ses 20 derniers mots de passe : au-delà, une modification ordinaire efface le plus ancien.
- Les mots de passe des versions écartées vont dans l'historique de la fiche. S'ils n'y tiennent pas (20 au plus,
  188 Kio par fiche), aucun de ceux qu'une seule des versions connaît n'est perdu : la version écartée est proposée dans « À vérifier ». Une modification que le serveur refuse, par
  exemple au-delà de 10 branches, n'empêche pas de choisir : elle est proposée de la même façon.
- Un coffre neuf suit la même règle : ses clés sont enregistrées sur le poste **avant** d'être déposées. Si la
  réponse du serveur se perd et que l'application se ferme, le dépôt reprend à la synchronisation suivante. Si un
  autre poste a créé le coffre entre-temps, rien n'est remplacé et la personne en est avertie.
- Modification contre suppression, fiche encore en corbeille : la modification gagne et la fiche revient,
  signalée comme conflit. Après la purge, elle ne revient que par une confirmation.
- Une fiche en corbeille dont une branche porte une modification non tranchée n'est jamais purgée.
- Un coffre porte 60 000 versions au plus, branches comprises : le changement de clé doit toutes les couvrir en
  une requête de 8 Mio. Ce plafond n'arrête jamais une écriture qui remplace une version.
- Un coffre porte 64 Mio au plus. Plein, il accepte toujours une écriture qui n'alourdit pas la fiche. Mettre à
  la corbeille ou en sortir l'alourdit, de 2 Kio au plus quel que soit le nombre d'allers-retours : 40 Mio sont
  réservés à ces seuls gestes, assez pour 20 000 fiches. Une modification faite hors ligne et envoyée du même
  coup y puise aussi.
- Une version refusée ne retient pas celle qui l'a déjà remplacée. Si la suivante ne la remplace pas, elle est
  proposée dans « À vérifier ».
- Les `mutation_id` appliqués sont conservés 180 jours, comme les marqueurs de suppression.

La révision est attribuée par le serveur, alors que le §4 la lie au chiffrement. Le client chiffre donc avec
`parent_revision` et `mutation_id`, connus avant l'envoi. **À inclure dans la relecture du cryptologue.**

Les numéros viennent du serveur : ils ordonnent les écritures, ils ne prouvent rien contre lui. Chaque version
porte donc, dans son contenu chiffré, les identifiants des 32 dernières versions qu'elle remplace (`replaces`),
branches tranchées comprises. Un poste n'abandonne une version qu'il connaît que si une version lisible la nomme.
Un serveur compromis peut toujours **cacher** une nouveauté à un poste ; il ne peut pas lui faire oublier ce
qu'il a déjà.

La corbeille suit la même règle. Un poste n'oublie une fiche purgée que si ses 30 jours sont écoulés d'après la
date chiffrée avec elle, à un jour près pour l'écart des horloges. Purgée plus tôt, elle est proposée dans
« À vérifier ». Ce délai ne vaut que pour une version relue du serveur et sans conflit : une modification encore
dans la file d'envoi, ou une version d'un conflit non tranché, est toujours proposée.

### Suppression : trois supports, trois délais

| Support | Délai |
|---|---|
| Base active | 30 jours en corbeille, puis contenu et clés effacés ; reste un marqueur (identifiant, révision, date) |
| Sauvegardes | Disparition à leur expiration : 35 jours de plus, soit **65 jours au total** |
| Postes | À la synchronisation suivante. **Aucune garantie** pour un poste qui ne revient jamais |

- Les marqueurs sont conservés 180 jours. Un poste absent plus longtemps ne peut plus synchroniser par
  différences : il recharge tout, et ses fiches modifiées hors ligne deviennent des propositions à confirmer.
  Une fiche **purgée** ne revient donc pas sans l'accord de la personne, sauf perte du journal des retraits (§5).
- Le serveur annonce une **époque**, changée à chaque restauration. Si elle change, le client compare tout au
  lieu de signaler une attaque, et propose de renvoyer ce qui manque. C'est une chance de récupération, **pas
  une garantie** : ce qu'aucun poste n'a gardé est perdu, dans la limite des cinq minutes admises.
- Un appareil enregistré pendant les minutes perdues est inconnu du serveur : il garde sa copie locale, lisible.
  Pour le relier il faut l'oublier, ce qui l'efface : la personne recopie d'abord ce qui n'est que là.
- Toute demande de récupération ouverte est annulée à la réouverture : son annulation a pu être perdue.
- Une base restaurée d'avant la création du coffre reconnaît le poste mais n'a plus ses clés. Si une nouvelle
  époque est annoncée, le poste les dépose de nouveau et compare tout. La réouverture a demandé le changement de la clé : le premier
  poste qui se synchronise le fait, que ce soit lui ou un autre. Sans annonce,
  il s'arrête et prévient la personne.
- Un serveur compromis pourrait abuser de l'époque pour masquer un retour en arrière : son changement est
  toujours affiché, et le client n'oublie jamais de lui-même une version qu'aucune autre ne dit remplacer.

## 7. Client

Tauri 2, cœur en Rust. Les clés et le chiffrement restent dans le cœur Rust ; l'affichage ne reçoit que la
valeur demandée, au moment où elle l'est.

| Version | Contenu |
|---|---|
| 1 | Vingt types de fiche (quotidien, papiers et argent, technique) ; recherche ; générateur ; copie effacée après 30 s ; verrouillage ; Touch ID et Windows Hello ; import 1Password, Bitwarden, CSV ; coffres de service visibles selon les droits |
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
- L'organisation (`org_id`, §3) rattache autorités et personnes. Ce n'est pas le `tenant_id` de Mission.

Ordre : plusieurs domaines d'abord, plusieurs autorités ensuite.

## 9. Conformité : ce qui reste à établir

**Aucune conformité n'est affirmée ici.** La qualification d'un hébergement ne couvre pas d'elle-même un
nouveau service, un logiciel installé sur un poste, ni une procédure de récupération.

| Élément | Question | Responsable proposé |
|---|---|---|
| Service (serveur, PostgreSQL, sauvegardes) | Entre-t-il dans un périmètre SecNumCloud ou HDS existant, ou faut-il l'étendre ? | Conformité Cloud Temple |
| Client et ses mises à jour | Hors du périmètre de l'hébergement ? Qui répond de sa signature et de ses correctifs ? | Produit |
| Postes des utilisateurs | Exigences minimales : chiffrement du disque, verrouillage, version du système | Client |
| Séquestre (porteurs, poste isolé) | Procédure, preuves, contrôle périodique | RSSI |
| Données de santé dans une fiche | Interdites, ou HDS exigé ? Le chiffrement ne dispense pas de la certification | Conformité, DPO |
| Journal d'audit | Durée de conservation, export | RSSI |

Le périmètre et les responsabilités sont à écrire **avant** le développement.

## 10. Décisions

Prises pendant le développement, **à confirmer par le pilote** :

| # | Question | Retenu |
|---|---|---|
| 1 | PostgreSQL exigé ? | Oui |
| 2 | Porteurs du séquestre | 3 sur 5 par défaut, réglable à la cérémonie. Qui : à désigner |
| 3 | Domaines sous une autorité, ou une autorité par domaine ? | Plusieurs domaines sous l'autorité actuelle |
| 4 | L'organisation couvre-t-elle coffres de service et CA SSH ? | Non, les personnes seulement |
| 5 | Extension de navigateur ? | Non, version 3 |
| 6 | Client dans ce dépôt ? | Oui, pour essayer client et serveur ensemble ; séparable plus tard |
| 7 | Fournisseur SSO | Non décidé |
| 8 | Délais | 30 jours en corbeille, 180 jours pour les marqueurs, 90 jours avant clôture |

## 11. Avant la mise en service

1. Décisions de la section 10 confirmées, périmètre de la section 9 établi.
2. Relecture des sections 4 et 6 par un **cryptologue** : aucune relecture faite à ce jour n'a porté sur la
   cryptographie. Information des salariés validée par le DPO.
3. Format des objets publié avec des vecteurs de test, vérifiés par deux implémentations.

Tests d'abus exigés dès le premier lot : clé de séquestre remplacée par le serveur, fiche échangée ou
rejouée, invitation utilisée deux fois, deux personnes au même nom, appareil révoqué, conflit entre deux
postes hors ligne, écriture réussie dont la réponse se perd, résolution concurrente, poste absent plus de
180 jours, modification reçue après la purge, parent inconnu après restauration, appareil révoqué puis
restauration, journal des retraits incomplet, personne suspendue, accès d'une organisation à une autre,
récupération sans les deux approbateurs.
