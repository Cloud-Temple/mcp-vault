# Coffres personnels et application de bureau

Chaque personne a son coffre de mots de passe, ouvert par une application pour macOS, Windows et Linux.
Le serveur stocke et synchronise des contenus **qu'il ne peut pas lire**.

- Conception et limites : [COFFRES_PERSONNELS.md](../DESIGN/mcp-vault/COFFRES_PERSONNELS.md)
- Application et cérémonie de la clé de récupération : [client/README.md](../client/README.md)

> [!WARNING]
> **La cryptographie n'a été relue par aucun cryptologue.** À faire avant d'y mettre de vrais secrets, comme
> l'information des personnes : l'organisation peut récupérer leur coffre.

## Deux sortes de coffres

| | Coffre de service | Coffre personnel |
|---|---|---|
| Pour qui | Agents, applications, équipes | Une personne |
| Le serveur peut lire | Oui | **Non** |
| Un administrateur peut lire | Oui | Non, sauf récupération (deux autres administrateurs, puis les porteurs) |
| Un agent peut lire | Selon sa policy | **Jamais** : la personne copie la fiche dans un coffre de service |

Le serveur voit tout de même : qui a un coffre, ses postes, le nombre de fiches, leur taille et leurs dates.

## Mise en service

Prérequis : le profil PostgreSQL ([guide](postgres-metadata.md)) et HTTPS. L'application refuse une adresse en
`http://`, sauf `localhost`.

1. **Sauvegarde d'abord.** PostgreSQL portait des métadonnées ; il porte maintenant les coffres. Perdre la base,
   c'est perdre les coffres. Voir [Sauvegarde](#sauvegarde-et-restauration).
2. Dans `.env` : `PERSONAL_VAULTS_ENABLED=true` et, le temps de l'installation, `METADATA_OPERATOR_MODE=install`.
   Redémarrer, puis créer le schéma avec la clé d'amorçage. Une seule fois ; il ne remplace rien.

   ```bash
   python scripts/mcp_cli.py metadata personal-schema-init
   ```

3. Revenir à `METADATA_OPERATOR_MODE=disabled` et redémarrer.
4. Faire la [cérémonie de la clé de récupération](../client/README.md#cérémonie-de-la-clé-de-récupération). Elle
   donne `cle-publique.json` et une **empreinte**, à noter hors du serveur.
5. Console, page **Personnes** : créer l'organisation avec `cle-publique.json`, ajouter les personnes, les inviter.

Les mêmes gestes en ligne de commande : `person org-create`, `person add`, `person invite`, `person list`.

## Inviter

L'invitation est un lien `mcpvault://rejoindre?…`, valable 24 heures et une seule fois. La personne le **colle**
dans l'application ; le clic n'est pas pris en charge. Le lien qu'elle crée ensuite elle-même, dans les réglages,
pour ajouter un autre poste n'est valable que dix minutes.

Le lien porte l'empreinte de la clé de récupération. Un serveur compromis pourrait en fournir une autre et
lire les futurs coffres : **comparez-la à celle notée pendant la cérémonie avant d'envoyer le lien**, et
transmettez-le par un canal où la personne vous reconnaît. Pour elle, tout repose sur l'origine du lien :
l'application montre l'adresse du serveur et la clé de récupération **d'après ce lien**.

Pour un deuxième poste, la personne crée elle-même l'invitation depuis un poste déjà ouvert.

## Départ, perte d'un poste, oubli

| Situation | Geste | Effet |
|---|---|---|
| Poste perdu ou volé | La personne ou un administrateur le retire | Il ne se synchronise plus. **Sa copie chiffrée reste sur le disque** : changer les mots de passe importants |
| Coffre ouvert par un tiers | Suspendre, recréer une personne, changer les mots de passe chez leurs émetteurs | Retirer le poste ne suffit pas : les clés de la personne ne sont jamais renouvelées |
| Jeton d'un poste volé seul | Retirer le poste | Il ne permet pas de lire. Il permet d'effacer, d'encombrer ou de remplacer les clés déposées sur le serveur : les autres postes l'affichent et gardent leurs copies |
| Départ | `person suspend` ou **Suspendre** | Tous les postes coupés tout de suite, coffre effacé 90 jours plus tard |
| Retour avant 90 jours | **Rétablir**, puis inviter | Le coffre revient ; mot de passe maître et clé de compte toujours nécessaires |
| Litige en cours | **Geler la clôture** | Le coffre suspendu n'est pas effacé |
| Mot de passe maître ou clé de compte oubliés, aucun poste ouvert | Récupération | Personne d'autre ne peut les retrouver |

Si une action répond « copie de sécurité en attente », elle est appliquée mais une restauration ancienne
pourrait l'annuler : vérifier OpenBao. La copie est retentée chaque minute et à l'arrêt du service.

## Récupérer un coffre

1. Un administrateur demande la récupération, avec un motif.
2. **Deux autres** administrateurs l'approuvent. Les trois jetons doivent être nominatifs : le serveur distingue
   des jetons, pas des visages. Un administrateur peut créer des jetons : seule la relecture du journal montre
   qu'une même personne en a utilisé plusieurs.
3. Un administrateur télécharge l'export, chiffré, dans les 24 heures.
4. Les porteurs l'ouvrent sur un poste isolé avec `mcp-vault-sequestre recuperer`. Le résultat **n'est pas une
   preuve** de ce que la personne a écrit : rien n'y authentifie l'auteur des fiches.
5. Le fichier en clair est effacé le jour même.

La personne est prévenue sur ses postes, et chaque étape est au journal.

## Sauvegarde et restauration

- **PostgreSQL** contient les coffres chiffrés (schéma `vault_personal`). MCP Vault ne le sauvegarde pas : prévoir
  la sauvegarde native avec archivage continu des journaux, dans une autre zone. Les outils
  `standalone_pg.py` vérifient le schéma `vault_metadata`, **pas** celui-ci.
- **OpenBao** contient le journal des retraits d'accès, dans le coffre technique des métadonnées. Il suit la
  sauvegarde S3 habituelle, toutes les 60 secondes. C'est un seul exemplaire : si la base **et** OpenBao
  sont restaurés à une date antérieure, les retraits faits entre-temps sont perdus. Si OpenBao **seul** revient un
  peu en arrière, la base lui rend ce qui manque, avec un avertissement dans les journaux du service. S'il revient
  d'avant le tout premier retrait, le journal est réputé perdu (étape 3 ci-dessous).

Après restauration de la base, les coffres personnels restent fermés s'il manque des retraits d'accès (503,
« fermés après une restauration »). Les coffres de service, eux, fonctionnent.

1. Restaurer OpenBao, puis PostgreSQL. Démarrer en `METADATA_OPERATOR_MODE=install` : les coffres personnels
   restent fermés dans ce mode. **Ne pas démarrer autrement avant l'étape 2** : une récupération annulée depuis la
   sauvegarde serait de nouveau exportable.
2. Rouvrir, **même si le service paraît ouvert** : les postes savent ainsi qu'une restauration a eu lieu et
   proposent de renvoyer ce qui manque.

   ```bash
   python scripts/mcp_cli.py metadata personal-reopen
   ```

3. Si le journal est définitivement perdu, il n'y a plus de preuve des retraits. La commande suivante retire
   **tous** les postes ; chaque personne doit être invitée de nouveau.

   ```bash
   python scripts/mcp_cli.py metadata personal-reopen-without-proof
   ```

4. Revenir à `METADATA_OPERATOR_MODE=disabled`.
5. Prévenir les personnes :
   - un poste ajouté depuis la sauvegarde n'est plus reconnu. Avant de l'oublier pour le relier, recopier les fiches
     qui ne sont que là : **l'oubli les efface** ;
   - les demandes de récupération ouvertes sont annulées et à refaire ;
   - si le journal a été rejoué (étape 2), une fiche effacée depuis la sauvegarde ne revient pas ; après
     l'étape 3, elle peut revenir. Un changement de clé est refait par le premier poste
     synchronisé ;
   - une récupération téléchargée depuis la sauvegarde ne leur est plus signalée, et sa trace d'audit est perdue avec
     le reste de la base. Une copie externe de l'audit en garde la date et l'auteur, **pas le coffre visé** :
     noter chaque récupération dans le registre de l'entreprise.

Faire l'exercice depuis un environnement vide avant la mise en service, puis deux fois par an.

## Durées

| Donnée | Durée |
|---|---|
| Fiche en corbeille | 30 jours, puis contenu effacé ; gardée tant qu'un conflit n'est pas tranché |
| Marqueur d'une fiche effacée | 180 jours |
| Coffre d'une personne suspendue | 90 jours, sauf gel |
| Sauvegardes de la base | Votre politique : une fiche effacée y reste jusqu'à leur expiration |

## Pare-feu et capacité

- Les adresses exactes de `/personal/api/v1/` ne passent pas par les règles OWASP : leurs corps sont chiffrés et
  seraient refusés au hasard. Toute autre écriture de ces adresses reste inspectée.
- Corps : 1 Mio, 8 Mio pour un changement de clés. Limites de débit communes au reste du service.
- Par personne : 20 postes, 20 demandes d'ajout de poste par jour, 20 000 fiches, 60 000 versions (conflits
  compris), 64 Mio (104 avec la réserve de la corbeille). Un coffre plein peut toujours être allégé.
- Le nombre d'écritures d'un poste n'est borné que par le débit du pare-feu. Un poste enrôlé et malveillant peut
  faire grossir la base : surveiller sa taille, suspendre la personne.
- `PERSONAL_SQL_CONCURRENCY` (8 par défaut) : connexions PostgreSQL ajoutées à celles des métadonnées. À compter
  dans `max_connections`. Aucun essai de charge n'a été fait avec un grand nombre de personnes.

## Ce qui n'existe pas encore

Connexion par SSO, remplissage dans le navigateur, partage entre personnes, application mobile, lien avec les
agents du poste.
