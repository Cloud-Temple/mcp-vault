# MCP Vault — application de bureau

Coffre personnel pour macOS, Windows et Linux, adossé à un serveur MCP Vault 0.40 ou plus récent. Il s'ouvre
aussi sans réseau. Mise en service côté serveur : [docs/coffres-personnels.md](../docs/coffres-personnels.md).

> [!WARNING]
> Cryptographie **non relue par un cryptologue**. Paquets **non signés** : macOS et Windows affichent un
> avertissement, **Linux n'en affiche aucun**. `SHA256SUMS`, joint au paquet, détecte une copie abîmée, **pas une
> substitution** : comparer aux empreintes affichées par l'exécution GitHub qui l'a construit. À réserver aux essais
> tant que ces deux points ne sont pas levés.

## Utiliser

1. Coller le lien d'invitation. **S'assurer qu'il vient bien de son administrateur** : il désigne le serveur et la
   clé de récupération. L'application montre les deux avant de demander un mot de passe maître. Quitter avant la
   fin peut consommer l'invitation : en demander une autre.
2. **Imprimer ou noter la clé de compte.** Elle est demandée avec le mot de passe maître sur tout nouveau poste.
   Sans poste ouvert, perdre l'un des deux impose une [récupération](../docs/coffres-personnels.md#récupérer-un-coffre).
3. Importer ses fiches : 1Password (`.1pux`), Bitwarden (`.json` non chiffré) ou CSV. Le fichier exporté est en
   clair : l'effacer ensuite. Pièces jointes, clés d'accès (passkeys) et types inconnus ne sont pas repris :
   l'application les compte avant l'import, garder l'ancien coffre tant qu'ils servent.

| Présent | Absent |
|---|---|
| Vingt types de fiche : identifiants, cartes, papiers, banque, serveurs, bases, clés d'API, certificats… et codes à usage unique | Touch ID, Windows Hello |
| Recherche, favoris, corbeille, historique des mots de passe | Remplissage dans le navigateur |
| Générateur, mots de passe faibles ou réutilisés | Ouverture d'un lien `mcpvault://` par clic |
| Copie effacée après 30 secondes ou à la fermeture, verrouillage automatique | Icône de barre système, raccourci global |
| Conflits entre postes montrés, jamais tranchés en silence | Partage, lien avec les agents du poste |
| Coffres de service, avec un jeton MCP Vault et ses droits | Mise à jour automatique |

Si une autre application bloque le presse-papiers à la fermeture, la fenêtre reste ouverte et le dit ; la fermer
de nouveau quitte quand même. Le système ne laisse pas ce choix quand il
arrête lui-même l'application (« Quitter » depuis le Dock, fermeture de session) : elle tente d'effacer, sans
pouvoir avertir d'un échec. Un arrêt forcé de l'application ou du poste n'efface rien.

Copier une fiche dans un coffre de service la rend lisible par le serveur et par les agents autorisés.
L'application le rappelle avant la copie.

## Ce que l'application protège, et ce qu'elle ne protège pas

- **Coffre ouvert par quelqu'un d'autre** (poste volé déverrouillé, mot de passe maître et clé de compte connus) :
  retirer le poste et changer le mot de passe maître ne suffisent pas. Les clés de la personne ne sont **jamais
  renouvelées** dans cette version. Créer un nouveau coffre, et changer les mots de passe chez leurs émetteurs.

- Sur le disque, les fiches sont chiffrées, y compris les modifications en attente. Restent lisibles : le nom et
  l'adresse électronique de la personne, son organisation, le nom du poste, l'adresse du serveur, la partie
  publique de la clé de récupération, les réglages, des identifiants, des dates et des compteurs. Jeton du poste et clé de compte sont dans le trousseau du système.
- Un poste compromis pendant que le coffre est ouvert peut tout lire. Aucun gestionnaire de mots de passe ne
  l'empêche.
- Coffre ouvert, les fiches affichées et les textes saisis sont aussi dans la mémoire de l'interface, que
  l'application ne peut pas effacer de façon certaine. Verrouiller retire l'écran ; seul quitter rend la mémoire.
- Au réveil du poste, l'écran d'avant la veille peut rester visible un instant, le temps que le coffre se verrouille.
- Sur macOS, le trousseau protège le jeton et la clé de compte contre les autres applications. Sans signature, le
  système peut redemander l'accès après chaque mise à jour : ne l'accorder qu'après avoir soi-même mis à jour.
- Une modification non enregistrée est perdue au verrouillage et à la fermeture : verrouiller n'attend aucune réponse.
- Toute copie faite dans l'application s'efface après le délai, y compris par le clavier ou le menu. Sous Linux,
  sélectionner un texte le place aussi dans la sélection du système (clic du milieu), que l'application n'efface pas.
  Sur macOS, si le presse-papiers universel est actif, une copie peut passer sur les autres appareils de la personne.
- Retirer un poste attend la fin de la synchronisation en cours. Sur un réseau très lent, un administrateur peut le
  couper sans attendre.
- Un poste retiré garde sa copie chiffrée. Le mot de passe maître et le trousseau de ce poste l'ouvrent encore.
- Après un changement de mot de passe, l'ancien ouvre encore les **autres** postes jusqu'à leur première
  ouverture avec le nouveau. C'est voulu : sinon un serveur hostile pourrait enfermer la personne dehors.

## Cérémonie de la clé de récupération

Elle permet à l'organisation de rouvrir un coffre après un départ ou un oubli. Celui qui réunit assez de parts
peut lire **tous** les coffres de l'organisation.

Avant : un poste isolé du réseau, au disque chiffré, cinq porteurs dont un au moins hors de l'exploitation,
et cinq supports distincts.

1. Créer la clé. Par défaut, 3 parts sur 5 suffisent (`--seuil`, `--porteurs`).

   ```bash
   mcp-vault-sequestre creer ceremonie
   ```

2. Noter l'**empreinte** affichée dans le procès-verbal. Elle servira à vérifier chaque invitation.
3. Remettre à chaque porteur sa part, jamais deux au même endroit.
4. Vérifier avec trois porteurs : ils saisissent la part qu'ils ont **reçue**, rien ne s'affiche.

   ```bash
   mcp-vault-sequestre verifier ceremonie/cle-publique.json
   ```

5. Donner `cle-publique.json`, et lui seul, à l'administrateur. Effacer le dossier et le poste.

Refaire l'étape 4 une fois par an. Si trop de parts sont perdues, la récupération n'est plus possible, et cette
version **ne sait pas changer la clé d'une organisation existante**.

Récupération, sur un poste isolé, avec l'export téléchargé dans la console :

```bash
mcp-vault-sequestre recuperer export.json cle-publique.json sortie.json
```

L'outil refuse un `cle-publique.json` dont le seuil n'est pas celui des parts, et redemande une part mal saisie.

`sortie.json` est **en clair** : n'en garder que le nécessaire, l'effacer le jour même. `export_sha256` y rattache le
résultat à l'export remis.

**Une récupération n'est pas une preuve.** L'export n'est signé par personne : un serveur compromis peut y mettre
de fausses fiches, en retirer ou en rendre d'anciennes. Ne pas s'en servir pour établir ce que la personne a écrit.

## Construire

Rust stable et les [prérequis de Tauri 2](https://v2.tauri.app/start/prerequisites/). Depuis `client/` :

| | |
|---|---|
| `core/` | Chiffrement, copie locale, synchronisation, import. Aucune interface |
| `desk/` | Toute la logique de l'application, sans fenêtre : c'est elle qui est essayée |
| `app/` | Fenêtre Tauri : une seule commande, transmise à `desk` ; interface HTML sans dépendance |
| `escrow/` | `mcp-vault-sequestre`, sans réseau |

```bash
cargo test
```

```bash
cd app && cargo tauri build
```

Les essais contre un vrai serveur, PostgreSQL et OpenBao demandent Docker, depuis la racine du dépôt :
`tests/bench/personal_client.sh` (moteur et application) et `tests/bench/personal_stack.sh` (pile complète derrière
le pare-feu, de la cérémonie à la récupération).
