# EndoriumFort — Ressources « partage de fichiers »

**Écrit pour** : l'administrateur qui déploie et exploite le bastion, et qui veut offrir à ses utilisateurs un drive web sécurisé.
**Édition** : Community (CE) et Enterprise (EE) — aucune licence requise.

---

## 1. Principe

Une ressource de type **`fileshare`** ouvre, dans un onglet dédié, un **drive web** (dossiers, téléversement, téléchargement, partage). Chaque utilisateur y dispose de son espace personnel ; il peut partager un dossier ou un fichier avec d'autres comptes du bastion, en lecture seule ou en lecture/écriture, avec une expiration optionnelle.

Les fichiers ne sont **jamais** stockés ni servis par le bastion : ils vivent dans un **service séparé** (`fileshare/`, image `endoriumfort-files`), dans son propre conteneur et son propre volume.

```
Navigateur ──/api/──►  bastion (C++)        décide QUI peut ouvrir le drive
    │                    │  ticket signé (HMAC, 60 s, usage unique)
    │                    ▼
    └──/files/──► endoriumfort-files (Go) stocke et sert les fichiers
                  volume ef-files, réseau interne, non-root, FS en lecture seule
```

## 2. Segmentation

| Mesure                                                       | Effet                                                                                                                                                  |
| ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Conteneur et image distincts                                 | Un bug ou une compromission du service de fichiers n'expose ni la base du bastion, ni le coffre, ni les sessions SSH.                                  |
| Aucun accès à la base du bastion                             | Le seul lien entre les deux est la clé `ENDORIUMFORT_FILESHARE_SECRET`, qui sert uniquement à signer les tickets.                                      |
| Réseau `files` en `internal: true`                           | Le service n'a aucun accès sortant ; seul le nginx du bastion le joint.                                                                                |
| `read_only`, `cap_drop: ALL`, `no-new-privileges`, uid 65532 | Le service ne peut écrire que dans `/data`.                                                                                                            |
| Accès disque via `os.Root`                                   | Toute tentative de sortie (`..`, chemin absolu, lien symbolique) est refusée par le noyau du runtime Go, pas seulement par une vérification de chaîne. |
| Téléchargements en `attachment` + CSP `sandbox`              | Un fichier HTML ou SVG déposé ne peut jamais s'exécuter dans l'origine du bastion.                                                                     |
| Les octets ne traversent pas le backend C++                  | nginx route `/files/` directement vers le service.                                                                                                     |

## 3. Contrôle d'accès

1. **Ouvrir le drive** passe par le chemin habituel `POST /api/sessions` : affectation de la ressource, politiques d'accès, justification, double validation, exigence MFA, plage horaire, durée maximale. Une session apparaît dans la liste des sessions et peut être terminée par un administrateur.
2. Le propriétaire de la session (lui seul, administrateurs compris) obtient un **ticket** via `POST /api/sessions/<id>/fileshare-ticket`. Valide 60 s, utilisable une seule fois, lié à la ressource.
3. Le service de fichiers échange ce ticket contre un cookie `HttpOnly`, `SameSite=Strict`, limité au chemin `/files/api/r/<id>/`, valable **15 min** (`EF_FS_SESSION_TTL_SECONDS`). L'interface le renouvelle en redemandant un ticket au bastion.
4. **Terminer la session** sur le bastion bloque le renouvellement : le drive se ferme au plus tard à l'expiration du cookie. Retirer l'affectation de la ressource a le même effet.
5. Toute requête qui modifie quelque chose exige l'en-tête `X-EF-Files: 1` (protection CSRF).

**Partage** : la liste des personnes proposées vient de `GET /api/resources/<id>/fileshare/directory` — uniquement les comptes autorisés sur la même ressource. Un destinataire doit pouvoir ouvrir la ressource pour voir le partage. On ne peut partager que ses propres éléments (pas de re-partage). Un fichier seul est toujours partagé en lecture seule. Renommer un dossier partagé conserve le partage ; le supprimer supprime le partage.

## 4. Journalisation

- **Bastion** : `fileshare.open` (premier ticket d'une session), plus les événements habituels d'ouverture et de fin de session et les décisions de politique.
- **Service de fichiers** : chaque action (`session.open`, `list`, `download`, `upload`, `mkdir`, `rename`, `delete`, `share.create`, `share.revoke`, `audit.query`), réussie ou refusée, est écrite dans `/data/audit.jsonl` et sur la sortie standard (logs du conteneur, collecte SIEM). Chaque ligne contient le SHA-256 de la précédente (`prev`) : supprimer ou modifier une ligne casse la chaîne.

### Traçabilité par fichier

Chaque ligne du journal du service porte aussi l'emplacement réel de l'élément : `owner` (propriétaire du drive, vide pour un lecteur commun), `file` et, pour un renommage, `fileTarget` (chemin dans ce drive). Un accès au travers d'un partage est donc rattaché au chemin du propriétaire, même après la fin du partage.

**Journal > Fichiers** (permission `audit.read`, Community) : choisir le lecteur, un chemin (vide = tout le lecteur), éventuellement un propriétaire et une période. La recherche (`GET /api/resources/<id>/fileshare/audit?path=&owner=&from=&to=`) envoie au service un ordre d'audit signé, à usage unique (`POST /internal/spaces/<id>/audit`, comme l'ordre de purge) ; le service répond avec :

- les opérations sur l'élément (`scope: item`), sur ce qu'il contient s'il s'agit d'un dossier (`inside`) et sur les dossiers qui le contiennent (`parent` : dossier téléchargé en zip, déplacé, supprimé ou partagé ; les simples listages exclus) ;
- la vérification de toute la chaîne du journal (`chainIntact`, `brokenAt`) et l'empreinte de sa dernière ligne (`head`).

Au plus 2 000 opérations, les plus récentes d'abord. La recherche est elle-même journalisée des deux côtés (`fileshare.trace` sur le bastion, `audit.query` sur le service, sans être comptée comme un accès au fichier).

**Pack de preuve (Enterprise)** : `GET /api/evidence-packs/fileshare/<id>` avec les mêmes paramètres produit le même historique sous forme de document signé (empreinte SHA-256 + signature HMAC du serveur, comme le pack de session), avec le résultat de la vérification de chaîne et les sessions bastion sous lesquelles les opérations ont eu lieu. L'export est journalisé avec son empreinte (`evidence.fileshare.export`).

## 5. Déploiement

### Docker Compose

Les deux fichiers compose déclarent déjà le service `endoriumfort-files`, le volume `ef-files` et le réseau `files`. Il suffit de définir la clé partagée :

```bash
# .env / .env.prod
ENDORIUMFORT_FILESHARE_SECRET=$(openssl rand -hex 32)
```

Sans clé, le service démarre mais répond `503` ; le reste du bastion n'est pas affecté.

### Variables

| Variable                                     | Côté            | Défaut            | Rôle                                                                                                                             |
| -------------------------------------------- | --------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `ENDORIUMFORT_FILESHARE_SECRET` (ou `_FILE`) | les deux        | —                 | Clé de signature des tickets, ≥ 32 caractères.                                                                                   |
| `ENDORIUMFORT_FILESHARE_UPSTREAM`            | bastion (nginx) | —                 | URL du service, ex. `http://endoriumfort-files:8090`. Vide → `/files/` répond 503.                                               |
| `ENDORIUMFORT_FILESHARE_MAX_BODY`            | bastion (nginx) | `2g`              | Taille maximale d'une requête vers `/files/`.                                                                                    |
| `EF_FS_QUOTA_MB`                             | service         | `10240`           | Quota par drive utilisateur (0 = illimité). Les écritures d'un invité en lecture/écriture comptent sur le quota du propriétaire. |
| `EF_FS_MAX_UPLOAD_MB`                        | service         | `2048`            | Taille maximale d'un fichier.                                                                                                    |
| `EF_FS_SESSION_TTL_SECONDS`                  | service         | `900`             | Durée du cookie entre deux renouvellements.                                                                                      |
| `EF_FS_MAX_ZIP_ENTRIES`                      | service         | `20000`           | Nombre maximal d'entrées d'un dossier téléchargé en `.zip`.                                                                      |
| `EF_FS_LISTEN` / `EF_FS_DATA_DIR`            | service         | `:8090` / `/data` | Écoute et stockage.                                                                                                              |
| `EF_FS_COOKIE_SECURE`                        | service         | `auto`            | `auto` suit `X-Forwarded-Proto`.                                                                                                 |
| `EF_FS_SMB_ALLOWED_HOSTS`                    | service         | —                 | Serveurs de fichiers joignables par le backend SMB : noms, adresses IP ou plages CIDR, séparés par des virgules ; `*` = tous. Vide → SMB désactivé (voir §9). |
| `EF_FS_VIEW_MAX_MB`                          | service         | `50`              | Taille maximale d'un document ouvert dans l'aperçu sécurisé (§13).                                                               |
| `EF_FS_OFFICE_CONVERTER`                     | service         | —                 | Binaire LibreOffice (`soffice`) qui convertit les documents Office en PDF pour l'aperçu sécurisé. Vide → Office refusé (§13).     |

### Kubernetes (Helm)

Le chart déploie le service dans un **Deployment séparé** (`<release>-endoriumfort-files`), activé par défaut (`fileshare.enabled`) : pod et PVC propres, non-root, système de fichiers en lecture seule, aucune capacité, pas de jeton de compte de service, et une **NetworkPolicy** qui n'admet que le pod du bastion et n'autorise **aucune sortie**. La clé est générée à la première installation et conservée (`<release>-endoriumfort-files-key`), ou fournie par `fileshare.secret` / `fileshare.existingSecret`. nginx joint le service par son nom complet (`clusterDomain`).

### Paquet Debian

`endoriumfort-server` installe `/opt/endoriumfort/bin/endoriumfort-files` et l'unité `endoriumfort-files.service` :

- utilisateur système dédié `endoriumfort-files`, distinct de celui du backend : les drives (`/var/lib/endoriumfort-files`, 0700) sont illisibles par le bastion ;
- clé `/etc/endoriumfort/fileshare.key` générée à l'installation, `0640 root:endoriumfort-fskey` (groupe ne contenant que les deux services) ;
- écoute sur `127.0.0.1:8090` uniquement, `IPAddressDeny=any` (aucune sortie réseau), aucune capacité, filtre seccomp `@system-service`, `ProtectSystem=strict` (score `systemd-analyze security` : 1.2) ;
- réglages dans `/etc/endoriumfort/fileshare.env` (`EF_FS_QUOTA_MB`, `EF_FS_MAX_UPLOAD_MB`…).

### Développement

`mise run dev` (pitchfork) compile et lance le service (données et clé dans `.fileshare-dev/`). Le serveur Vite relaie `/files` vers `EF_FILES_TARGET` (`http://localhost:8090` par défaut).

## 6. Créer une ressource

Administration → Ressources → nouvelle ressource → protocole **Partage de fichiers**. L'adresse est remplacée par un simple libellé et il n'y a pas de port. Affectez ensuite la ressource aux utilisateurs ou groupes concernés, comme pour toute autre ressource ; les règles d'accès (justification, approbation, niveau de risque) s'appliquent normalement.

## 7. Suppression d'une ressource

Supprimer une ressource `fileshare` supprime aussi son espace : le bastion envoie au service un **ordre de purge** signé avec la même clé (type `purge`, valable 60 s, usage unique) sur `POST /internal/spaces/<id>/purge`. Cette route n'est pas sous `/files/` : le reverse proxy ne l'expose jamais aux navigateurs. Les sessions de drive ouvertes sur l'espace sont coupées, les fichiers et partages supprimés. Le résultat est journalisé des deux côtés (`fileshare.purge` sur le bastion, `space.purge` dans le service), avec trois tentatives en arrière-plan.

Si le service était injoignable, l'événement `fileshare.purge` porte `outcome: failed` et la commande à lancer. Les espaces restants se gèrent en ligne de commande :

```bash
docker exec endoriumfort-files /endoriumfort-files spaces      # id, utilisateurs, octets
docker exec endoriumfort-files /endoriumfort-files purge 12    # supprime l'espace 12
# paquet Debian :
sudo -u endoriumfort-files EF_FS_DATA_DIR=/var/lib/endoriumfort-files /opt/endoriumfort/bin/endoriumfort-files spaces
```

## 8. Backends de stockage

Le service lit et écrit le contenu des drives à travers une interface `Backend` (`fileshare/backend.go`). Deux implémentations : le volume local du service (`local`, un drive par utilisateur) et un serveur de fichiers existant (`smb`, §9).

- Le bastion nomme le backend de la ressource dans le ticket (champ `be`, vide = `local`) et y joint ses réglages scellés (champ `bec`, §9). Un nom inconnu du service refuse l'ouverture du drive (`session.open` refusé dans l'audit) : il n'y a jamais de repli silencieux vers un autre stockage.
- Quel que soit le backend, les partages (`shares.json`) et le journal (`audit.jsonl`) restent sur le volume du service, et chaque action est journalisée de la même façon.
- Une implémentation doit refuser seule toute sortie de sa racine (`..`, chemin absolu, lien symbolique) et ne jamais suivre de lien symbolique, sans compter sur les vérifications de l'appelant.
- `purge` ne supprime que les données du volume du service, jamais celles d'un serveur de fichiers.

## 9. Publier un serveur de fichiers existant (SMB)

Une ressource `fileshare` dont la cible est `smb://serveur[:port]/partage[/dossier]` publie ce dossier d'un serveur existant (Windows Server, Synology, Samba…) comme **lecteur commun** : tous les utilisateurs affectés à la ressource voient les mêmes dossiers.

**Création.** Dans *Ressources*, protocole « partage de fichiers », cible `smb://nas.cabinet.local/Compta/Clients`, puis le **compte du serveur de fichiers** (`DOMAINE\utilisateur` ou `utilisateur@domaine`) et son mot de passe, conservés chiffrés dans le coffre comme tout identifiant de ressource. Le bastion refuse une cible mal formée (identifiants dans l'URL, `..`, `\`, `:`) et applique à l'hôte le même filtre SSRF qu'aux autres cibles (boucle locale, link-local et métadonnées cloud refusés).

**Déploiement.** Le réseau `files` reste sans accès sortant. Pour joindre les serveurs, ajoutez la surcharge fournie et listez-les :

```bash
# .env
EF_FS_SMB_ALLOWED_HOSTS=nas.cabinet.local,10.20.0.0/24
docker compose -f docker-compose.yml -f docker-compose.smb.yml up -d
```

Le service ne se connecte qu'aux hôtes listés : un nom autorisé est joint tel quel ; sinon le nom est résolu par le service et seule une adresse autorisée est jointe. Sans `EF_FS_SMB_ALLOWED_HOSTS`, toute ressource SMB est refusée à l'ouverture.

**Identifiants.** Le ticket transite par le navigateur et n'est que signé : les réglages du serveur (hôte, partage, dossier, compte, mot de passe) y sont **chiffrés** en AES-256-GCM sous une clé dérivée de `ENDORIUMFORT_FILESHARE_SECRET` (HMAC-SHA256), avec la ressource et le backend en données associées : un blob ne peut pas être rejoué sur une autre ressource. Le service ne les garde qu'en mémoire, le temps de la session de drive, et n'en écrit rien sur disque.

**Fonctionnement.**

- SMB 2 et 3 uniquement (jamais SMB 1), client Go sans montage noyau : le conteneur reste sans privilège.
- Une connexion par session de drive, ouverte à l'ouverture du drive (un mot de passe faux ou un serveur injoignable est signalé tout de suite, `502` et `session.open` en erreur dans l'audit) et fermée avec la session.
- Aucun quota ni partage entre utilisateurs sur un lecteur commun : c'est le serveur qui applique ses droits et ses quotas. L'interface affiche « Lecteur commun » et masque ces fonctions.
- Confinement : le service refuse `..`, `\`, `:` (flux NTFS) et ne traverse jamais un point d'analyse (lien symbolique, jonction) : chaque dossier parent est vérifié, un lien n'est jamais ouvert, et la suppression d'une arborescence supprime un lien sans le suivre. Le serveur cantonne la session à son partage.
- Chaque action reste journalisée dans l'audit chaîné du service, comme pour un drive local.

**Test.** `fileshare/smb_test.go` contient un test contre un vrai serveur, activé par `EF_FS_SMB_TEST=hôte:port/partage/dossier`, `EF_FS_SMB_TEST_USER` et `EF_FS_SMB_TEST_PASSWORD`.

## 10. Accès WebDAV (Enterprise)

Un drive peut être monté comme un lecteur natif (lettre de lecteur, volume) par un client WebDAV ; l'agent s'en sert pour le montage automatique. L'interface web reste en Community ; le WebDAV est Enterprise.

**Ouverture.** Le propriétaire d'une session de drive active demande un ticket WebDAV au bastion : `POST /api/fileshare-dav/sessions/<id>/ticket` (mêmes règles que le ticket web, sous un préfixe soumis à licence, fonctionnalité `fileshare.dav`). Ce ticket porte `"dav": true` ; seul le bastion Enterprise le signe. Il s'échange ensuite auprès du service contre un **jeton**, sans cookie :

```http
POST /files/api/r/<id>/session
X-EF-Files: 1
{"ticket": "...", "mode": "token"}
→ {"token": "...", "davPath": "/files/dav/r/<id>/", "expiresAt": "..."}
```

Le client renouvelle avant expiration avec un nouveau ticket, en joignant l'ancien jeton (`Authorization: Bearer <ancien>`) pour qu'il soit remplacé.

**Requêtes.** Toutes les méthodes WebDAV sous `/files/dav/r/<id>/`, avec `Authorization: Bearer <jeton>`. Le jeton n'est jamais accepté par l'API à cookie, ni le cookie par le WebDAV : un navigateur ne peut pas être amené à faire des requêtes WebDAV à son insu, et un client WebDAV ne peut pas piloter l'interface web. Un ticket sans `"dav": true` ne peut pas ouvrir de session WebDAV.

**Comportement.**

- L'arborescence est le drive de l'utilisateur, ou le lecteur commun d'un serveur de fichiers (§9). Même confinement, même quota et même taille maximale que l'interface web.
- Un envoi est écrit à côté puis substitué à la fermeture : un envoi coupé (moins d'octets que le `Content-Length` annoncé) laisse le fichier précédent intact.
- Verrous WebDAV en mémoire (édition Office simultanée), un jeu par drive : par utilisateur pour un drive personnel, partagé par tous pour un lecteur commun.
- Audit : téléchargements, envois, dossiers, renommages, copies et suppressions sont journalisés (`detail: webdav`) ; les listages (`PROPFIND`) ne le sont pas, trop fréquents.
- Terminer la session sur le bastion empêche tout nouveau ticket : l'accès s'arrête au plus tard à l'expiration du jeton (`EF_FS_SESSION_TTL_SECONDS`, 15 min par défaut).

## 11. Versions et corbeille (Enterprise)

Avant qu'un fichier soit écrasé ou supprimé, depuis l'interface web comme en WebDAV, le service en garde une copie sur **son propre volume** :

```
<data>/versions/<backend>/<ressource>/<drive>/<entrée>/
```

`<drive>` est le drive de l'utilisateur, ou `common` pour un lecteur commun (serveur de fichiers) : sur un lecteur commun, tous ses utilisateurs voient et restaurent les mêmes versions. Les utilisateurs n'ont jamais accès à cette arborescence, ni par l'interface ni par WebDAV ; un poste qui accède directement au NAS en SMB ne peut pas la modifier. C'est ce qui permet de revenir en arrière après un chiffrement de masse.

**Activation.** Le bastion Enterprise ajoute au ticket la durée de conservation (`"ver"`, en jours) quand la fonctionnalité `fileshare.versions` est sous licence (`pro/fileshare_versions.cc`, point d'extension `fileshare_ticket_claims`). Sans elle (Community, ou EE sans cette licence), rien n'est conservé. Durée : `ENDORIUMFORT_FILESHARE_VERSION_DAYS` côté bastion, de 1 à 3650 jours (30 par défaut). Les versions expirées sont supprimées toutes les dix minutes (`versions.expire` dans l'audit).

**Garantie.** Si la version ne peut pas être conservée (volume plein, erreur d'écriture), l'écrasement ou la suppression est **refusé** (`503`) : rien n'est modifié. La suppression d'un dossier conserve chacun de ses fichiers ; au-delà de 20 000 fichiers elle est refusée (`413`, à supprimer en plusieurs fois).

**Interface et API** (session du drive) :

| Action | API | Interface |
|---|---|---|
| Versions d'un fichier | `GET /files/api/r/<id>/versions?root=&path=` | bouton « Versions » d'un fichier |
| Restaurer une version | `POST …/versions/restore` `{root, path, id}` | « Restaurer » ; le contenu actuel devient lui-même une version |
| Corbeille d'un dossier | `GET …/trash?root=&path=` | bouton « Corbeille » : fichiers supprimés de ce dossier et de ses sous-dossiers, qui n'existent plus |
| Restaurer un dossier à une date | `POST …/restore-folder` `{root, path, at}` | « Restaurer le dossier… » : chaque fichier versionné reprend son contenu à cet instant, fichiers supprimés compris ; les fichiers créés depuis restent tels quels |

Les restaurations sont journalisées (`version.restore`, `folder.restore`). Les versions ne comptent pas dans le quota des utilisateurs : prévoyez la place sur le volume du service.

## 12. Détection de ransomware (Enterprise)

Active sur les lecteurs qui conservent des versions (§11). Chaque écriture d'un utilisateur sur un lecteur est évaluée sur une fenêtre glissante :

- **suspecte** : un écrasement qui transforme un contenu ordinaire en contenu quasi aléatoire (entropie > 7,2 bits/octet là où elle était < 6,5 : ce que produit un chiffrement ; les archives et images, déjà denses, ne comptent pas), un nom portant une extension connue de ransomware (`.locked`, `.wncry`, `.lockbit`…), une note de rançon (`HOW_TO_DECRYPT.txt`, `_readme.txt`…) ;
- **destructrice** : tout écrasement, renommage ou suppression.

Au-delà du seuil, `ransomware.suspected` est journalisé (audit du service, donc SIEM) et, en mode `block`, le lecteur passe **en lecture seule pour cet utilisateur** : les autres utilisateurs d'un lecteur commun continuent de travailler. Le blocage survit à un redémarrage (`<data>/lockdowns.json`). La restauration reste permise : le lecteur affiche un bandeau qui propose de tout remettre à l'instant précédant le premier signal (`/me` → `lockdown.since`).

| Variable | Défaut | Rôle |
|---|---|---|
| `EF_FS_RANSOMWARE_MODE` | `block` | `block`, `alert` (journalise seulement, pour la mise en service) ou `off` |
| `EF_FS_RANSOMWARE_WINDOW_SECONDS` | `60` | Fenêtre glissante |
| `EF_FS_RANSOMWARE_SUSPICIOUS` | `20` | Événements suspects qui déclenchent |
| `EF_FS_RANSOMWARE_DESTRUCTIVE` | `300` | Événements destructeurs qui déclenchent (suppressions en masse) |
| `EF_FS_RANSOMWARE_LOCK_HOURS` | `24` | Durée du blocage |

Lever un blocage avant son terme :

```bash
docker exec endoriumfort-files /endoriumfort-files unlock <ressource> [utilisateur]
```

## 13. Aperçu sécurisé (Enterprise)

Un document s'ouvre dans le **navigateur isolé** du bastion au lieu d'être téléchargé : Chromium tourne sur le serveur et seule l'image de la page arrive sur le poste. Aucun octet du fichier original n'atteint le navigateur de l'utilisateur.

- **Partage « Aperçu seulement »** (mode `view`, fichier ou dossier) : l'invité voit la liste et ouvre les fichiers dans l'aperçu ; le téléchargement (fichier ou zip) répond 403, l'écriture aussi. Tout fichier lisible peut aussi être ouvert en aperçu sécurisé depuis son propre drive.
- **Filigrane** : identifiant de l'utilisateur, nom du lecteur et heure (UTC, mise à jour toutes les 30 s) en diagonale sur toute la page, plus un bandeau ; il fait partie des pixels, il ne peut pas être retiré côté poste.
- **Pas de téléchargement, d'impression ni de copie** : le navigateur isolé refuse les téléchargements, n'accepte que les requêtes vers cette visionneuse (et le lecteur PDF intégré de Chromium), ignore collage, saisie et raccourcis Ctrl/Alt/Méta. Fermer l'aperçu ne termine pas la session du drive.
- **Formats** : PDF et images affichés par le navigateur, texte (`.txt`, `.csv`, `.md`, `.json`, `.xml`, `.log`) affiché tel quel ; Office (`.docx`, `.xlsx`, `.pptx`, OpenDocument, anciens formats) converti en PDF par LibreOffice si `EF_FS_OFFICE_CONVERTER` est défini (image du service à compléter avec LibreOffice), refusé sinon.
- **Parcours** : `POST /api/fileshare-view/sessions/<id>/open {root, path}` (préfixe soumis à licence, fonctionnalité `fileshare.view`) vérifie la session du drive, signe un ordre `view` à usage unique ; le service vérifie l'accès exactement comme pour un téléchargement et ouvre une visionneuse (`/internal/view/<id>/`, 15 min, jamais exposée par le proxy). Le bastion répond par un jeton valable une minute que seul ce même utilisateur peut échanger sur `/api/ws/rbi`.
- **Audit** : `fileshare.view` sur le bastion, `view` dans le journal du service (visible dans Journal > Fichiers), `rbi.open` en mode `document-view`. Révoquer le partage coupe un aperçu déjà ouvert.

Le moteur du navigateur isolé doit être `cdp` (par défaut).

## 14. Limites actuelles

- Le stockage est local au volume du service : sauvegardez-le comme les données du bastion. Pas de chiffrement applicatif au repos (utilisez un volume chiffré).
- SMB : un seul compte de service par ressource. Le mode « un compte par utilisateur », qui conserverait les ACL du serveur par personne, n'est pas encore disponible.
- SMB : la surcharge Compose est fournie ; le chart Helm n'ouvre pas encore de sortie réseau pour le service.
- Ransomware : l'alerte passe par l'audit du service (et le SIEM qui le collecte) ; elle n'apparaît pas encore dans le centre de sécurité du bastion, et le blocage se lève en ligne de commande, pas depuis la console.
- Une seule instance du service : les sessions de drive sont en mémoire (un redémarrage oblige seulement l'interface à redemander un ticket, ce qu'elle fait seule).
