# EndoriumFort — Accès web direct aux applications

Une ressource web (`http` ou `https`) s'ouvre de deux façons, au choix de l'administrateur, ressource par ressource (**Administration › Ressources › Règles › Mode d'accès web**) :

| | Navigateur isolé (RBI) | Accès direct |
|---|---|---|
| Fluidité | images de la page, latence | native |
| Ce qui arrive sur le poste | des pixels | le contenu de l'application |
| WebSocket, applications modernes | oui (dans le navigateur du bastion) | oui |
| Copie vers le poste | non | oui |
| Téléchargement, envoi, impression | oui (impression en PDF) ; règles de transfert en Enterprise — voir la [compatibilité du navigateur isolé](./rbi-compatibility.md) | journalisés (règles DLP en Enterprise, #135) |
| Enregistrement | vidéo | journal HTTP |

L'accès direct convient aux applications métier du quotidien (logiciel de comptabilité, GED, intranet) ; le navigateur isolé reste le choix pour l'administration et les données les plus sensibles. Les ressources à risque **élevé** ou **critique** s'ouvrent uniquement dans le navigateur isolé, sauf si `ENDORIUMFORT_APPS_ALLOW_HIGH_RISK=1`.

## 1. Principe

Chaque application a **son propre sous-domaine** sous un domaine d'applications : `compta.apps.cabinet.fr`, `ged.apps.cabinet.fr`… Elle s'y croit chez elle : aucune réécriture d'URL, les applications monopages et les WebSocket fonctionnent.

```
Navigateur ──https://compta.apps.cabinet.fr──► nginx du bastion ──► endoriumfort-appgate ──► https://compta.cabinet.local
                                                                          │  session active ?
                                                                          └──────────► bastion (/internal/appgate/…)
```

1. L'utilisateur ouvre la ressource (tuile du portail, carte, liste) : le bastion ouvre une **session** selon les règles habituelles (MFA, appareil connu, horaires, approbation…).
2. Le bastion signe un **ticket** à usage unique valable une minute (`POST /api/sessions/<id>/app-ticket`) et ouvre `https://compta.apps.cabinet.fr/__ef/enter?t=…` dans un nouvel onglet.
3. Le service d'accès (`endoriumfort-appgate`, conteneur séparé) échange le ticket contre un cookie `HttpOnly` **limité à ce sous-domaine**, puis relaie l'application en flux continu, WebSocket compris.
4. Toutes les quelques secondes, il demande au bastion si la session est toujours active (requête signée). Session terminée ou expirée ⇒ l'accès se ferme.

Chaque application a sa propre origine : une faille dans l'une ne donne accès ni aux autres ni au bastion. **Le domaine d'applications ne doit pas être un parent du nom de la console** (console `bastion.cabinet.fr`, applications `*.apps.cabinet.fr` : correct).

## 2. Mise en place (Docker Compose)

1. **Variables** (`.env`) :

```
ENDORIUMFORT_APPGATE_SECRET=<openssl rand -hex 32>
COMPOSE_PROFILES=apps
```

2. `docker compose up -d` démarre `endoriumfort-appgate`.
3. **Administration › Accès applicatif** : saisir le domaine (`apps.cabinet.fr`). La page vérifie le DNS et le certificat, et donne l'enregistrement à créer (voir §2bis).

Le domaine peut aussi venir de `ENDORIUMFORT_APPS_DOMAIN` ; une valeur enregistrée dans l'administration a la priorité.

Le service est sur deux réseaux : `apps` (interne, partagé avec le bastion) et `apps-egress` (pour joindre les applications). Il ne passe **jamais** par `HTTP(S)_PROXY` : le trafic vers les applications internes reste direct.

| Variable | Côté | Défaut | Rôle |
|---|---|---|---|
| `ENDORIUMFORT_APPS_DOMAIN` | bastion | — | Domaine d'applications (réglable dans l'administration). Vide ⇒ accès direct désactivé. |
| `ENDORIUMFORT_APPS_TLS_MODE` | bastion | `bastion` | `bastion` : le bastion sert le certificat ; `upstream` : un reverse proxy placé devant termine le TLS (réglable dans l'administration). |
| `ENDORIUMFORT_APPS_STATE_DIR` | bastion | `apps` (`/app/data/apps`) | Où est écrit le certificat importé (`tls.crt`, `tls.key` en 0600). |
| `ENDORIUMFORT_CONSOLE_CERT` | bastion | `/etc/nginx/tls/tls.crt` | Certificat de la console, utilisé quand aucun certificat n'est importé. |
| `ENDORIUMFORT_APPGATE_SECRET` (ou `_FILE`) | les deux | — | Clé partagée (≥ 32 caractères) : tickets et vérification des sessions. |
| `ENDORIUMFORT_APPGATE_UPSTREAM` | bastion (nginx) | — | URL du service, ex. `http://endoriumfort-appgate:8091`. |
| `ENDORIUMFORT_APPS_MAX_BODY` | bastion (nginx) | `1g` | Taille maximale d'une requête vers une application. |
| `ENDORIUMFORT_APPS_ALLOW_HIGH_RISK` | bastion | — | `1` : autorise l'accès direct aux ressources à risque élevé ou critique. |
| `ENDORIUMFORT_APPS_SCHEME` / `_PORT` | bastion | `https` / — | Développement : `http` et un port (ex. `apps.localhost:8091`). |
| `EF_APP_DOMAIN` | service | — | Facultatif : restreint le service à ce domaine (sinon le ticket signé fait foi). |
| `EF_APP_BASTION_URL` | service | — | API du bastion pour vérifier les sessions, ex. `http://endoriumfort:8080`. |
| `EF_APP_CHECK_SECONDS` | service | `15` | Intervalle de vérification des sessions (le service tolère 60 s d'indisponibilité du bastion). |
| `EF_APP_CA_FILE` | service | — | Autorité de certification interne pour vérifier les applications en HTTPS. |
| `EF_APP_TLS_SKIP_VERIFY` | service | `0` | `1` : ne vérifie pas le certificat des applications (laboratoire uniquement). |
| `EF_APP_LISTEN` / `EF_APP_DATA_DIR` | service | `:8091` / `/data` | Écoute et journal. |

## 2bis. Domaine, DNS et certificat depuis l'administration

**Administration › Accès applicatif** (permission `settings.manage`) :

- **Domaine** et **mode HTTPS** : enregistrés côté serveur, appliqués sans redémarrage.
- **DNS** : le bastion résout un nom au hasard sous le domaine (`ef-check-….apps.cabinet.fr`) et le compare aux adresses de la console. Il propose l'enregistrement à créer chez l'hébergeur DNS : un `CNAME` vers le nom de la console (un `A` si la console est jointe par adresse IP), avec un bouton Copier.
- **Certificat** : par défaut, celui de la console (il doit alors couvrir `*.apps.cabinet.fr`). On peut importer un certificat joker (PEM, chaîne complète, et sa clé) : le bastion vérifie la correspondance clé/certificat, qu'il couvre le domaine et qu'il n'est pas expiré. La page affiche l'échéance ; une alerte d'audit `apps.certificate.expiring` est émise chaque jour à 21 jours ou moins, `apps.certificate.expired` ensuite. Import et retrait sont journalisés (`apps.certificate.imported` / `removed`).
- **Applications publiées** : pour chacune, l'adresse, la résolution DNS et la couverture par le certificat.

Application à nginx : le conteneur interroge toutes les 15 s `GET /internal/app-access/nginx` (boucle locale uniquement). Quand le domaine ou le certificat change, il réécrit le bloc `*.domaine`, valide avec `nginx -t`, recharge nginx, et revient à la configuration précédente si la validation échoue. Le bastion n'exécute aucune commande.

## 2ter. Certificat automatique et enregistrement DNS (Enterprise)

Avec une licence Enterprise (fonction `apps.acme`), la carte **Certificat automatique (ACME)** de la même page :

- **obtient le certificat `*.apps.cabinet.fr`** auprès d'une autorité ACME (RFC 8555) par le défi **DNS-01** : le bastion crée un enregistrement TXT temporaire `_acme-challenge.apps.cabinet.fr` chez l'hébergeur DNS, l'autorité le vérifie, le certificat est installé comme un certificat importé (même contrôle, même application à nginx) puis le TXT est retiré ;
- **le renouvelle** quand il lui reste `ENDORIUMFORT_ACME_RENEW_DAYS` jours (30 par défaut) ; vérification toutes les 12 h, tant que l'option *Automatic certificate* est active et que le certificat en place n'est pas un certificat importé (un import manuel reste prioritaire ; le bouton *Obtenir le certificat maintenant* le remplace) ;
- **crée l'enregistrement `*.apps.cabinet.fr`** (CNAME vers la console, ou A) chez l'hébergeur quand la vérification DNS échoue.

Le bastion n'exécute aucune commande et n'ouvre aucun port : il parle aux API de l'autorité et de l'hébergeur en HTTPS (le nom du serveur est vérifié) ou en DNS (RFC 2136). Clé du compte ACME : `<ENDORIUMFORT_APPS_STATE_DIR>/acme/account.key` (0600).

| Hébergeur | Identifiants | Droits minimaux |
|---|---|---|
| Cloudflare | jeton d'API | Zone › DNS › Edit sur la zone |
| OVHcloud | clé et secret d'application, clé consommateur (`ovh-eu`, `ovh-ca`, `ovh-us`) | `GET/POST/DELETE /domain/zone/<zone>/*` |
| Gandi LiveDNS | jeton d'accès personnel | gestion DNS du domaine |
| Infomaniak | jeton d'API | portée `domain` |
| Amazon Route 53 | clé d'accès IAM (zone hébergée trouvée seule, ou précisée) | `route53:ListHostedZonesByName`, `ListResourceRecordSets`, `ChangeResourceRecordSets` |
| RFC 2136 (BIND, Knot, PowerDNS, …) | serveur primaire, nom et secret de clé TSIG (`hmac-sha256` ou `hmac-sha512`) | `update-policy` sur la zone |

Les identifiants sont des réglages de type secret : stockés **chiffrés avec la clé du coffre** (`ENDORIUMFORT_VAULT_KEY`), jamais renvoyés par l'API, envoyés uniquement à l'hébergeur. La zone est trouvée automatiquement (`ENDORIUMFORT_ACME_DNS_ZONE` pour la forcer).

| Réglage | Défaut | Rôle |
|---|---|---|
| `ENDORIUMFORT_ACME_DNS_ENABLED` | `false` | Renouvellement automatique. |
| `ENDORIUMFORT_ACME_DIRECTORY` | Let's Encrypt (production) | Annuaire ACME ; `https://acme-staging-v02.api.letsencrypt.org/directory` pour les essais, ou une autorité interne (step-ca, …). |
| `ENDORIUMFORT_ACME_EMAIL` | — | Contact transmis à l'autorité. |
| `ENDORIUMFORT_ACME_DNS_PROVIDER` | — | `cloudflare`, `ovh`, `gandi`, `infomaniak`, `route53`, `rfc2136`. |
| `ENDORIUMFORT_ACME_PROPAGATION_SECONDS` | `60` | Attente maximale de la visibilité du TXT avant de solliciter l'autorité. |
| `ENDORIUMFORT_ACME_RENEW_DAYS` | `30` | Jours restants déclenchant le renouvellement (7 à 60). |

Journal : `apps.acme.issued`, `apps.acme.failed` (avec la raison), `apps.dns.record_created` / `apps.dns.record_failed`. La carte affiche le déroulé de la dernière exécution.

Le bastion doit joindre l'autorité et l'API de l'hébergeur **directement** : son client HTTPS ne passe pas par `HTTP(S)_PROXY`.


## 3. Publier une application

Dans **Administration › Ressources**, une ressource `https` (cible `compta.cabinet.local`, port `443`) :

- **Mode d'accès web** : *Accès direct* ;
- **Sous-domaine** : `compta` (une seule étiquette DNS, unique) — le formulaire affiche l'URL obtenue.

La tuile du portail Workspace et le bouton d'ouverture de la console suivent le mode choisi.

## 3bis. Connexion automatique (Enterprise)

Avec une licence Enterprise (fonction `web.autologin`), une ressource web peut ouvrir l'application **déjà connectée**, avec le compte du coffre (champs *Compte* et *Mot de passe* de la ressource, source d'identifiants « coffre »). Champ **Connexion automatique** :

- **Formulaire de connexion** : page de connexion (chemin, `/login` ; vide = page d'accueil) et, au besoin, les sélecteurs CSS du champ identifiant, du champ mot de passe et du bouton. Vides : le champ mot de passe visible, le champ texte qui le précède, le bouton du formulaire.
- **Authentification HTTP** : le bastion répond à la demande d'authentification (Basic/Digest) du serveur de l'application, et de lui seul.

| | Navigateur isolé | Accès direct |
|---|---|---|
| Qui se connecte | Chromium sur le bastion, par CDP : il remplit et envoie le formulaire (ou répond au défi HTTP) **avant que la première image parte** vers le poste ; les images de la page de connexion ne sont ni envoyées ni enregistrées. | La passerelle, au moment où elle échange le ticket : elle charge la page, envoie le formulaire (champs cachés et jeton CSRF compris) puis amène l'utilisateur sur la page obtenue. |
| Où vit la session de l'application | Dans le navigateur du bastion. | Dans la **réserve de cookies de la passerelle** : aucun cookie de l'application n'est envoyé au poste, et ceux du poste ne sont pas transmis à l'application. |
| Formulaires gérés | Tous, y compris ceux construits en JavaScript (applications monopage), redirections comprises. | Ceux présents dans le HTML de la page (sélecteurs simples : balise, `#id`, `.classe`, `[attribut]`). Une application dont le formulaire est construit en JavaScript se connecte dans le navigateur isolé. |

Le mot de passe n'apparaît ni sur le poste, ni dans les images ou l'enregistrement, ni dans les journaux. En accès direct, il voyage dans le ticket **scellé pour la passerelle** (AES-256-GCM, clé dérivée du secret partagé, lié à la session, à la ressource et au sous-domaine) et la passerelle refuse d'envoyer le formulaire à un autre serveur que celui de l'application.

Échec (mot de passe refusé, formulaire introuvable, page qui ne répond pas en 20 s) : l'utilisateur voit la page telle quelle et peut se connecter lui-même ; l'échec est journalisé.

Journal : `webapp.autologin` / `webapp.autologin.failed` (navigateur isolé, avec la raison) et `webapp.autologin.delegated` sur le bastion ; `app.login` (réussi ou `failed`, avec la raison) dans le journal de la passerelle.

Le moteur « tiles » du navigateur isolé (`ENDORIUMFORT_RBI_ENGINE=tiles`) ne fait pas de connexion automatique.

## 3ter. Règles de transfert (Enterprise)

Avec l'accès direct, le contenu de l'application arrive sur le poste. Avec une licence Enterprise (fonction `web.dlp`), la section **Règles de transfert** de la ressource encadre ce qui en sort et ce qui y entre. Les règles voyagent dans le ticket signé ; la passerelle les applique à chaque requête de l'accès :

| Règle | Effet |
|---|---|
| **Téléchargements** : autorisés, seulement certains types (extensions), bloqués ; taille maximale | Est un téléchargement : une réponse `Content-Disposition: attachment`, ou dont le type n'est pas un élément de page (HTML, CSS, JavaScript, JSON, XML, images, polices, texte). Un téléchargement refusé est **remplacé par une page d'explication** : rien n'est transmis. Si la taille n'est pas annoncée, le transfert est coupé dès qu'il dépasse la limite. |
| **Envois** : mêmes choix | Le corps de la requête est mis de côté et **inspecté avant d'être transmis** : chaque fichier d'un formulaire `multipart`, ou le corps entier d'un envoi brut. Un formulaire sans fichier ou un appel d'API (JSON, formulaire simple) n'est pas un envoi. |
| **Lecture seule** | Seuls `GET`, `HEAD` et `OPTIONS` parviennent à l'application. |
| **Pas de cache** | `Cache-Control: no-store` sur chaque réponse (rien ne reste dans le cache du navigateur). |
| **Content-Security-Policy** | Imposée aux pages de l'application. |

Chaque transfert bloqué est journalisé par la passerelle (`app.blocked`, avec le fichier et la raison) et signalé au bastion (`POST /internal/appgate/events`, signé avec le secret partagé), qui l'enregistre comme `webapp.dlp.blocked` : l'événement remonte au **centre de sécurité** (« Blocked Data Transfer »).

Les envois inspectés sont mis de côté dans `<EF_APP_DATA_DIR>/spool` (2 Go au plus sans limite de taille, la limite sinon) et effacés aussitôt transmis.

## 4. Journalisation

- **Bastion** : `webapp.open` (premier ticket d'une session), plus l'ouverture et la fin de session et les décisions de politique.
- **Service** (`/data/audit.jsonl`, chaîné, et sortie standard) : `app.open` (ticket accepté ou refusé), `app.close` (session terminée sur le bastion, déconnexion), et pour l'application : les pages (`app.request`), les écritures et dépôts (`app.upload`), les téléchargements (`app.download`), les WebSocket (`app.websocket`) et les erreurs — pas chaque script ou image d'une page.

## 5. Limites actuelles

- Connexion automatique : si la session de l'application expire en cours d'accès, rouvrir l'application depuis le bastion.
- Chart Helm et paquet Debian : pas encore de service `appgate`.
