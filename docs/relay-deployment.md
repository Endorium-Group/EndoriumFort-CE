# Déployer un relais EndoriumFort

**Écrit pour** : l'administrateur du bastion **et** la personne qui héberge le relais.
**Édition** : Enterprise (EE) — le relais nécessite une **licence EE active** sur le bastion.

> **Mode sortant (#114, [ADR 0002](./adr/0002-relais-sortant.md))** : lancé sans `--listen` ni `--tls-cert`, le relais **appelle le bastion** et garde une liaison ouverte. Aucun port n'est à ouvrir chez le client (§4.0). Les sessions **SSH**, **RDP dans le navigateur** et **web** (navigateur isolé et accès direct) vers une ressource rattachée passent par la liaison (#160). Une ressource rattachée n'est **jamais** jointe directement : relais hors ligne ⇒ la session est refusée. Depuis #162, tout le reste aussi : transferts de fichiers SSH, VNC, tunnel de l'agent, proxy PostgreSQL, partages `smb://`, rotation des mots de passe et comptes éphémères. Le relais ouvre deux liaisons par défaut (`--links`, 1 à 4) pour que le bastion ait toujours une liaison libre. Le mode entrant (§4.1 à 4.3, le bastion appelle le relais) est **déprécié**.

---

## 1. À quoi sert un relais ?

Par défaut, le bastion se connecte **directement** aux ressources (SSH, RDP, HTTP…). Quand une ressource se trouve sur **un autre réseau** (ex. le LAN d'un ami, un site distant), le bastion n'y a pas accès directement. Un **relais** se déploie **sur ce réseau distant** : il reçoit les connexions du bastion et les réachemine vers les machines locales.

> **Scénario** : ton **bastion** tourne chez toi. Ton ami veut atteindre ses machines (ex. un serveur SSH sur `192.168.1.x`) de **chez lui**. Il déploie un **relais** sur son réseau ; tu rattaches ses ressources à ce relais ; les sessions passent bastion → relais → machine de l'ami.

```
  Toi (bastion)                          Chez l'ami (relais + machines)
┌──────────────┐   mTLS CONNECT    ┌───────────────────────────────┐
│  EndoriumFort │ ───────────────► │ relais :18080  ──► 192.168.1.10:22 (SSH) │
│   (HTTPS)     │ ◄─ heartbeat ─── │ (endoriumfort-relay)           │
└──────────────┘                   └───────────────────────────────┘
```

**Point réseau clé** : le **bastion se connecte AU relais** (le relais écoute, le bastion compose). Le relais, lui, ne fait que des appels **sortants** vers le bastion (enrôlement + heartbeat en HTTPS). Donc :

- Le **bastion** doit être joignable par le relais en **HTTPS** (déjà le cas s'il est publié).
- Le **relais** doit être joignable par le **bastion** sur son **port d'écoute** → **l'ami doit rediriger ce port sur sa box** (port-forwarding).

---

## 2. Prérequis

- Bastion EndoriumFort EE, licence active, accessible en **HTTPS** depuis le réseau de l'ami.
- Binaire relais : `agent/endoriumfort-relay-linux-amd64` (ou buildé depuis `agent/cmd/endoriumfort-relay`). À copier sur une machine **allumée** du réseau de l'ami (peut être une des machines cibles).
- Un compte admin sur le bastion (permission `resources.manage`).

---

## 3. Côté bastion (toi) — préparer l'enrôlement

### 3.1 Activer l'enrôlement des relais

Définis un **secret d'enrôlement** dans l'environnement du bastion, puis redémarre :

```bash
ENDORIUMFORT_RELAY_ENROLL_SECRET="un-secret-long-et-aleatoire"
```

(génère-le avec `openssl rand -hex 32`). Sans ce secret, l'enrôlement est désactivé (`412 Relay enrollment secret is not configured`).

### 3.2 (Si requis) Émettre un certificat relais

Par défaut `ENDORIUMFORT_RELAY_CERT_REQUIRED=true` : chaque relais doit présenter un **certificat applicatif** émis par le bastion.

Via la **console d'admin** (section Relais) ou en API :

```bash
curl -s -X POST https://TON-BASTION/api/relays/certificate \
  -H "Authorization: Bearer <TON_TOKEN_ADMIN>" \
  -H "Content-Type: application/json" -d '{}'
# → { "certificateId": "...", "certificate": "efrcert_...", "expiresAt": "..." }
```

Note la valeur **`certificate`** (`efrcert_…`). _(Pour un simple lab, tu peux poser `ENDORIUMFORT_RELAY_CERT_REQUIRED=false` et sauter cette étape.)_

### 3.3 Émettre un token d'enrôlement à usage unique (recommandé)

```bash
curl -s -X POST https://TON-BASTION/api/relays/enrollment-token \
  -H "Authorization: Bearer <TON_TOKEN_ADMIN>" \
  -H "Content-Type: application/json" -d '{"ttlSeconds": 600}'
# → { "enrollmentToken": "efenr_...", "expiresAt": "..." }
```

Transmets à l'ami, de façon sûre : l'**URL du bastion**, le **token d'enrôlement** (`efenr_…`), et le **certificat** (`efrcert_…`) si requis. _(Alternative : lui donner directement le `ENDORIUMFORT_RELAY_ENROLL_SECRET` — moins propre, car réutilisable.)_

---

## 4. Côté ami — lancer le relais

### 4.0 Mode sortant (recommandé) — aucun port à ouvrir

Le relais ouvre une WebSocket vers `wss://TON-BASTION/api/relays/tunnel` (le port HTTPS déjà publié du bastion) et la garde ouverte ; il la rétablit seul après une coupure (attente de 1 s à 30 s). Il ne fait que des connexions sortantes : rien à configurer sur la box.

**Boîtier prêt à l'emploi (#163)** : image pour mini PC, paquet Synology DSM 7, image Docker, ou le `.deb` (service `endoriumfort-relay`). La personne sur place saisit l'adresse, le code et les cibles dans la page du relais (port `8080`, `18080` sur Synology) : voir [`relay-quickstart.md`](./relay-quickstart.md). Le mode `endoriumfort-relay appliance` sert cette page tant que le relais n'est pas enrôlé, puis lance le relais avec les réglages enregistrés (`appliance.json` à côté de `relay.json`) et n'affiche plus que l'état. Variables `EF_RELAY_SERVER`, `EF_RELAY_CODE`, `EF_RELAY_ALLOW_TARGETS` pour se passer de la page ; `--reset` pour revenir à la mise en service.

**Enrôlement par code (#161), le plus simple en ligne de commande :**

1. Dans la console : *Administration › Relais et agents › Enrôler un relais*. Donnez un libellé (« Cabinet Dupont »), vérifiez les cibles autorisées, puis cliquez sur **Générer un code**. Le code (par exemple `K7Q2-9XMD`) ne sert qu'une fois et expire au bout de `ENDORIUMFORT_RELAY_ENROLL_TOKEN_TTL_SECONDS` (10 min). Aucun secret partagé n'est à configurer sur le bastion.
2. Sur la machine du relais, lancez la commande affichée :

```bash
./endoriumfort-relay-linux-amd64 \
  --server https://TON-BASTION \
  --code K7Q2-9XMD \
  --allow-target 192.168.1.10:22
```

3. La carte de la console affiche « Enrôlé : Cabinet Dupont (relay-xxxxxx) » dès que le relais a utilisé le code.

Le relais garde son identité et un **identifiant longue durée** dans `--state-dir` : `/var/lib/endoriumfort-relay/relay.json` en root, sinon `~/.config/endoriumfort-relay/relay.json`. Le fichier est en `0600`, à sauvegarder avec la machine. Aux démarrages suivants, `--server` et `--allow-target` suffisent. Après un redémarrage du bastion, le relais se ré-enrôle seul avec cet identifiant. Côté bastion, seul le SHA-256 de l'identifiant est conservé ; il tient lieu du certificat de relais (`ENDORIUMFORT_RELAY_CERT_REQUIRED`).

Dans la liste des relais :
- **Renommer** : le nom donné dans la console prime sur celui envoyé par le relais.
- **Révoquer** : la liaison est coupée, l'identifiant et les certificats ne valent plus rien, et les ressources rattachées restent rattachées. Elles deviennent donc injoignables, jamais jointes directement, jusqu'à ce que vous les rattachiez ailleurs.

Le journal note `relay.code.issued`, `relay.enroll.code`, `relay.code.refused` (raison : `unknown`, `already_used`, `expired`, `rate_limited`), `relay.renamed` et `relay.revoked`. Un code mal saisi trop souvent depuis une même adresse est refusé (429).

L'ancien enrôlement (`--relay-id` + `--enroll-secret` ou `--enrollment-token`, et `--certificate`) reste possible.

- `--allow-target` reste la liste blanche **du relais** : quoi que demande le bastion, le relais n'ouvre que ces destinations (`IP:port`), et refuse le reste (`target not allowed`, écrit dans son journal).
- Un proxy d'entreprise sortant est pris en compte (`HTTPS_PROXY`).
- Le relais est « online » tant que la liaison est ouverte (pas de heartbeat séparé). Le journal du bastion note `relay.link.open` / `relay.link.close`, et chaque flux `relay.stream.open` / `relay.stream.close` (cible, octets, durée) ou `relay.stream.refused`.

Vérifier qu'une ressource rattachée (§5) est joignable par la liaison :

```bash
curl -s -X POST https://TON-BASTION/api/relays/probe/42 -H "Authorization: Bearer <TON_TOKEN_ADMIN>"
# 202 {"state":"running",...} : le test tourne en arrière-plan, puis
curl -s https://TON-BASTION/api/relays/probe/42 -H "Authorization: Bearer <TON_TOKEN_ADMIN>"
# {"state":"done","ok":true,"connectMs":38,"banner":"SSH-2.0-OpenSSH_9.6",...}
# ou {"state":"done","ok":false,"error":"target not allowed"} (refus du relais), "relay_offline", "not_bound", "timeout"
```

Côté bastion, `rdpgate` et `appgate` (autres conteneurs) rejoignent le relais par un proxy interne du bastion : `ENDORIUMFORT_RELAY_PROXY_LISTEN` (adresse d'écoute, réseaux internes uniquement, `0.0.0.0:8093` dans `docker-compose.yml`) et `ENDORIUMFORT_RELAY_PROXY_ADDR` (adresse vue des autres conteneurs, `endoriumfort:8093`). Chaque connexion porte un jeton propre à la session. Sans ce proxy, le RDP navigateur et l'accès direct vers une ressource rattachée sont refusés.

Les sections 4.1 à 4.3 décrivent l'ancien **mode entrant**, déprécié : une ressource rattachée à un relais en mode entrant est désormais refusée (relancer le relais en mode sortant).

### 4.1 Démarrage rapide (lab / test) — sans mTLS, fenêtre limitée

Le plus simple pour valider la chaîne. Autorise un CONNECT **en clair** pour une durée bornée, restreint à l'IP du bastion et aux cibles internes :

```bash
./endoriumfort-relay-linux-amd64 \
  --server https://TON-BASTION \
  --relay-id "maison-ami" \
  --label "Relais de l'ami" \
  --enrollment-token "efenr_..." \
  --certificate "efrcert_..." \
  --listen 0.0.0.0:18080 \
  --allow-http-connect-for 24h \
  --allow-http-client <IP_PUBLIQUE_DE_TON_BASTION> \
  --allow-target 192.168.1.10:22
```

- `--listen 0.0.0.0:18080` : écoute sur toutes les interfaces (indispensable pour être joignable depuis l'extérieur).
- `--allow-target` : **répétable** — liste blanche des machines internes atteignables (ex. `192.168.1.10:22`). Sans elle, rien n'est joignable.
- `--allow-http-client` : **répétable** — IP(s) autorisées à utiliser le CONNECT en clair (mets l'IP publique de ton bastion).

### 4.2 Production — proxy CONNECT en mTLS

Le relais écoute en TLS et n'accepte que les clients présentant un certificat signé par la CA de confiance :

```bash
./endoriumfort-relay-linux-amd64 \
  --server https://TON-BASTION \
  --relay-id "maison-ami" \
  --enrollment-token "efenr_..." \
  --certificate "efrcert_..." \
  --listen 0.0.0.0:18080 \
  --tls-cert relay-server.crt --tls-key relay-server.key \
  --client-ca bastion-client-ca.crt \
  --allow-target 192.168.1.10:22
```

- `--tls-cert` / `--tls-key` : certificat **serveur** du relais (son identité TLS côté proxy).
- `--client-ca` : CA qui **autorise le certificat client du bastion** (seul le bastion muni d'un cert signé par cette CA pourra se connecter). Échange cette CA avec la config de sortie du bastion (console d'admin → Relais).

### 4.3 Redirection de port (sur la box de l'ami) — **l'étape qui bloque le plus souvent**

Pour que ton bastion atteigne le relais, l'ami redirige le port d'écoute vers la machine du relais :

- Règle NAT/port-forwarding : `WAN:18080 → IP_LAN_du_relais:18080` (TCP).
- Idéalement, restreindre la source à l'IP publique de ton bastion (pare-feu de la box).
- IP publique dynamique côté ami ? Utiliser un DynDNS, ou héberger le relais sur un petit VPS joignable qui, lui, atteint le LAN via VPN.

---

## 5. Côté bastion (toi) — rattacher les ressources au relais

1. Crée la ressource normalement (ex. SSH vers `192.168.1.10:22`) — la cible est l'adresse **vue par le relais** (donc l'IP **interne** du LAN de l'ami).
2. Rattache-la au relais, via la console d'admin (Ressource → Relais) ou en API :

```bash
curl -s -X POST https://TON-BASTION/api/relays/assign \
  -H "Authorization: Bearer <TON_TOKEN_ADMIN>" \
  -H "Content-Type: application/json" \
  -d '{"resourceId": 42, "relayId": "maison-ami"}'
```

Pour **détacher** : même appel sans `relayId`.

Désormais, une session vers cette ressource est routée **via le relais** (le bastion le vérifie avec `GET /api/relays/resolve/<resourceId>` → `route: "relay"` quand le relais est **online**).

---

## 6. Vérification

- Console d'admin → **Relais** : le relais `maison-ami` apparaît **online** (heartbeat < 90 s), avec sa `sourceIp` et sa version. En API : `GET /api/relays`.
- `GET /api/relays/resolve/<resourceId>` renvoie `"route":"relay"` et `"status":"online"`.
- Ouvre une session vers la ressource : elle doit aboutir sur la machine interne de l'ami.
- Journal d'audit : `relay.enroll.*`, `relay.assignment.updated`, heartbeats.

---

## 7. Dépannage

| Symptôme                                      | Cause probable / correctif                                                                                                              |
| --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `412 enrollment secret is not configured`     | `ENDORIUMFORT_RELAY_ENROLL_SECRET` non défini sur le bastion.                                                                           |
| `426 Relay transport must be TLS`             | L'enrôlement doit se faire en **HTTPS** vers le bastion (pas HTTP).                                                                     |
| Relais **offline** dans la console            | Heartbeat ne part pas : vérifier `--server` (HTTPS joignable), l'horloge, le pare-feu sortant côté ami.                                 |
| Session échoue alors que le relais est online | Le **bastion n'atteint pas le port d'écoute** du relais → vérifier le **port-forwarding** et `--listen 0.0.0.0:…`.                      |
| Connexion refusée vers la machine cible       | La cible n'est pas dans `--allow-target`, ou injoignable depuis le relais.                                                              |
| CONNECT en clair refusé                       | En lab, il faut `--allow-http-connect-for <durée>` **et** l'IP du bastion dans `--allow-http-client`. En prod, utiliser le mTLS (§4.2). |
| TLS client rejeté (prod)                      | Le cert client du bastion n'est pas signé par la CA passée à `--client-ca`.                                                             |

---

## 8. Référence

### Flags du relais (`endoriumfort-relay`)

| Flag                                     | Rôle                                                                              |
| ---------------------------------------- | --------------------------------------------------------------------------------- |
| `--server`                               | URL HTTPS du bastion                                                              |
| `--relay-id`                             | Identifiant unique du relais (**requis**)                                         |
| `--label`                                | Nom lisible (défaut = relay-id)                                                   |
| `--listen`                               | Mode entrant (déprécié) : adresse du proxy CONNECT ; sans lui ni `--tls-cert`, mode sortant |
| `--code`                                 | Code d'enrôlement à usage unique donné par la console (#161)                      |
| `--state-dir`                            | Dossier de l'identité du relais enrôlé par code (`relay.json`, `0600`)            |
| `--enroll-secret` / `--enrollment-token` | Ancien enrôlement : secret partagé **ou** token one-shot, avec `--relay-id`       |
| `--certificate`                          | Certificat relais (`efrcert_…`) si `CERT_REQUIRED=true`                           |
| `--tls-cert` / `--tls-key`               | Certificat/clé serveur du proxy CONNECT (prod)                                    |
| `--client-ca`                            | CA autorisant le cert client du bastion (prod)                                    |
| `--allow-target`                         | Cible interne autorisée `IP:port` (**répétable**)                                 |
| `--allow-http-connect-for`               | Exception CONNECT en clair, durée ≤ 24 h (lab)                                    |
| `--allow-http-client`                    | IP cliente autorisée pour l'exception HTTP (**répétable**, lab)                   |
| `--heartbeat-interval`                   | Intervalle de heartbeat (défaut 20 s)                                             |
| `--dial-timeout`                         | Timeout de connexion vers la cible (défaut 10 s)                                  |
| `--insecure` / `--allow-http`            | **Lab uniquement** : ignore la validation TLS / autorise un bastion en HTTP       |

### Variables d'environnement du bastion

| Variable                                      | Rôle                                    | Défaut               |
| --------------------------------------------- | --------------------------------------- | -------------------- |
| `ENDORIUMFORT_RELAY_ENROLL_SECRET`            | Active l'enrôlement + secret partagé    | _(vide = désactivé)_ |
| `ENDORIUMFORT_RELAY_CERT_REQUIRED`            | Exige un certificat relais              | `true`               |
| `ENDORIUMFORT_RELAY_CERT_TTL_SECONDS`         | Durée de vie du certificat relais       | `2592000` (30 j)     |
| `ENDORIUMFORT_RELAY_ENROLL_TOKEN_TTL_SECONDS` | Durée de vie du token d'enrôlement      | `600` (10 min)       |
| `ENDORIUMFORT_RELAY_TOKEN_TTL_SECONDS`        | Durée de vie du token de session relais | `86400` (24 h)       |
| `ENDORIUMFORT_RELAY_HEARTBEAT_STALE_SECONDS`  | Seuil « offline » si pas de heartbeat   | `90`                 |

### Endpoints bastion (admin, `resources.manage`)

`POST /api/relays/enrollment-code` · `GET /api/relays/enrollment-code/<code>` · `PATCH`/`DELETE /api/relays/manage/<relayId>` (renommer / révoquer) · `POST /api/relays/certificate` · `POST /api/relays/enrollment-token` · `POST /api/relays/assign` · `GET /api/relays` (champ `linked` : liaison sortante ouverte) · `GET /api/relays/config` · `GET /api/relays/resolve/<id>` · `POST` puis `GET /api/relays/probe/<resourceId>`
Côté relais : `POST /api/relays/enroll-code` (code, une fois) ou `POST /api/relays/enroll`, puis la liaison `GET /api/relays/tunnel` (WebSocket, mode sortant) ou `POST /api/relays/heartbeat` (mode entrant).

---

_Sécurité : privilégie le mTLS (§4.2) hors lab, restreins `--allow-target` au strict nécessaire, limite la source du port-forward à l'IP du bastion, et préfère un token d'enrôlement one-shot au secret partagé._

---

## Linux Relay Daemon (real binary)

EndoriumFort ships a dedicated Linux relay daemon binary:

```bash
# Build relay daemon (from repository root)
cd agent
VERSION="$(tr -d '[:space:]' < VERSION)"
go build -ldflags "-X main.version=${VERSION} -s -w" \
  -o endoriumfort-relay-linux-amd64 ./cmd/endoriumfort-relay
```

Run the relay daemon:

```bash
./agent/endoriumfort-relay-linux-amd64 \
  --server https://bastion.example.com \
  --relay-id relay-paris-01 \
  --label "Relay Paris #1" \
  --listen 127.0.0.1:18080 \
  --tls-cert /etc/endoriumfort-relay/server.pem \
  --tls-key /etc/endoriumfort-relay/server-key.pem \
  --client-ca /etc/endoriumfort-relay/bastion-client-ca.pem \
  --allow-target 10.20.0.10:22 \
  --enroll-secret "<ENDORIUMFORT_RELAY_ENROLL_SECRET>" \
  --certificate "<relay_certificate_if_required>"
```

Behavior:

- enrolls once via `POST /api/relays/enroll`
- keeps online state fresh via periodic `POST /api/relays/heartbeat`
- runs `HTTP CONNECT` over TLS with mandatory client certificates on `--listen` (default `127.0.0.1:18080`)
- requires `--tls-cert`, `--tls-key`, `--client-ca`, and at least one repeatable `--allow-target IP:port`; startup fails if these are missing
- only dials explicitly allowed IP/port pairs after validating the client certificate; hostnames, wildcard destinations and implicit ports are rejected

**Migration:** plaintext CONNECT clients must switch to TLS and present a client certificate signed by the dedicated CA in `--client-ca`. Provision a server certificate matching the relay address and configure clients to verify it. Trust only a CA reserved for authorized bastion clients: every valid client certificate from that CA receives access to the relay's entire target allowlist. The enrollment `--certificate` header and enrollment tokens are separate from this TLS authentication. The backend enrollment/heartbeat API does not distribute these TLS credentials or configure CONNECT clients automatically. For a remote bastion, explicitly bind `--listen` to the relay's private network address and configure the permitted destinations. IPv6 targets use `[address]:port`. There is no automatic fallback to HTTP.

For temporary plaintext CONNECT testing, replace the three TLS flags with:

```bash
--allow-http-connect-for 30m \
--allow-http-client 127.0.0.1 \
--allow-target 10.20.0.10:22
```

The duration is mandatory (maximum 24 hours); the relay and its active connections stop when it expires. Repeat `--allow-http-client` for each authorized source IP. The source address comes from the TCP connection, not forwarded headers. Destination restrictions still apply. This mode uses neither encryption nor client certificates; normal startup remains mutual TLS. `--allow-http` and `--insecure` separately control the relay-to-bastion API connection.

You can alternatively bootstrap with one-time enrollment token:

```bash
./agent/endoriumfort-relay-linux-amd64 \
  --server https://bastion.example.com \
  --relay-id relay-paris-02 \
  --listen 127.0.0.1:18080 \
  --tls-cert /etc/endoriumfort-relay/server.pem \
  --tls-key /etc/endoriumfort-relay/server-key.pem \
  --client-ca /etc/endoriumfort-relay/bastion-client-ca.pem \
  --allow-target 10.20.0.10:22 \
  --enrollment-token "<one_time_token>" \
  --certificate "<relay_certificate_if_required>"
```
