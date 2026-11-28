# ADR 0002 — Relais sortant : le relais appelle le bastion et transporte les sessions

- **Statut** : accepté
- **Date** : 2026-11-18
- **Issue** : #158 (étape 1 de #114, épopée Workspace #97)
- **Édition** : Enterprise

## Contexte

Un cabinet doit pouvoir brancher un petit boîtier (NAS Synology, mini-PC) sur son réseau et, en dix minutes, rendre ses serveurs et applications accessibles par le bastion, **sans ouvrir de port** sur sa box.

Le relais actuel (`agent/cmd/endoriumfort-relay`, `backend/src/pro/relay.cc`) ne le permet pas :

1. **Il n'a qu'un plan de contrôle.** Enrôlement, heartbeat, rattachement d'une ressource à un relais et règle de politique « relais obligatoire » existent. Mais **aucune connexion de session ne passe par lui** : SSH (`ssh.cc`), VNC, le tunnel de l'agent, le proxy PostgreSQL, le navigateur isolé, `rdpgate`, `appgate` et `fileshare` se connectent tous directement à la cible. `/api/relays/resolve` ne fait qu'annoncer une route.
2. **Le sens est inversé.** Le bastion se connecte au relais (proxy CONNECT sur le port `18080` du relais), ce qui oblige à rediriger ce port sur la box du client (`docs/relay-deployment.md` §4.3). C'est l'étape qui bloque le plus souvent, et elle expose un service sur Internet chez le client.

## Décision

### 1. Le relais appelle le bastion, et garde la liaison ouverte

Le relais ouvre une **WebSocket** vers `wss://<bastion>/api/relays/tunnel`, sur le port HTTPS déjà publié du bastion :

- aucune autre ouverture n'est nécessaire, ni chez le client ni chez le bastion ;
- la WebSocket traverse les proxys d'entreprise et les pare-feux qui laissent passer HTTPS ;
- la liaison est rétablie automatiquement après une coupure (attente croissante, 1 s à 30 s).

Authentification de la liaison :

- le **jeton du relais** obtenu à l'enrôlement (`X-EndoriumFort-Relay-Token`) ;
- et, quand `ENDORIUMFORT_RELAY_CERT_REQUIRED` est actif, son **certificat applicatif** (`X-EndoriumFort-Relay-Certificate`), comme pour le heartbeat.

La liaison ouverte vaut heartbeat : le relais est « en ligne » tant qu'elle vit. Un relais n'a qu'une liaison à la fois : une nouvelle connexion du même relais remplace la précédente.

### 2. Des flux multiplexés sur la liaison

Sur la WebSocket, des messages binaires `[u32 flux][u8 type][données]` :

| Type | Sens | Rôle |
|---|---|---|
| `OPEN` (`host:port`) | bastion → relais | ouvrir une connexion TCP vers une cible |
| `OPEN_OK` / `OPEN_FAIL` (raison) | relais → bastion | résultat de l'ouverture |
| `DATA` | les deux | octets du flux |
| `WINDOW` (n octets) | les deux | crédit de contrôle de flux |
| `CLOSE` | les deux | fin du flux (dans un sens ou les deux) |
| `PING` / `PONG` | les deux | maintien de la liaison, mesure de latence |

Contrôle de flux : chaque flux démarre avec un crédit de 256 Kio par sens ; l'émetteur attend un `WINDOW` avant de dépasser ce crédit. Un transfert volumineux ne bloque donc pas les autres sessions et ne remplit pas la mémoire du bastion.

Pas de bibliothèque de multiplexage tierce (yamux, smux) : le protocole tient en quelques centaines de lignes de chaque côté, il est testé et fuzzé, et le côté bastion est en C++ où aucune n'existe.

### 3. Comment chaque composant du bastion atteint une cible derrière un relais

Une ressource rattachée à un relais n'est **jamais** jointe directement : relais hors ligne ⇒ la session est refusée avec un message clair.

| Composant | Moyen |
|---|---|
| SSH, VNC, tunnel de l'agent, proxy PostgreSQL (dans le processus du bastion) | `relay_dial(relais, hôte, port)` rend un descripteur de fichier (une extrémité d'une `socketpair`, l'autre pompée vers le flux) : le code existant (libssh2, sockets) n'a rien d'autre à changer. |
| Navigateur isolé (Chromium lancé par le bastion) | Un **écouteur éphémère** ouvert pour cette session sur la boucle locale, qui n'accepte que la cible de la ressource, donné à Chromium par un script PAC (seul l'hôte de la cible y passe). *Révision #160 : l'écouteur parle SOCKS5 et non CONNECT, car Chromium envoie les requêtes `http://` à un proxy HTTP sous forme absolue (`GET http://hôte/…`), que des serveurs refusent.* |
| `rdpgate`, `appgate`, `fileshare` (autres conteneurs) | un **proxy CONNECT interne** du bastion (`ENDORIUMFORT_RELAY_PROXY_LISTEN`, réseaux internes uniquement). Chaque `CONNECT` porte un jeton signé (HMAC) lié à la session, au relais, à la cible et à une échéance. Ce jeton voyage dans l'ordre ou le ticket déjà signé de chaque service ; le proxy refuse toute autre cible. |

### 4. Limites de sécurité

- **Deux listes de cibles.** Le bastion n'ouvre un flux que vers la cible d'une ressource rattachée à ce relais. Le relais garde sa propre liste (`--allow-target`), indépendante du bastion : un bastion compromis ne peut pas balayer le réseau du client.
- **Journal.** Chaque flux est journalisé des deux côtés (`relay.stream.open` / `close` sur le bastion, avec session, cible, octets et durée ; journal local du relais), et chaque refus aussi.
- **Révocation.** Révoquer un relais ferme sa liaison immédiatement et invalide son jeton.
- **Pas de port en écoute sur le relais** en mode sortant : il n'a plus de surface d'attaque entrante.

### 5. Enrôlement en dix minutes

Un **code court à usage unique** (8 caractères, 10 minutes, par exemple `K7Q2-9XMD`) est généré dans la console. La personne sur place saisit l'adresse du bastion et ce code, dans la page du paquet Synology ou au premier démarrage du mini-PC. Le code s'échange contre l'enrôlement habituel : jeton, puis certificat si requis. Détails : #161.

### 6. Migration

- Le mode actuel (le bastion appelle le relais, proxy CONNECT en écoute) reste disponible le temps de la migration, mais **déprécié** ; le mode sortant devient le défaut du relais.
- Les relais existants passent au mode sortant en relançant le binaire sans `--listen`.
- Les rattachements de ressources ne changent pas.

## Options écartées

| Option | Raison |
|---|---|
| Garder le sens actuel (le bastion appelle le relais) | Redirection de port chez le client, service exposé sur Internet : contraire à l'objectif. |
| VPN (WireGuard) entre le relais et le bastion | Une interface réseau et des routes sur le bastion, des droits élevés dans les conteneurs, un réseau entier rendu accessible au lieu de cibles précises. |
| SSH inverse (`ssh -R`) | Une dépendance externe de plus, un port par cible à gérer côté bastion, une authentification à part. |
| HTTP/2 ou gRPC pour le multiplexage | Des dépendances lourdes côté C++, alors que la WebSocket est déjà servie par Crow et utilisée par l'agent. |

## Étapes (sous-issues de #114)

1. Cet ADR (#158).
2. Liaison sortante et flux multiplexés, côté relais et côté bastion (#159).
3. SSH, RDP navigateur et web (navigateur isolé et accès direct) par le relais (#160).
4. Enrôlement par code à usage unique (#161).
5. VNC, tunnel de l'agent, PostgreSQL et partage de fichiers par le relais (#162).
6. Paquet Synology, image mini-PC et guide en dix minutes (#163).

## Amendement (novembre 2026) : machine de rebond derrière un relais (#184)

Jusqu'ici, le bastion n'ouvrait à travers un relais que **la cible de la ressource** rattachée. Une machine de rebond (#86) a une liste blanche de destinations (son intranet) qui peut se trouver derrière un relais. Elle obtient donc une exception encadrée :

- le bastion ouvre par le relais de la ressource chacune des destinations de **sa liste blanche** (`relay_route::dial_to`), jamais une autre : le proxy de la machine de rebond refuse le reste avant tout appel au relais ;
- la décision reste côté bastion, et le `--allow-target` du relais continue de filtrer de son côté : une destination doit être autorisée des deux côtés ;
- les noms sont résolus derrière le relais ; le bastion ne vérifie que le nom (pas de `localhost` ni de nom de métadonnées) ;
- chaque flux est journalisé comme les autres (`relay.stream.open` / `relay.stream.refused`), et chaque refus de la machine de rebond en `jumphost.blocked`.

Aucune autre sorte de ressource ne change : elles n'ouvrent toujours que leur propre cible.
