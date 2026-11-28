# ADR 0001 — RDP dans le navigateur : passerelle maison en Go (`rdpgate`)

- **Statut** : accepté
- **Date** : 2026-11-17
- **Issue** : #113 (épopée Workspace #97)
- **Édition** : Enterprise

## Contexte

Les postes non gérés (PC personnel, tablette) ne peuvent pas recevoir l'agent : il faut ouvrir une session Windows Server **dans le navigateur**, enregistrée et observable en direct. Aujourd'hui `backend/src/pro/rdp.cc` est une ébauche qui répond « non implémenté », et le README annonce à tort « Browser RDP via FreeRDP ».

Contraintes posées :

1. **Pas de guacd**.
2. **Le moins possible de technologies externes**, surtout sur ce point critique : un client RDP passe son temps à analyser des données envoyées par un serveur distant (images compressées, longueurs, tables de capacités). C'est là que naissent les failles des clients existants (FreeRDP et guacd ont un historique régulier de dépassements de tampon dans leurs décodeurs C).
3. Rester **isolé du bastion** : un problème dans le code RDP ne doit pas compromettre le processus qui détient le coffre et l'audit.

## Options étudiées

| Option | Pour | Contre |
|---|---|---|
| guacd | Complet, éprouvé | Refusé ; ~150 k lignes de C + FreeRDP |
| FreeRDP (libfreerdp) dans un petit programme C, conteneur dédié | Protocole complet dès le départ (NLA Kerberos, H.264, RemoteApp) | ~300 k lignes de C dans le point critique, CVE régulières à suivre, dépendances système |
| Implémentation maison en C++ | Langage du backend | Aucune sécurité mémoire : on referait FreeRDP en moins éprouvé |
| Implémentation maison en Rust | Sécurité mémoire, performances, pas de ramasse-miettes | Bibliothèque standard sans TLS, crypto ni JPEG : crates externes obligatoires (`rustls`, `ring`/RustCrypto, encodeur d'image) ; nouveau langage et nouvelle chaîne d'outils pour un seul composant |
| **Implémentation maison en Go, conteneur dédié** | Sécurité mémoire ; bibliothèque standard suffisante (TLS, X.509, HMAC, MD5, RC4, JPEG/PNG, réseau) ; **aucune dépendance externe** ; langage, outillage `mise` et CI déjà en place (agent, relais, `fileshare`, `appgate`) ; ticket signé et journal chaîné réutilisables | Couverture du protocole à construire ; compatibilité Windows à tester version par version ; ramasse-miettes (sans effet visible à quelques dizaines d'images par seconde) |

## Décision

Un service **`rdpgate`**, écrit en Go **sans aucune dépendance hors de la bibliothèque standard** (MD4, nécessaire à NTLM, est réimplémenté : ~60 lignes, vérifiées contre les vecteurs de la RFC 1320), dans **son propre conteneur** (profil compose `rdp`), sur le modèle de `fileshare` et `appgate`.

### Architecture

```
navigateur ──WSS──▶ bastion (/api/ws/rdp) ──TCP interne──▶ rdpgate ──TLS/RDP──▶ serveur Windows
                     │  authentification, politique,          │
                     │  enregistrement, observation           └─ journal chaîné propre
```

- **Le navigateur ne parle qu'au bastion.** `rdpgate` n'est joignable que sur le réseau interne `rdp` (comme `appgate` sur `apps`) ; il n'est jamais exposé par nginx.
- **Le bastion reste le point unique** pour l'authentification, la politique d'accès (session ouverte par `open_session_with_policy`), l'enregistrement et l'observation en direct. Il relaie les trames sans les décoder.
- **Lien bastion ↔ `rdpgate`** : TCP simple sur le réseau interne, en trames `[longueur u32][type u8][données]` (`rdpgate/frame.go`). Prévu d'abord en WebSocket, il a été simplifié à l'étape 2 : le bastion n'a ainsi pas besoin d'un client WebSocket en C++, et le relais reste une recopie de trames.
- **Ouverture** : le bastion envoie à `rdpgate` un ordre signé (HMAC, même format que les tickets `appgate`, usage unique, 60 s) portant la cible, la session et le **compte du coffre scellé** (AES-256-GCM sous une clé dérivée du secret partagé, lié à la session — même mécanisme que la connexion automatique #134). Le mot de passe n'atteint jamais le navigateur.
- **Affichage** : `rdpgate` tient l'image du bureau, ne transmet que les rectangles modifiés, encodés en JPEG (ou PNG pour les petites zones nettes), à un débit plafonné ; les messages vers le navigateur reprennent le format du navigateur isolé, ce qui permet de **réutiliser l'enregistrement graphique existant** (`rbi_recording_open/frame/close`, format mjpeg) et son lecteur.
- **Observation en direct** : le bastion diffuse les mêmes trames aux observateurs autorisés, sur le modèle de `/api/ws/shadow` (SSH).
- **Saisie** : clavier par scancodes (indépendant de la disposition du poste), souris, molette, via le « fast-path » RDP.
- **Presse-papier** : canal `cliprdr`, texte seulement, **désactivé par défaut**, autorisé par ressource (réglage `rdpProfile.clipboard` de #112) et journalisé dans chaque sens.

### Périmètre de la première version

- Connexion : TLS (vérification du certificat du serveur selon une politique par ressource : stricte, TOFU, ignorée) et **NLA via CredSSP avec NTLMv2** ; repli « sécurité TLS seule » si le serveur l'autorise.
- Séquence de connexion : X.224, MCS/GCC, sécurité, licence, échange des capacités, finalisation.
- Affichage : mises à jour bitmap non compressées et compressées (**RLE entrelacé** et **planar**), 16/24/32 bits ; pointeur de souris.
- Saisie : fast-path clavier (scancodes) et souris.
- Presse-papier texte (selon la politique).
- Redimensionnement : canal *Display Control* quand le serveur le propose, sinon reconnexion à la nouvelle taille.
- Windows Server 2016, 2019, 2022 et 2025 ; `xrdp` pour les tests automatisés.

### Hors périmètre (premières versions)

| Exclu | Raison | Alternative |
|---|---|---|
| Kerberos, carte à puce | Dépendances (KDC, PKCS#11) et volume | Agent + `mstsc`/FreeRDP local (#112) |
| Codecs RemoteFX, GFX/H.264 | Volume et surface d'analyse ; inutiles car le poste ne reçoit que nos images | — |
| Son, imprimantes, lecteurs redirigés | Canaux supplémentaires, risque de fuite de données | Agent (#112) |
| Application seule (RemoteApp) dans le navigateur | Fenêtrage côté client à construire | Étape ultérieure de #113 ; agent (#112) |

### Sécurité

- **Aucune dépendance externe** : `go.mod` sans `require` ; vérifié en CI.
- **Analyse défensive** : chaque lecture est bornée par la longueur réellement reçue ; tailles d'image et de tampon plafonnées (pas d'allocation dictée par le serveur au-delà d'un maximum) ; toute incohérence ferme la session.
- **Fuzzing natif Go** (`go test -fuzz`) sur chaque décodeur (PDU, RLE, planar, NTLM, CredSSP/ASN.1) ; corpus versionné et exécuté en CI.
- **Conteneur durci** : utilisateur non root, système de fichiers en lecture seule, aucune capacité, seul le journal en écriture ; un processus par session pour qu'une panne n'emporte qu'elle.
- **Journal chaîné** (`audit.jsonl`) : ouverture, authentification, fin, presse-papier ; résumé remonté au bastion par la route interne signée (comme `appgate`).

## Conséquences

- Le README est corrigé dès cette note : « RDP dans le navigateur » est **à venir**, pas disponible.
- `backend/src/pro/rdp.cc` sera remplacé par le relais bastion ↔ `rdpgate` (EE) ; la dépendance optionnelle à FreeRDP dans CMake (`ENDORIUMFORT_RDP_ENABLED`) sera retirée.
- Coût estimé : 6 000 à 8 000 lignes de Go testées.
- La compatibilité avec chaque version de Windows doit être **vérifiée sur de vraies machines** : le critère d'acceptation de #113 est validé sur un Windows Server de test, pas seulement contre `xrdp`.
- Si la maintenance du protocole devenait trop lourde, le relais bastion ↔ passerelle permet de remplacer `rdpgate` sans toucher au navigateur ni au bastion.

## Étapes de livraison (une PR chacune)

1. **Connexion** : TLS, NLA (CredSSP + NTLMv2), séquence de connexion jusqu'à la première image — testée contre `xrdp` (TLS) et le serveur shadow de FreeRDP (NLA), à vérifier sur Windows Server. **Livrée** ; la licence (MS-RDPELE), que `xrdp` exige, en fait partie.
2. **Affichage et saisie** : décodeurs bitmap, encodage vers le navigateur, clavier/souris, relais bastion, vue dans la console. **Livrée** (#147) : planar et RLE entrelacé figés par des captures réelles et fuzzés ; un processus par session ; session complète vérifiée depuis la console contre le serveur shadow de FreeRDP (NLA), service isolé testé contre `xrdp`.
3. **Gouvernance** : presse-papier selon la politique, enregistrement, observation en direct, journal. **Livrée** (#148) : canal `cliprdr` rejoint seulement si la ressource l'autorise, chaque transfert journalisé (sens, longueur, empreinte, jamais le texte) ; enregistrement au format tuiles (EFR2) rejoué depuis Preuves ; observation en lecture seule sur `/api/ws/rdp-observe`. Le journal de la passerelle remonte par le lien bastion ↔ passerelle déjà ouvert par l'ordre signé (trames `J`), sans route interne supplémentaire.
4. **Confort** : redimensionnement, pointeur, reconnexion, réglages de qualité. **Livrée** (#149) : canaux dynamiques (DRDYNVC) et *Display Control* (vérifié avec `xrdp`), sinon reconnexion à la nouvelle taille ; pointeur distant (1/24/32 bits, cache) ; une coupure navigateur ↔ bastion laisse la session en attente une minute (reprise par le même utilisateur), une coupure passerelle ↔ serveur est reprise par la passerelle ; qualité JPEG et images par seconde par ressource, sous les plafonds de la passerelle.
