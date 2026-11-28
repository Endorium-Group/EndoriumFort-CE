# EndoriumFort — Compatibilité du navigateur isolé (RBI)

Une ressource web en mode **navigateur isolé** s'ouvre dans un Chromium qui tourne sur le bastion : l'application s'affiche comme dans un navigateur ordinaire, et seules des images arrivent sur le poste. Cette page dit ce qui fonctionne pour les usages de bureau (saisie, échanges de fichiers, impression…) et, application par application, ce qui a été vérifié.

Moteur concerné : le moteur par défaut, `cdp` (`ENDORIUMFORT_RBI_ENGINE`). Le moteur `tiles` (programme CEF externe) n'est pas couvert ici.

## 1. Comportements

Chaque ligne est vérifiée par le test de bout en bout `frontend/e2e/rbi-compat.spec.mjs` : une application de test (`frontend/e2e/fake-lob.mjs`) est ouverte depuis une tuile du portail Workspace, et le test contrôle ce qui atteint l'application, pas seulement l'écran.

| Comportement | État | Détail et limites |
|---|---|---|
| Saisie au clavier | Fonctionne | Le texte est composé sur le poste, avec sa disposition : AZERTY, accents, `AltGr` (`@`, `€`), touches mortes, saisie asiatique (IME). |
| Raccourcis de l'application (`Ctrl+S`, `Ctrl+F`…) | Fonctionne | Ils parviennent à la page. Les raccourcis que le navigateur du poste garde pour lui (`Ctrl+W`, `Ctrl+T`, `Ctrl+N`, `Alt+F4`) n'arrivent jamais à l'application. |
| Coller depuis le poste | Fonctionne | `Ctrl+V` dans la page. En Enterprise, la règle de transfert « coller » peut l'interdire. |
| Copier vers le poste | Non disponible pour une ressource web, par conception ; disponible sur la machine de rebond | Rien ne sort du navigateur isolé que des images. Pour des données à récupérer, utiliser un export (téléchargement) ou l'accès direct. Sur une **machine de rebond** (#86, #181), le texte copié dans la page (`Ctrl+C`, `Ctrl+X`, menu, script `execCommand('copy')` ou `navigator.clipboard.writeText` en HTTPS) arrive dans le presse-papiers du poste ; chaque copie est journalisée `rbi.clipboard` (longueur et SHA-256, jamais le texte). En Enterprise, la règle de transfert « copier » peut l'interdire. |
| Fenêtres `alert`, `confirm`, `prompt` | Fonctionne | Elles s'affichent dans la visionneuse et la page attend la réponse, comme dans un navigateur ordinaire. |
| Fenêtres surgissantes et nouveaux onglets | Fonctionne, une à la fois | Une fenêtre ouverte par la page (`window.open`, lien `target=_blank`) prend sa place à l'écran ; le bouton **Fermer cette fenêtre** ramène la page d'en dessous. Deux fenêtres ne s'affichent pas côte à côte. |
| Impression | Fonctionne, en PDF | `window.print()` (bouton « Imprimer » de l'application) produit un PDF de la page, téléchargé sur le poste puis imprimé depuis celui-ci. Le menu d'impression du navigateur du poste imprimerait la visionneuse, pas l'application. |
| Envoi de fichiers | Fonctionne | Par le bouton de l'application (le sélecteur de fichiers du poste s'ouvre), un ou plusieurs fichiers, ou par glisser-déposer. Vérifié avec 100 Mo. Limite : `ENDORIUMFORT_RBI_MAX_UPLOAD_MB` ; en Enterprise, règle de transfert « envoi ». |
| Téléchargement | Fonctionne | Le fichier arrive sur le poste comme un téléchargement ordinaire. Sur une **machine de rebond** (#182), il arrive d'abord dans le dossier de session (fenêtre Fichiers), d'où l'opérateur l'enregistre sur son poste. Vérifié avec 100 Mo. En Enterprise, règle de transfert « téléchargement ». |
| Fluidité de l'affichage | Selon le réseau | Images JPEG de la page, 20 par seconde au plus (`ENDORIUMFORT_RBI_MAX_FPS`), qualité 55 (`ENDORIUMFORT_RBI_JPEG_QUALITY`). Une vidéo ou une animation plein écran sera saccadée ; la saisie et la navigation dans des formulaires restent confortables. |

Les transferts (envoi, téléchargement, collage, PDF d'impression) sont permis par défaut. En Enterprise, les réglages `ENDORIUMFORT_RBI_ALLOW_UPLOAD`, `_ALLOW_DOWNLOAD`, `_ALLOW_PASTE` et `_ALLOW_COPY` (machine de rebond) (Administration › Réglages) les interdisent ; chaque refus est signalé à l'utilisateur. Le visualiseur de documents (partages « lecture seule », #106) n'en permet aucun.

## 2. Applications

| Application | Type | État | Remarques |
|---|---|---|---|
| Application de test (`fake-lob.mjs`) | Formulaires, fichiers, impression, fenêtres | Fonctionne | Tous les comportements ci-dessus, à chaque exécution des tests de bout en bout. |
| Synology DSM 7 (File Station, Panneau de configuration) | Interface d'administration | À valider sur une installation réelle | Points à regarder : téléchargement depuis File Station (archive ZIP), envoi par glisser-déposer, fenêtres internes de DSM (gérées par la page, pas des fenêtres du navigateur). |
| Logiciel comptable en ligne | Saisie, exports, éditions PDF | À valider sur une installation réelle | Points à regarder : saisie rapide au clavier, exports CSV/Excel, éditions PDF ouvertes dans un nouvel onglet. |
| Logiciel de gestion de cabinet | Dossiers, agenda, documents | À valider sur une installation réelle | Points à regarder : pièces jointes, fenêtres surgissantes, raccourcis. |
| Gestion électronique de documents | Dépôt et consultation de documents | À valider sur une installation réelle | Points à regarder : dépôt de plusieurs fichiers, aperçus, téléchargements volumineux. |
| Intranet | Pages, formulaires | À valider sur une installation réelle | — |

Pour ajouter une application validée : l'ouvrir depuis une tuile du portail, parcourir les comportements du §1, puis renseigner son état ici (*fonctionne*, *fonctionne avec une limite* et laquelle, ou *non prise en charge* et pourquoi). Une application qui exige ce que le navigateur isolé ne fait pas (copie vers le poste, plusieurs fenêtres côte à côte) peut s'ouvrir en **accès direct** ([Accès web direct](./web-access.md)).
