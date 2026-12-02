# Relier un site en dix minutes

Ce guide est pour la personne **sur place** (cabinet, agence, petite entreprise). À la fin, les postes et serveurs du site sont joignables depuis le bastion EndoriumFort. Aucun port n'est à ouvrir sur la box : c'est le relais qui appelle le bastion.

Il faut :

- un **boîtier** pour le relais : un mini PC, ou un NAS Synology, ou une machine qui fait déjà tourner Docker ;
- un **ordinateur** branché au même réseau, avec un navigateur ;
- trois informations données par l'administrateur du bastion :
  1. l'**adresse du bastion**, par exemple `bastion.mon-cabinet.fr` ;
  2. un **code d'enrôlement** de 8 caractères, par exemple `K7Q2-9XMD`. Il ne sert qu'une fois et **expire au bout de 10 minutes** : demandez-le quand le boîtier est prêt (étape 2) ;
  3. la **liste des cibles** : les adresses `IP:port` des machines à rendre joignables, par exemple `192.168.1.10:3389` pour le bureau à distance d'un poste, `192.168.1.20:445` pour un partage de fichiers.

> **Pour l'administrateur.** Console › Administration › Relais › *Enrôler un relais* : donner un libellé (le nom du site), cliquer *Générer un code*, puis transmettre l'adresse, le code et les cibles. La carte suit l'enrôlement et indique quand le relais est relié. Ensuite, rattacher les ressources du site au relais (`docs/relay-deployment.md` §5).

## 1. Installer le relais (5 minutes)

Choisissez **une** des trois façons.

### Mini PC

1. Récupérez l'image `endoriumfort-relay-<version>-amd64.img.xz` auprès de votre fournisseur EndoriumFort (trop lourde pour la page des versions, qui ne publie que son empreinte `.img.xz.sha256`). Vérifiez-la : `sha256sum -c endoriumfort-relay-<version>-amd64.img.xz.sha256`.
2. Écrivez-la sur une clé USB de 4 Go ou plus, ou directement sur le disque du mini PC, avec [balenaEtcher](https://etcher.balena.io/) (ou Rufus sous Windows). Le fichier `.xz` s'utilise tel quel.
3. Branchez la clé et le câble réseau sur le mini PC, allumez-le. Si besoin, choisissez la clé dans le menu de démarrage du PC (souvent **F12**, **F11** ou **Échap**). Le *Secure Boot* peut rester activé.
4. Au bout d'une minute, l'écran affiche l'adresse de la page du relais, par exemple `http://192.168.1.42:8080`. Sans écran : `http://endoriumfort-relay.local:8080` fonctionne depuis la plupart des ordinateurs.

L'appareil installe seul les mises à jour de sécurité, et redémarre à 4 h du matin si un nouveau noyau le demande.

### NAS Synology (DSM 7)

1. Téléchargez le paquet qui correspond au NAS : `EndoriumFortRelay-x86_64-<version>.spk` (processeur Intel ou AMD) ou `EndoriumFortRelay-armv8-<version>.spk` (processeur ARM 64 bits). Le modèle du processeur est dans *Panneau de configuration › Centre d'infos*.
2. *Centre de paquets › Paramètres › Général › Niveau de confiance* : choisissez **N'importe quel éditeur** (le paquet n'est pas distribué par Synology).
3. *Centre de paquets › Installation manuelle* : choisissez le fichier `.spk`.
4. L'assistant demande l'adresse du bastion, le code et les cibles. Vous pouvez les saisir là, et sauter l'étape 2 ; ou les laisser vides.
5. Une fois le paquet lancé, le bouton **Ouvrir** du Centre de paquets mène à la page du relais (port `18080`).

### Docker

```bash
docker run -d --name endoriumfort-relay --restart unless-stopped \
  -p 8080:8080 -v endoriumfort-relay:/data \
  ghcr.io/endorium-group/endoriumfort-relay:latest
```

La page du relais est sur `http://<adresse de la machine>:8080`. Pour se passer de la page, ajouter `-e EF_RELAY_SERVER=bastion.mon-cabinet.fr -e EF_RELAY_CODE=K7Q2-9XMD -e EF_RELAY_ALLOW_TARGETS=192.168.1.10:3389,192.168.1.20:445`.

## 2. Relier le site (2 minutes)

1. Depuis l'ordinateur, ouvrez l'adresse de la page du relais.
2. Demandez le code à l'administrateur si vous ne l'avez pas encore.
3. Recopiez l'**adresse du bastion**, le **code** et les **cibles** (une par ligne), puis cliquez **Connecter ce site**.

La page affiche **Connecté au bastion** avec un point vert : c'est terminé. La console du bastion indique le relais comme relié.

Après cela, la page ne sert plus qu'à voir l'état : elle ne permet plus de rien modifier. Le relais redémarre seul avec le boîtier, et se reconnecte seul après une coupure.

## Si la page affiche un message

| Message | Que faire |
| --- | --- |
| *Code refusé : il est faux, déjà utilisé ou expiré* | Demander un nouveau code à l'administrateur (il expire au bout de 10 minutes) et recommencer. |
| *Bastion injoignable à cette adresse* | Vérifier l'adresse du bastion, et que le boîtier a bien accès à Internet. |
| *L'adresse du bastion doit commencer par https://* | Recopier l'adresse sans `http://`. |
| *Trop d'essais depuis ce site* | Attendre quelques minutes. |
| *… : destination attendue : IP:port* | Chaque cible s'écrit `192.168.1.10:3389` : une adresse IP, deux-points, un port. Pas de nom de machine. |
| *Pas connecté au bastion* (point rouge) après l'enrôlement | Le relais réessaie seul. Si la page indique *le bastion refuse ce relais*, il a été révoqué : voir ci-dessous. |
| La page ne s'ouvre pas | Vérifier que l'ordinateur est sur le même réseau. Sur un NAS, utiliser le bouton *Ouvrir* du Centre de paquets. |

## Remettre à zéro

Pour changer de bastion ou de cibles, ou si le relais a été révoqué :

1. l'administrateur révoque le relais dans la console ;
2. sur le boîtier :
   - **mini PC** : redémarrer et choisir **EndoriumFort relay - remise à zéro** dans le menu qui s'affiche trois secondes au démarrage ;
   - **Synology** : désinstaller le paquet puis le réinstaller ;
   - **Docker** : `docker rm -f endoriumfort-relay && docker volume rm endoriumfort-relay`, puis relancer la commande ;
   - **paquet Debian** : `sudo systemctl stop endoriumfort-relay && sudo endoriumfort-relay appliance --reset --state-dir /var/lib/private/endoriumfort-relay && sudo systemctl start endoriumfort-relay`.

La page de mise en service revient.

## Sécurité, en bref

- Le relais **appelle** le bastion (HTTPS sortant). Rien n'est à ouvrir ni à rediriger sur la box.
- Il n'ouvre que les **cibles** saisies sur place : le bastion ne peut pas lui demander autre chose.
- La page du relais ne répond que sur le réseau local. Avant l'enrôlement, elle refuse les requêtes venues d'autres sites web. Après, elle n'affiche que l'état, jamais l'identifiant du relais.
- L'identité du relais est conservée sur le boîtier, lisible par le seul service du relais. Révoquer le relais dans la console le coupe aussitôt, et ses ressources deviennent injoignables : elles ne sont jamais jointes directement.

Détails techniques, modes avancés et API : [`relay-deployment.md`](./relay-deployment.md).
