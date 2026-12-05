# Serveur natif expérimental

Les nouvelles installations groupées démarrent SvelteKit sous Node 24 avec
SQLite et Stalwart. Cloudflare et Wrangler ne sont pas nécessaires à ce
parcours. Le backend Cloudflare reste disponible pour les déploiements Doota
existants ; il n’est pas automatiquement converti.

## Contrat de la première version fonctionnelle

- Composition, signature et chiffrement OpenPGP avant l'envoi sur l'appareil,
  y compris l'objet, les pièces jointes, les brouillons et la copie envoyée.
- Clés privées uniquement sur les appareils, export de secours chiffré et
  comparaison indépendante des empreintes des contacts.
- Stalwart et stockage final sur le serveur de l'installation. En présence
  d'un filtrage SMTP du fournisseur Internet, point d'accès réseau externe par
  WireGuard, avec IP publique, port 25 entrant/sortant et PTR vérifiés. Ce point
  d'accès ne doit pas terminer TLS SMTP ni devenir un serveur de boîtes mail.
- Webmail privé, par Tor avec clé d'accès ou par VPN ; aucun proxy web ou transport de courriels
  Cloudflare. DNS Cloudflare possible. Journaux minimaux sans contenu de mail
  ni secrets, contenus distants bloqués par défaut.
- Installation et configuration des composants automatisées, suivies de tests
  de livraison Internet, refus du relais, indisponibilité, reprise, restauration
  et déchiffrement réel sur l'appareil. Ces critères restent à terminer.

Les clés TLS, DKIM et WireGuard nécessaires aux serveurs sont distinctes des
clés privées OpenPGP. Ce contrat ne promet pas l'invisibilité des métadonnées
SMTP ni la confidentialité rétroactive d'un courriel reçu sans OpenPGP.

## Accès au webmail par Tor

`--web-access tor` crée une adresse `.onion` propre à l'installation. Aucun
compte ou enregistrement Cloudflare, port web, certificat web ou VPN n'est
nécessaire. Le SMTP garde séparément son transport, son DNS et son certificat.

```sh
node infra/server/install.mjs --domain VOTRE_DOMAINE --state STATE --web-access tor
```

Tor joint l'application par un socket Unix privé. Il est sur un réseau Docker
séparé, sans accès à Stalwart, au tunnel SMTP ou aux ports de l'application. Il
tourne sans privilège, sans SOCKS ni port de contrôle. Les routes d'ingress
SMTP sont refusées sur ce socket et restent réservées au loopback.

L'adresse seule ne suffit pas : Tor exige une **clé d'accès** x25519. Le
conteneur Tor ne reçoit que sa moitié publique et refuse de démarrer sans elle.
L'installateur vérifie l'adresse par le réseau Tor avec deux clients : celui qui
a la clé doit ouvrir `/login`, et l'autre doit être refusé précisément faute
d'autorisation. Si l'adresse répond sans clé, l'installateur arrête Tor.

Pour ouvrir le webmail :

1. Installer [Tor Browser](https://www.torproject.org/download/).
2. Sur le serveur, lire `STATE/tor/client/access-key.txt`. Ne pas partager ce fichier.
3. Ouvrir l'adresse de `STATE/setup-url.txt` et saisir la clé demandée. La
   mémoriser dans Tor Browser évite de la ressaisir à chaque session.
4. Utiliser le niveau de sécurité **Standard** : le chiffrement OpenPGP se fait
   en JavaScript. Les autres niveaux ne sont pas validés.

Tor Browser désactive les passkeys. En mode Tor seulement, les administrateurs
se connectent avec mot de passe et TOTP, sans passkey. Le TOTP reste
obligatoire ; conserver ses codes de secours. Les visiteurs Tor partagent la
même limite de tentatives, car leur adresse IP est inconnue.

### Une clé d'accès Tor par personne

La clé de `access-key.txt` est celle de l'administrateur ; ne pas la partager.
Chaque autre personne reçoit sa propre clé, que l'on peut retirer seule :

```sh
node infra/server/tor-access.mjs add NOM --state STATE
node infra/server/tor-access.mjs list --state STATE
node infra/server/tor-access.mjs revoke NOM --state STATE
```

`NOM` est une étiquette locale (minuscules, chiffres, tirets), jamais montrée
aux visiteurs. La clé est écrite dans `STATE/tor/client/NOM.key` et n'est jamais
affichée ; la remettre par un canal privé. Chaque ajout ou retrait redémarre Tor,
ce qui change aussi ses points d'introduction : une personne retirée ne peut plus
réutiliser ceux qu'elle connaissait. La commande vérifie ensuite par le réseau Tor
que la nouvelle clé ouvre `/login`, ou que la clé retirée est refusée. Retirer une
clé ne supprime pas le compte webmail de la personne. La clé de l'administrateur
ne peut pas être retirée, pour qu'au moins un client autorisé protège toujours
l'adresse.

**Tor Browser efface la clé OpenPGP, les contacts et les copies locales à sa
fermeture.** Enregistrer la clé privée chiffrée hors du navigateur et la
réimporter à chaque session. En mode Tor, l'interface bloque la publication de
la clé jusqu'à son export et sa confirmation. Elle ne peut pas vérifier que le
fichier a été conservé.

Pour une installation existante, ajouter `--backup-output` et `--recovery-key`.
Le passage à Tor est refusé s'il existe un utilisateur, car un changement
d'adresse séparerait les appareils de leurs clés. Le retour au VPN exige une
installation distincte. Un nouveau lancement conserve l'adresse et la clé.

La sauvegarde chiffrée contient l'identité `.onion`, la clé d'accès et
l'identifiant de l'image Tor (pas l'image elle-même). Une restauration garde la
même adresse : ne jamais démarrer la copie en même temps que l'original. Toute
personne qui obtient `STATE/tor` peut usurper l'adresse.

### Comptes et inscriptions

Aucun compte ne demande d'adresse courriel. À la création, le serveur tire au
hasard un **identifiant** de 10 caractères (lettres et chiffres sans `l`, `o`, `0`,
`1`). Il sert à la connexion et devient l'adresse `identifiant@domaine`. La
personne choisit seulement un **pseudo** et un mot de passe d'au moins
12 caractères. Le pseudo est placé dans les en-têtes chiffrés du message : seuls
les destinataires le voient, pas les serveurs SMTP.

Il n'existe aucune réinitialisation par courriel : l'identifiant s'affiche une
seule fois, et le mot de passe doit être conservé dans un gestionnaire. Le TOTP
reste obligatoire pour l'administrateur et ses codes de secours remplacent
l'application d'authentification.

Pour partager le serveur, ouvrir les inscriptions :

```sh
node infra/server/install.mjs --domain VOTRE_DOMAINE --state STATE --registration open
```

La page `/inscription` apparaît alors, avec un lien depuis la connexion.
`--registration closed` la retire ; c'est la valeur par défaut. Chaque compte
demande un **code d'invitation** à usage unique, valable 7 jours, que
l'administrateur crée dans *Administration → Installation → Invitations*. Le
code n'est affiché qu'une fois ; le serveur n'en garde qu'une empreinte SHA-256,
et un code non utilisé peut être retiré. En mode Tor, il
faut aussi remettre à chaque personne sa propre clé d'accès
(`tor-access.mjs add`). Tous les visiteurs
Tor partagent la même adresse : la limite est donc globale, 10 comptes par heure.
Les nouveaux comptes sont des membres simples, sans accès à l'administration.
Comme l'envoi externe n'accepte que du PGP/MIME, un membre ne peut écrire qu'aux
personnes dont il possède la clé publique.

Par défaut, un membre écrit **seulement aux adresses internes** du serveur.
L'administrateur peut ouvrir l'envoi vers d'autres serveurs, par exemple
d'autres serveurs PgMailCryP, dans *Administration → Installation → Envoi des
membres*. Le serveur applique ce choix à l'envoi, aux relances et aux messages
encore en file : refermer l'envoi bloque aussi ce qui n'est pas encore parti.
L'administrateur n'est jamais limité. L'envoi externe exige en plus
`--smtp-send on`. Tous les messages externes partent du domaine du serveur : un
membre qui abuse peut nuire à sa réputation.

Tor masque l'adresse IP du visiteur au serveur et celle du serveur au visiteur.
Il ne rend pas anonymes le domaine, le SMTP ou le VPS, et ne masque pas les
métadonnées des courriels. Le serveur fournit toujours le code web.

`apps/web/e2e/tor-access.mjs` teste le parcours complet sur une installation
jetable vide. Il utilise Firefox avec les réglages `.onion` de Tor Browser, pas
Tor Browser lui-même.

## Préparation de l'accès VPN

L'installateur natif accepte `--vpn-cidrs '10.253.25.0/24,fd42:1234::/64'`
avec HTTPS activé (plages d'exemple à remplacer par les adresses réelles des
pairs WireGuard). Cette option enregistre une politique `webAccess` privée
conservée lors des réinstallations et restaurations. Une liste vide (`--vpn-cidrs
''`) bloque tout accès web. Les plages publiques, loopback ou trop larges sont
refusées ; HTTPS reste obligatoire.

Le serveur contrôle l'adresse réseau du socket avant d'exécuter SvelteKit,
y compris pour la connexion, la configuration initiale et les API. Les
en-têtes de proxy ne peuvent pas autoriser une connexion. Le loopback n'est
pas une exception pour le webmail. Seuls les sondages `/healthz` et les deux
POST SMTP internes sur HTTP loopback restent accessibles ; les POST conservent
leur authentification applicative obligatoire.

Cette option **ne crée pas encore WireGuard** et ne publie aucun port. La
publication limitée à l'interface VPN, le routage qui conserve l'adresse du
pair et le pare-feu doivent être configurés ensemble par le futur parcours
réseau. Autoriser une plage privée ne prouve pas à lui seul l'identité VPN :
aucun réseau non fiable ni proxy ne doit pouvoir emprunter cette plage. Ne pas
activer ce contrôle sur l'instance principale avant d'avoir vérifié le tunnel
et un accès administrateur de secours.

Validation du contrôle réseau : les tests HTTPS sur une adresse privée réelle
sur le serveur de test acceptent le socket autorisé et refusent le loopback
avec des en-têtes falsifiés. Ce test utilise un gestionnaire factice ; il ne
valide pas encore un tunnel WireGuard ni l'accès VPN au webmail déployé.

## Persistance

Le dossier d’état contient `native/mail.sqlite`, ses fichiers WAL et les objets
dans `native/objects`. SQLite conserve les comptes, clés publiques, références
de messages chiffrés, sessions et travaux de livraison. Les objets sont écrits
dans des fichiers immuables avant l’enregistrement de leur référence. Les
travaux utilisent des baux renouvelables et des jetons empêchant un ancien
traitement d’acquitter une nouvelle tentative. Les échecs épuisés restent en
base pour diagnostic ; ils ne sont pas supprimés silencieusement.

Le pont conserve aussi ses reçus SQLite dans le dossier d’état. Stalwart possède
deux volumes Docker distincts pour sa configuration et ses données. Sauvegarder
seulement `mail.sqlite` ne sauvegarde donc pas l’installation complète. Une
copie brute pendant des écritures n’est pas une procédure de sauvegarde validée.

Les migrations SQL applicatives existantes sont appliquées avec contrôle des
clés étrangères et empreinte de leur historique. Un changement d’une migration
déjà appliquée arrête le démarrage. L’installateur refuse de changer le runtime
d’un ancien pilote sans conversion explicite et vérifiée.

### Stockage chiffré

Par défaut, l'état et les données de Stalwart sont écrits en clair sur le disque
du serveur ; le contenu des messages reste chiffré OpenPGP. `infra/server/vault.sh`
place toute l'installation dans un fichier LUKS2 qui n'est **jamais ouvert au
démarrage** :

```sh
ssh -t VOTRE_SERVEUR sudo PgMailCryP/infra/server/vault.sh create 20   # phrase de passe saisie deux fois
node infra/server/install.mjs --domain VOTRE_DOMAINE --state /srv/pgmailcryp/state \
  --volume-dir /srv/pgmailcryp/volumes --web-access tor ...
node infra/server/maintenance.mjs keygen --output /srv/pgmailcryp/keys/recovery.key
ssh -t VOTRE_SERVEUR sudo PgMailCryP/infra/server/vault.sh encrypt-swap   # une fois
```

`--volume-dir` met les données de Stalwart dans le coffre, à côté de l'état mais
hors du dossier monté par l'application. Ce choix est fixé à la première
installation.

Après chaque redémarrage du serveur, les services restent arrêtés : le point de
montage vide est immuable, donc Docker ne peut y créer aucun dossier et refuse de
les lancer. Pour les démarrer :

```sh
ssh -t VOTRE_SERVEUR sudo PgMailCryP/infra/server/vault.sh unlock
```

`lock` arrête les services et referme le coffre ; `status` indique son état.
Pendant la coupure, les serveurs expéditeurs réessaient pendant plusieurs jours.
Garder une copie de la clé de récupération **hors du serveur** : sans elle, les
sauvegardes chiffrées sont illisibles. Une phrase de passe perdue rend le coffre
irrécupérable.

Ce chiffrement protège un serveur éteint ou un disque volé. Il ne protège pas un
serveur en marche dont un attaquant prend le contrôle : la protection des
messages repose alors sur les clés OpenPGP gardées sur les appareils.

### Entretien quotidien

`infra/server/routine.sh` renouvelle les certificats, fait une sauvegarde
chiffrée chaque nuit, en teste une par semaine en l’ouvrant et vérifie chaque
semaine les nouvelles versions de Stalwart, Node et Tor. Il ne fait rien tant
que le coffre est fermé. Pour l'installer, donner un lien stable vers le dossier
source, **hors du coffre**, que la mise à jour déplace :

```sh
ln -sfn ~/pgmailcryp-source-VERSION ~/pgmailcryp-current
cd ~/pgmailcryp-current && sudo infra/server/routine.sh alert-setup https://ntfy.sh/UN-SUJET-LONG-ET-ALEATOIRE
sudo infra/server/routine.sh install ~/pgmailcryp-current
infra/server/routine.sh status
```

- **Sauvegarde :** `MOUNT/backups/auto-*.pgm`, chiffrée avec la clé de
  récupération ; les 7 plus récentes sont gardées (`PGMAILCRYP_BACKUP_KEEP`).
  Les services s'arrêtent environ une minute pendant la copie.
- **Copie hors du serveur :** `infra/server/routine.sh offsite-setup
  utilisateur@hôte:dossier` (en SSH interactif) crée une clé réservée, fait
  confirmer l’empreinte SSH de la machine distante, affiche la ligne
  `authorized_keys` à y ajouter (`restrict`, compte dédié conseillé) et teste une
  copie. L'archive part déjà chiffrée ; la clé de récupération ne quitte jamais
  le coffre : en garder aussi une copie hors ligne.
- **Test de restauration :** chaque semaine (`maintenance.mjs verify-backup`).
- **Certificat :** sans jeton, la routine signale seulement l'expiration à moins
  de 30 jours. Avec `MOUNT/keys/cloudflare-acme.token` (chmod 600), un jeton
  Cloudflare limité à *Zone → DNS → Modifier* sur la seule zone du courriel,
  `certbot renew` publie lui-même l'enregistrement `_acme-challenge`, le retire
  après validation, puis installe la nouvelle paire dans Stalwart
  (`smtp-receive.mjs renew-certificate`) et, s’il est activé, dans l’annuaire de
  clés (`wkd.mjs renew-certificate`).

### Installation guidée

`node infra/local/wizard.mjs` pose les questions (dossier d’état, domaine,
Tor ou VPN, transport SMTP avec test du port 25 sortant, inscriptions, quota),
montre la mémoire et le disque disponibles, affiche la commande exacte de
l’installateur et ne la lance qu’après « oui ». Il liste ensuite les étapes
restantes : VPS, DNS, sauvegardes, clés Tor, diagnostic.

### Disque plein et quotas

Le courrier reçu est refusé TEMPORAIREMENT (452) dans la transaction SMTP quand
le disque a moins de 1 Gio ou 3 % libres, ou quand une boîte dépasse son quota
(`--mailbox-quota-mb`, 2048 Mio par défaut, 0 = illimité, gardé lors des mises
à jour) : l’expéditeur réessaie pendant des jours, rien n’est accepté puis
renvoyé. Les brouillons et envois sont refusés sur un disque presque plein. La
boîte affiche son occupation à partir de 80 %. La corbeille se vide seule après
30 jours.

### Diagnostic et alertes

```sh
node ~/pgmailcryp-current/infra/server/doctor.mjs          # --json, --offline
```

`doctor` vérifie le coffre, chaque service, la santé de l’application, les
ports publiés (aucun port web en mode Tor), le DNS (MX, A, PTR, SPF, DMARC,
DKIM), l’écouteur SMTP public derrière le tunnel, les certificats, Tor et ses
clients autorisés, l’âge des sauvegardes, la copie hors site, le test de
restauration, l’espace disque, les minuteries, l’annuaire de clés et les mises
à jour disponibles. Il ne modifie rien. Depuis une connexion où le port 25
sortant est bloqué, la réception Internet ne peut pas être testée de
l’extérieur : `doctor` vérifie l’écouteur à l’adresse du tunnel et le tunnel
lui-même ; un vrai message reste la preuve finale.

Le moniteur (`pgmailcryp-monitor.timer`, toutes les 15 minutes, lancé depuis le
lien source hors du coffre) envoie une alerte au format ntfy à l’adresse donnée
à `alert-setup` quand un contrôle passe en échec ou en avertissement, quand il
se rétablit, et rappelle chaque jour un problème qui dure : coffre resté fermé
après un redémarrage, certificat non renouvelé (moins de 21 jours), disque
rempli à 85 %, sauvegarde de plus de 30 heures, copie hors site ou test de
restauration arrêtés, service ou minuterie en échec, mise à jour disponible.
Les messages ne contiennent que le nom du contrôle et une raison courte, jamais
de contenu, d’adresse ni de secret. Un second argument facultatif
(`alert-setup URL URL_PULSATION`) appelle à chaque passage un service de
surveillance externe (par exemple healthchecks.io) : son silence signale un
serveur éteint ou une minuterie arrêtée, ce qu’aucune alerte locale ne peut
faire.

### Mises à jour de Stalwart, Node et Tor

`node infra/server/versions-check.mjs --state STATE` compare les versions
fixées (`infra/local/versions.json`, paquet `tor` de l’image) aux versions
publiées (GitHub de Stalwart, index nodejs.org, archive Debian pour Tor), sans
rien envoyer sur l’installation, et signale les correctifs de sécurité. Mettre
à jour = changer l’épinglage dans une nouvelle version du code, puis
`maintenance.mjs upgrade` (qui passe d’abord le préflight).

### Annuaire de clés (WKD) et Autocrypt

Chaque message envoyé porte un en-tête `Autocrypt` avec la clé publique de
l’expéditeur (jamais une clé révoquée) : les logiciels OpenPGP des
correspondants l’apprennent en recevant le message. Pour qu’on trouve aussi la
clé **avant** tout échange, l’annuaire WKD (méthode avancée,
`https://openpgpkey.DOMAINE`) publie la clé de chaque boîte personnelle, et les
clés révoquées comme révoquées. C’est un écouteur séparé, en lecture seule,
qui ne sert que des fichiers de clés publiques : ni le webmail, ni une route
de l’application, ni un mandataire. Il exige une adresse publique (transport
direct ou VPS) :

```sh
node infra/server/wkd.mjs enable --state STATE --cert FULLCHAIN --key CLE   # certificat couvrant openpgpkey.DOMAINE (un *.DOMAINE convient)
node infra/local/install.mjs --domain DOMAINE --port PORT --state STATE   # ajoute l’écouteur
node infra/server/wkd.mjs check --domain DOMAINE
```

Puis publier `openpgpkey.DOMAINE A IP_PUBLIQUE` (DNS seulement). En mode VPS,
ajouter `"wkd": true` à `/etc/pgmailcryp/smtp-tunnel.json` sur le VPS et
redémarrer `pgmailcryp-smtp-edge` : le VPS transmet alors aussi le port 443,
uniquement vers l’annuaire. `wkd.mjs disable` le retire.

### MTA-STS (TLS obligatoire à la réception)

Le même écouteur peut servir la politique MTA-STS (RFC 8461) à
`https://mta-sts.DOMAINE/.well-known/mta-sts.txt`. Elle dit aux serveurs
d’envoi d’exiger TLS avec un certificat valide pour `smtp.DOMAINE`, au lieu de
retomber sur du SMTP en clair si quelqu’un retire `STARTTLS` en chemin. Le
fichier est public et statique ; rien d’autre n’est servi sous ce nom.

```sh
node infra/server/wkd.mjs mta-sts --state STATE --mode enforce   # ou testing ; none pour retirer
node infra/local/install.mjs --domain DOMAINE --port PORT --state STATE
```

Publier ensuite `mta-sts.DOMAINE A IP_PUBLIQUE`, vérifier que la politique
répond (`wkd.mjs check`), **puis** le TXT `_mta-sts.DOMAINE` que la commande
affiche (`v=STSv1; id=…`). Chaque appel change l’`id`, ce qui fait relire la
politique. En `enforce`, un certificat SMTP expiré bloque la réception : le
renouvellement automatique (`routine.sh`) et `doctor` le surveillent. Pour
revenir en arrière : `--mode none`, nouvel `id`, attendre `max_age`
(1 jour par défaut), puis retirer les enregistrements.

TLS-RPT n’est pas publié, et DMARC n’a pas de `rua` : ces rapports arrivent
en courriel non chiffré, que l’installation refuse.

### Empreinte du code du webmail

Le code qui ouvre les clés vient du serveur. Chaque construction publie la liste
SHA-256 des fichiers servis au navigateur dans `/pgmailcryp-client.json`, et une
politique CSP stricte n’autorise que ces scripts (aucun script externe ni
`eval`, WebAssembly seulement pour Argon2). La page de connexion et
*Sécurité* affichent l’empreinte, vérifient que chaque script chargé figure
dans la liste et préviennent quand l’empreinte change sur cet appareil.
La construction est reproductible : le nom de version vient d’un SHA-256 des
sources (pas de l’heure), donc la même source donne la même empreinte. Pour
vérifier indépendamment, sur une autre machine avec Docker, reconstruire la
même version avec le même Dockerfile et comparer :

```sh
docker build -f infra/server/Dockerfile -t pgmailcryp-verif .
docker run --rm --entrypoint cat pgmailcryp-verif apps/web/build-node/client/pgmailcryp-client.json > local.json
torsocks curl -o distant.json http://ADRESSE.onion/pgmailcryp-client.json
node -e 'const [a,b]=process.argv.slice(1).map(f=>require(require("path").resolve(f)).digest);console.log(a===b?"identique":"DIFFÉRENT",a,b)' local.json distant.json
```

Avec une construction locale (`apps/web/build-node/client`),
`node apps/web/scripts/client-manifest.mjs compare apps/web/build-node/client distant.json`
liste les fichiers qui diffèrent.

Limite assumée : un serveur malveillant peut aussi mentir sur la liste. Seule la
comparaison avec une construction indépendante, depuis le code publié, a valeur
de preuve, tant qu’aucun client vérifiable séparément n’existe.

## Tunnel SMTP persistant

L'installateur accepte `--smtp-tunnel-profile CHEMIN_PRIVE` pour un profil
d'origine validé par `infra/server/smtp-tunnel.mjs`. Préparer sa clé WireGuard
dans `STATE/network/smtp.key`, fichier ordinaire privé (0600), généré sur le
serveur d'installation. Le profil et les clés restent hors de Git.

Le conteneur `tunnel` partage uniquement l'espace réseau de l'installation.
Il configure WireGuard, les routes SMTP et le pare-feu avant le démarrage de
l'application, du pont et de Stalwart. Son contrôle de santé vérifie les règles
réelles du noyau ; une interface perdue ou des règles modifiées déclenchent une
réparation. Son arrêt conserve les filtres et la route de secours inaccessible.
Ce contrôle ne prouve pas que le VPS ou Internet est joignable.

Sur une installation existante, changer ce profil exige `--backup-output` et
`--recovery-key`. La sauvegarde précède la configuration et tous les conteneurs
partageant le réseau sont recréés ensemble, sans suppression des volumes.
La sauvegarde inclut l'identité WireGuard et l'identifiant immuable de l'image
du tunnel. Conserver cette image avec celle de l'application pour restaurer
ailleurs. Une restauration reste arrêtée : ne jamais démarrer simultanément
deux installations portant la même identité WireGuard face au même pair.

Cette étape ne crée pas le VPN d'accès web, ne publie pas de DNS et n'ouvre pas
le port SMTP de Stalwart. L'installation demeure en mode de test isolé jusqu'à
la validation du parcours Internet complet.

## Préparation de la réception SMTP Internet

Le module `infra/server/stalwart-inbound.mjs` prépare le listener SMTP sur
l'adresse privée du tunnel (mode VPS) ou dans l'espace réseau du conteneur,
publié sur la seule adresse choisie du serveur (mode direct). Il exige un certificat publiquement reconnu et
un contrôle réel du hook authentifié des destinataires avant de modifier
Stalwart. Le TLS se termine dans Stalwart. Les connexions sans STARTTLS ne
peuvent pas dépasser MAIL FROM ; certains anciens expéditeurs sans TLS ne
pourront donc pas livrer. Le port 25 n'annonce pas d'authentification SASL.

Seules les adresses actives du domaine possédant une clé OpenPGP utilisable
sont acceptées. Une clé manquante ou un hook indisponible produit un refus
temporaire ; les inconnus et le relais vers d'autres domaines sont refusés.
L'identifiant du certificat est conservé dans un fichier privé pour permettre
son renouvellement sans créer de doublon. Ce module n'obtient pas lui-même
les certificats, ne choisit pas le transport sortant et ne publie pas de MX.
L'installateur l'utilise avec `--smtp-receive on`, puis contrôle le vrai serveur :
voir [l'ouverture de la réception](internet-smtp.md#ouvrir-ou-fermer-la-réception).

Le test explicite `infra/server/stalwart-inbound.integration.mjs` utilise une
installation jetable et des images locales immuables. Il exige les variables
privées `PGMAILCRYP_SMTP_TEST_PROFILE`, `PGMAILCRYP_SMTP_TEST_CERT`,
`PGMAILCRYP_SMTP_TEST_KEY`, `PGMAILCRYP_SMTP_TEST_APP_IMAGE` et
`PGMAILCRYP_SMTP_TEST_TUNNEL_IMAGE`. Le profil de test reprend les noms couverts
par le certificat fourni ; son endpoint WireGuard est remplacé par une adresse
de documentation, sans pair réel. Le test couvre STARTTLS avec validation
publique, le refus du SMTP clair, les destinataires connus/inconnus/sans clé,
le refus du relais, la panne du hook et la réutilisation du certificat. Il
n'envoie aucun DATA et ne remplace pas une livraison Internet complète.

## Limites actuelles

- Par défaut : HTTP ou HTTPS sur une adresse locale, aucun SMTP public ni DNS
  configuré. La réception SMTP est activable explicitement ; les envois de
  l'application restent limités au domaine de l'installation.
- Sauvegarde/restauration groupée disponible : voir
  [la procédure de récupération](backup-restore.md). Les images Docker doivent
  être conservées séparément pour une reprise sur une autre machine.
- Migration depuis Wrangler à terminer.
- Courriels transactionnels raccordés au Stalwart groupé avec authentification
  sur loopback. Les tests SMTP locaux couvrent les destinataires cachés, les
  refus temporaires et définitifs, y compris les livraisons partielles.
  L'installation isolée limite aussi leurs destinataires au domaine de test,
  dans To, Cc et Bcc. Une absence de configuration provoque une erreur explicite.
- Anciennes versions d’objets conservées : collecte des fichiers inutilisés,
  quotas et gestion du disque plein à compléter.
- Les opérations conditionnelles du stockage objet ne sont pas implémentées ;
  elles échouent explicitement. Les chemins actuellement utilisés n’en dépendent
  pas.
- HTTPS intégré disponible : voir [la procédure HTTPS](https.md). Certificats
  publics automatiques et transport SMTP Internet restent à valider avant
  ouverture publique.

Ce changement de runtime n’étend pas les garanties OpenPGP : le serveur voit
toujours le SMTP ordinaire entrant avant chiffrement et les métadonnées de
routage. Les anciens messages, boîtes partagées et chemins Doota non remplacés
ne bénéficient pas du parcours expérimental. Les clés privées restent sur les
appareils. Ce jalon ne constitue pas une garantie globale de zero-access.

## Vérifications reproductibles

```sh
pnpm check
pnpm test
pnpm --filter @pgmailcryp/server check
node --test infra/local/render.test.mjs
```

Les tests natifs appliquent les migrations réelles, vérifient les requêtes
Drizzle, les transactions, les fichiers binaires, l’expiration des sessions et
la reprise des travaux après réouverture. Le parcours navigateur explicite
`apps/web/e2e/pgmailcryp.mjs` doit être lancé contre une installation jetable,
avec ses identifiants de test privés et un navigateur local. Il teste les
signatures, les pièces jointes et les réponses/transferts livrés par SMTP.

Validation effectuée le 27 novembre 2026 : construction Docker native et
installation groupée avec Stalwart, puis parcours Firefox complet via un
tunnel SSH. Après redémarrage de l’application, du pont et de Stalwart, les
empreintes des comptes, autorisations, clés publiques, messages et références
d’objets étaient identiques ; chaque fichier référencé correspondait à son
empreinte et `PRAGMA quick_check` renvoyait `ok`. Ce contrôle de redémarrage ne
remplace pas un test de restauration d’une sauvegarde complète.

Validation du 29 novembre 2026 : mise à jour d'une installation HTTPS isolée,
avec sauvegarde chiffrée préalable. Les neuf tables contrôlées (comptes,
autorisations, clés publiques, messages, brouillons et références d'objets)
conservaient leurs effectifs et leurs empreintes après remplacement de l'image.
L'adaptateur transactionnel déployé a ensuite soumis et livré un message via
Stalwart réel, tout en refusant les destinataires externes dans To, Cc et Bcc.
Le parcours Firefox complet a passé après mise à jour : connexion des deux
comptes jetables, envoi chiffré, signatures vérifiées, pièce jointe binaire
intacte, réponse et transfert. Les clés privées sont restées sur l'appareil.
