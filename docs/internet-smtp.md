# Préparer une installation pour SMTP Internet

Stalwart est le serveur SMTP de l’installation. Il peut fonctionner sur la même
machine que PgMailCryP : réception, file durable, envoi, nouvelles tentatives et
signature DKIM. Un relais ou un VPS n’est pas une dépendance obligatoire. La
connexion Internet de la machine doit cependant permettre le transport choisi.

## Choisir le transport : port 25 de la box ou VPS

| | Direct (`direct`) | VPS externe (`vps`) |
| --- | --- | --- |
| Box et routeurs | TCP 25 redirigé jusqu'au serveur | aucun port à ouvrir |
| Fournisseur Internet | port 25 permis en entrée **et** en sortie, IPv4 publique | aucune exigence sur le port 25 |
| PTR | à obtenir du fournisseur Internet | réglé chez l'hébergeur du VPS |
| Coût | aucun serveur externe | location du VPS |
| Courriels, TLS, clés | sur le serveur de l'installation | identique : le VPS transporte des paquets chiffrés par WireGuard, sans terminer TLS |

Les métadonnées SMTP et les éventuels échanges sans TLS restent visibles pour
le réseau traversé, donc aussi pour l'hébergeur du VPS. Le listener de réception
exige TLS avant `MAIL FROM` dans les deux modes. Une adresse IP résidentielle,
même avec le port 25 ouvert, peut être refusée par certains destinataires ;
une IPv4 fixe et un PTR cohérent sont nécessaires pour une livraison fiable.

Dans un terminal, une **nouvelle** installation mesure le port 25 sortant puis
demande de choisir entre direct, VPS et test local. Le mode direct est refusé si
ce port est bloqué ou si le test est indéterminé. Sans terminal interactif, le
mode local est conservé, sauf choix explicite. Les deux modes Internet exigent
HTTPS dès la première installation ([procédure](https.md)).

```sh
# Direct : adresse IPv4 du serveur sur le réseau local
node infra/server/install.mjs --domain example.net --https \
  --smtp-mode direct --smtp-bind 192.168.1.20

# VPS
node infra/server/install.mjs --domain example.net --https \
  --smtp-mode vps --vps-ip 203.0.113.10 --vps-interface ens3 \
  --vps-public-key CLE_PUBLIQUE_DU_VPS
```

Sur une installation existante, changer de mode ou de profil exige aussi
`--backup-output` et `--recovery-key`. Le transport précédent est alors retiré ;
les volumes et la clé WireGuard du serveur sont conservés. Sans option, une
réinstallation garde le mode en place. Pour restaurer une sauvegarde en mode
direct sur un serveur ayant une autre adresse, ajouter `--smtp-bind` à la
commande de restauration.

### Tester le port 25 avant d'installer

```sh
node infra/server/smtp-probe.mjs outbound
```

`open` : au moins un grand fournisseur a répondu. `filtered` : le SMTP sur le
port 587 répond, mais pas le port 25. `unknown` : impossible de conclure. La
sonde lit seulement la bannière de serveurs Google, Microsoft et Yahoo, sans
envoyer de commande SMTP ni de courriel. Elle ne désigne pas l'équipement qui
bloque et **ne prouve rien sur le port 25 entrant**.

Pour l'entrée, créer la redirection dans la box (et chaque routeur), puis lancer
sur le serveur, tant que rien n'utilise ce port :

```sh
sudo node infra/server/smtp-probe.mjs listen --bind 192.168.1.20
```

Exécuter ensuite la commande `inbound` affichée **depuis un autre réseau**. Son
code unique prouve que c'est ce serveur qui a répondu. Depuis la maison, le
bouclage NAT peut donner un faux succès. L'écoute s'arrête après cinq minutes.

### Préparer le VPS

Utiliser un VPS **dédié** (Debian 13 conseillé). L'installateur affiche la
commande qui crée la clé du VPS ; seule sa clé publique est à fournir. Il écrit
ensuite `network/vps` dans le dossier d'état, sans aucune clé privée. Copier ce
dossier sur le VPS et y exécuter `sudo sh install.sh` : profil, pare-feu,
réglages noyau et services persistants sont installés ensemble.

Ce pare-feu refuse les autres connexions entrantes vers le VPS. Si SSH n'utilise
pas le port 22, passer `--vps-ssh-port` à l'installateur avant de copier le
dossier, et vérifier une seconde connexion SSH avant de fermer la première.
Autoriser aussi ces ports dans un éventuel pare-feu de l'hébergeur.

Le choix prépare le réseau mais **n'ouvre pas la réception** : le listener, le
MX et le SPF restent retenus. En mode direct, une redirection sans listener ne
reçoit donc aucun courriel.

### Ouvrir ou fermer la réception

Relancer l'installateur avec le profil privé décrit plus bas et un certificat
publiquement reconnu pour `smtpHostname` (chaîne complète, clé `chmod 600`) :

```sh
node infra/server/install.mjs --domain example.net --state /CHEMIN/ETAT \
  --smtp-receive on --internet-profile /CHEMIN_PRIVE/profile.json \
  --smtp-cert /CHEMIN_PRIVE/fullchain.pem --smtp-key /CHEMIN_PRIVE/privkey.pem
```

Sur une installation existante, sauvegarder d'abord ([procédure](backup-restore.md)).
Le profil, le certificat et leur accord avec le transport choisi sont contrôlés
**avant** toute modification. Après l'ouverture, l'installateur interroge le
vrai serveur : expéditeur refusé sans TLS, certificat attendu, aucune
authentification annoncée et relais refusé. Si un contrôle échoue, le listener
est retiré et Stalwart redémarré ; si cette fermeture ne peut pas être
confirmée, la commande pour arrêter Stalwart est affichée.

Les réglages sont conservés dans `smtp-receive`, dans le dossier d'état et ses
sauvegardes. Une réinstallation ferme brièvement la réception puis la rouvre ;
un certificat expiré bloque la commande avant toute modification.
`--smtp-receive off` ferme la réception. Passer au transport local exige cette
option. **Retirer ou adapter le MX avant une fermeture durable** : les serveurs
expéditeurs réessaient pendant une durée limitée.

Cette étape ne publie pas le MX ou le SPF et n'active pas l'envoi externe de
l'application. Si la livraison d'un message déjà accepté échoue définitivement,
Stalwart peut néanmoins tenter d'envoyer un avis d'échec à son expéditeur.

### Préparer puis ouvrir l'envoi externe

L'envoi externe est **fermé par défaut**. Le pont limite alors les destinataires
au domaine installé. Dans Stalwart, la route externe pointe vers un port
loopback fermé : un message qui y parvient quand même reste en attente, sans
contact avec un MX. Cette route doit être réouverte avant l'expiration de la
file d'attente pour qu'il parte.

Les commandes ci-dessous supposent que la réception est déjà ouverte : les avis
d'échec reviennent par SMTP. Ajouter `--port` si l'installation utilise un port
différent.

```sh
# 1. Créer la clé DKIM et la liste DNS. Rien ne part.
node infra/server/install.mjs --domain VOTRE_DOMAINE --state STATE --smtp-send prepare
```

2. Publier à la main les enregistrements de `STATE/smtp-send/dns.json` : A, SPF,
   DKIM, DMARC et MX, **sans proxy Cloudflare**. Le PTR se règle chez l'hébergeur.
   Publier le MX seulement quand la réception fonctionne depuis Internet et qu'une
   boîte a une clé OpenPGP publiée : sinon, les courriels sont refusés ou différés.
   Ne pas remplacer un MX ou un SPF existant sans vérifier les services déjà utilisés.

```sh
# 3. Vérifier, puis ouvrir.
node infra/server/install.mjs --domain VOTRE_DOMAINE --state STATE --smtp-send on
```

Avant toute modification, `on` exige que deux résolveurs publics différents
voient chacun les enregistrements attendus : un seul A, aucun AAAA, un seul MX,
un seul SPF avec l'adresse publique et terminé par `-all` ou `~all`, la bonne clé
DKIM, un seul DMARC et le bon PTR. Il exige aussi un port 25 sortant ouvert
**depuis le réseau des conteneurs de courriel** (donc par le tunnel en mode VPS).

Une fois l'envoi ouvert :

- Le pont retire la limite de destinataires, mais n'accepte toujours que du
  **PGP/MIME valide**. L'ancien éditeur lisible par le serveur et les courriels
  automatiques (invitations, réinitialisations) restent limités au domaine.
- Les messages sont signés par DKIM et exigent un TLS vérifié. Ils restent en
  attente si le serveur du destinataire ne le propose pas, puis échouent à
  l'expiration. Il n'y a pas de repli en clair.
- L'adresse, la date, la taille et les autres métadonnées SMTP restent visibles.
- « Accepté » dans l'interface veut dire accepté par Stalwart, pas livré. Les
  avis d'échec reviennent dans la boîte, puis sont chiffrés avant stockage.

À chaque nouveau lancement, le pont reste arrêté jusqu'au rétablissement de
DKIM et de la route TLS. Si cette étape échoue, la route est refermée et le pont
reste arrêté : les courriels attendent dans les files. Corriger l'erreur et
relancer, ou utiliser `--smtp-send off`. Fermer l'envoi conserve la clé DKIM
pour ne pas changer son DNS. Pour fermer aussi la réception, utiliser
`--smtp-send off --smtp-receive off` ensemble.

Dans tous les modes, l'installateur désactive les rapports automatiques DMARC,
TLS, DKIM et SPF de Stalwart, ainsi que l'analyse des rapports reçus. Ils
révéleraient à des tiers des métadonnées sur les courriels reçus.

### Renouveler le certificat SMTP

PgMailCryP n'obtient pas lui-même le certificat. Après son renouvellement :

```sh
node infra/server/smtp-receive.mjs renew-certificate --state /CHEMIN/ETAT \
  --smtp-cert /CHEMIN_PRIVE/fullchain.pem --smtp-key /CHEMIN_PRIVE/privkey.pem
```

Cette commande peut servir de `--deploy-hook` à Certbot. Elle refuse de
s'exécuter pendant une sauvegarde, remplace la paire en une seule opération,
redémarre Stalwart et refait les contrôles. Si l'application est indisponible
avant l'application du certificat, la réception en place n'est pas modifiée ;
relancer alors la commande. Un certificat obtenu par **validation DNS manuelle ne
se renouvelle pas tout seul** : configurer une méthode DNS automatique avec un
jeton limité à la zone, ou prévoir le renouvellement avant l'expiration. Cette
commande ne change pas le certificat HTTPS du webmail, même s'il est identique.

### Test de réception sur installations jetables

`infra/server/smtp-receive.integration.mjs` utilise les mêmes variables privées
que le test décrit dans [le serveur natif](native-server.md). Pour chaque mode,
il lance le vrai installateur, envoie des messages au port 25 avec STARTTLS,
vérifie leur stockage chiffré et les déchiffre avec une clé jetable gardée en
mémoire. Il teste aussi la relance, le renouvellement et la fermeture. Le mode
direct publie sur l'adresse interne de Docker. Il n'a ni pair WireGuard réel ni
trafic Internet : il **ne remplace pas** un test depuis Internet. Il ne recherche
pas d'éventuelles traces des messages dans le stockage interne de Stalwart.

Validé le 30 novembre 2026 avec Stalwart 1.2.1 pour les modes VPS et direct.

## Configuration privée par installation

Conserver ce profil hors du dépôt, dans un dossier privé. Chaque administrateur
fournit son propre domaine et ses propres adresses :

```json
{
  "version": 1,
  "domain": "example.net",
  "webOrigin": "https://mail.example.net",
  "smtpHostname": "smtp.example.net",
  "dkimSelector": "pgmailcryp-rsa-1",
  "publicIPv4": "203.0.113.10",
  "publicIPv6": null,
  "outbound": { "mode": "direct" },
  "cloudflare": { "zoneId": null }
}
```

L’adresse ci-dessus est réservée à la documentation : la remplacer par l’adresse
publique vérifiée de l’installation. Une adresse WAN privée, derrière une autre
box, n’est pas une adresse à publier dans le DNS.

```sh
node infra/server/internet-profile.mjs plan \
  --profile /CHEMIN_PRIVE/profile.json \
  --dkim-key /CHEMIN_PRIVE/dkim/rsa.key > /CHEMIN_PRIVE/plan.json
```

Cette commande crée ou réutilise une clé DKIM RSA de 2048 bits, privée, et produit
un **brouillon** DNS et Stalwart. Elle ne publie rien dans Cloudflare, ne modifie
aucun routeur et n’active pas les routes Internet. La clé DKIM appartient au
transport SMTP ; elle est distincte des clés privées OpenPGP des utilisateurs.
Le plan contient seulement sa clé publique.

Sur une installation de test du même domaine, la préparation Stalwart peut être
vérifiée sans sélectionner la nouvelle route :

```sh
node infra/server/stalwart-internet.mjs stage \
  --url http://127.0.0.1:18809 \
  --credentials /CHEMIN/ETAT/stalwart-admin.json \
  --profile /CHEMIN_PRIVE/profile.json \
  --dkim-key /CHEMIN/ETAT/dkim/rsa.key
```

Cette étape crée la clé de signature dans Stalwart, prépare la route et sa
politique TLS, et active la signature des messages authentifiés du domaine.
Elle vérifie que la stratégie de routage reste inchangée et refuse de modifier
une installation utilisant déjà la route Internet gérée. Elle ne publie aucun
DNS et ne retire pas les restrictions de destinataires du pont de test.

Le brouillon distingue les enregistrements préparables du MX et du SPF qui
doivent attendre la vérification du transport. Pour un relais, le SPF doit être
fourni par son opérateur : le programme ne devine aucun `include:`.

## Accès réseau direct

Pour recevoir directement du courrier, le port **TCP 25 public** doit parvenir
à Stalwart. Une redirection du routeur vers un port fermé sur la machine ne
suffit pas : il faut aussi un listener SMTP correctement configuré, le pare-feu
de la machine et la publication Docker adaptés.

Avec plusieurs routeurs, vérifier chaque traduction d’adresse. Par exemple,
une box fournisseur peut attribuer une adresse WAN privée au routeur interne.
Il faut alors vérifier le passage du port sur les deux appareils, ou utiliser
un mode de connexion approprié fourni par l’opérateur. Ne pas activer une DMZ
générale pour remplacer une redirection limitée au port nécessaire.

L’envoi direct vers les MX des destinataires utilise également le TCP 25.
L’ouverture d’un port entrant n’annule pas un filtrage sortant du fournisseur.
Le port 587 sert à soumettre du courrier à un serveur qui le relaie ensuite ;
sa disponibilité ne prouve pas que l’envoi direct est possible.

Avant de publier le MX, vérifier depuis un réseau extérieur : réception SMTP,
STARTTLS, refus du relais non authentifié vers un domaine tiers, destinataires
autorisés et conservation des livraisons lors d’une indisponibilité du pont.
Vérifier séparément l’envoi direct, le PTR et sa correspondance avec le nom
SMTP. Un échec de connexion vers deux destinations indique un problème à
diagnostiquer ; il ne prouve pas à lui seul quel équipement filtre le trafic.

### Tunnel SMTP pour une connexion résidentielle filtrée

`infra/server/smtp-tunnel.mjs` configure un tunnel **réseau IPv4** dédié au SMTP.
Il ne lance aucun serveur de courrier sur le VPS et ne termine pas TLS. Le côté
`edge` conserve les adresses sources en DNAT et traduit seulement le SMTP sortant
vers son IP publique. Le côté `origin` utilise une table de routage séparée pour
le TCP 25 et les réponses provenant de son adresse WireGuard. Une route
inaccessible de secours et un filtre de sortie restent en place si l'interface
disparaît. Le filtre couvre aussi les tentatives TCP 25 en IPv6 ; ne publier
aucun AAAA SMTP avant d'avoir configuré et testé un transport IPv6 complet.

Le tunnel SMTP ne donne aucun accès au webmail. Celui-ci nécessite une interface
VPN distincte et sa propre politique d'accès. Les deux pairs refusent les
nouveaux échanges WireGuard qui ne correspondent pas au transport SMTP autorisé.
Aucune redirection de port résidentielle n'est nécessaire : le côté origin
initie la connexion UDP et maintient le passage NAT toutes les 25 secondes.

Générer une clé **sur chaque machine** ; seule la clé publique est affichée :

```sh
node infra/server/smtp-tunnel.mjs keygen --key-file /CHEMIN_PRIVE/smtp.key
```

Profil privé d'exemple pour le VPS, détenu par l'utilisateur qui exécutera la
commande, avec permissions `600` :

```json
{
  "version": 1,
  "role": "edge",
  "publicIPv4": "203.0.113.10",
  "publicInterface": "ens3",
  "edgeAddress": "10.253.25.1",
  "originAddress": "10.253.25.2",
  "port": 51820,
  "peerPublicKey": "REMPLACER_PAR_LA_CLE_PUBLIQUE_ORIGIN"
}
```

Pour origin, utiliser `role: "origin"`, la clé publique du VPS, et omettre
`publicInterface`. Adapter les adresses à chaque installation. Examiner le
résultat de `plan --profile /CHEMIN_PRIVE/tunnel.json` avant d'exécuter `up`.
Le dossier `network/vps` généré par l'installateur automatise cette étape sur le
VPS. Les dépendances Linux sont Node, `iproute2`, `nftables` et `wireguard-tools`.
La commande vérifie les sysctls attendus sans les modifier globalement :
`net.ipv4.conf.all.rp_filter=0`, `net.ipv4.conf.default.rp_filter=0` et, sur le
VPS seulement, `net.ipv4.ip_forward=1`.

```sh
sudo node infra/server/smtp-tunnel.mjs up \
  --profile /CHEMIN_PRIVE/tunnel.json --key-file /CHEMIN_PRIVE/smtp.key
```

**Le côté origin doit impérativement s'exécuter dans l'espace réseau Docker de
l'application**, avec `--application-namespace` et les capacités réseau nécessaires,
pas sur le réseau principal du serveur hébergeant d'autres services. Ne pas
exécuter les deux rôles sur la même machine ou dans le même espace réseau. Les
priorités 11825/11826, la table 51825 et l'interface `pgsmtp0` sont réservées à
ce composant. Une priorité occupée par une règle différente est refusée.

Les tables nftables `pgmailcryp_smtp` et `pgmailcryp_smtp_nat` appartiennent à ce
composant. Leur remplacement est transactionnel ; aucune table tierce n'est
supprimée. Le pare-feu général du VPS doit encore autoriser explicitement UDP
51820 et TCP 25, préserver SSH et refuser les autres services non souhaités.
Le serveur Stalwart doit écouter sur 25 avec TLS et le hook RCPT obligatoire
avant d'accepter le trafic réel. Ne pas publier le MX à cette étape.

La commande `up` est une brique de configuration, **pas encore l'installateur
complet** : démarrage persistant, déploiement groupé du sidecar, certificats,
configuration Stalwart Internet, DNS/PTR et tests depuis Internet restent à
intégrer. Ne pas utiliser un `wg-quick down` qui efface le coupe-circuit.

Validation reproductible sur un moteur Docker Linux avec WireGuard disponible :

```sh
docker build -f infra/server/tunnel-test.Dockerfile \
  -t pgmailcryp-smtp-tunnel-validation .
node infra/server/smtp-tunnel.integration.mjs
```

Le test crée trois conteneurs dans un réseau interne jetable, sans port publié.
Il vérifie le STARTTLS réel et le certificat inchangé, la conservation de l'IP
source, le SNAT sortant, le refus du webmail, les réexécutions idempotentes,
la conservation d'une table de pare-feu tierce, la disparition de l'interface,
la perte accidentelle des règles de routage et la reprise après reconfiguration.
Il ne transporte aucun vrai message ni donnée utilisateur et nettoie ses
conteneurs et son réseau après succès ou échec. Cela ne prouve pas l'ouverture
du port 25 chez un hébergeur réel ni la délivrabilité Internet.

### Validation des destinataires avant acceptation

L'application fournit `POST /ingress/stalwart/recipient`, un endpoint privé
authentifié par le même secret Bearer que la livraison. Il comprend le format
MTA Hook v1 de Stalwart à l'étape `rcpt` et contrôle le dernier destinataire de
l'enveloppe, correspondant à la commande en cours. Il ne reçoit aucun contenu
de message et ne crée aucun objet de stockage.

Il accepte uniquement les adresses du domaine installé qui aboutissent à une
boîte personnelle active avec une clé publique OpenPGP utilisable. Les alias
actifs et le sous-adressage configuré suivent le même résolveur que la
livraison. Les boîtes inconnues, partagées, de service ou désactivées et les
domaines inactifs donnent un refus SMTP 550. Une clé absente ou inutilisable,
ou une défaillance de base de données, donne un refus temporaire 451.

Ce contrôle est testé dans l'application et a été raccordé temporairement au
listener privé de Stalwart 1.2.1 : destinataire connu accepté (250), adresse
inconnue et relais tiers refusés (550), endpoint indisponible différé (451).
Ces sondes RCPT n'ont stocké aucun message et la configuration initiale a été
rétablie après le test. Le raccordement au listener SMTP Internet reste à
réaliser et à vérifier. Avant toute ouverture,
le hook devra être obligatoire à `rcpt`, avec `tempFailOnError: true`, et le
relais vers un domaine tiers devra rester interdit aux clients non authentifiés.
Le hook ne remplace pas les contrôles de livraison au moment du stockage.

## Cloudflare et DNS mail

Utiliser des noms différents pour le webmail et SMTP. Le nom ciblé par le MX
doit avoir un A/AAAA en **DNS uniquement**, sans proxy HTTP Cloudflare. Un
tunnel web ne transporte pas automatiquement le SMTP public d’autres MTA.

Préparer :

- A/AAAA du serveur SMTP, avec seulement les familles IP réellement joignables ;
- MX du domaine vers ce nom SMTP, après contrôle du chemin entrant ;
- une seule politique SPF, compatible avec toutes les sources d’envoi autorisées ;
- TXT DKIM correspondant à la clé réellement utilisée par Stalwart ;
- DMARC, initialement en observation, puis durci après vérification des résultats.

Ne pas écraser un MX ou un SPF existant sans intégrer les services déjà utilisés.
Le PTR se configure chez le fournisseur de l’adresse IP, pas dans la zone DNS
Cloudflare ordinaire du domaine.

### Tous les enregistrements, avec un seul outil

`infra/server/dns.mjs` connaît tout ce dont l’installation a besoin : MX, SPF,
DKIM, DMARC, A du nom SMTP et, si activés, A de l’annuaire de clés, A et TXT
MTA-STS. Il trouve la zone par son nom (le jeton doit pouvoir la lire et éditer
ses DNS), affiche la différence et ne change rien :

```sh
node infra/server/dns.mjs plan --state ETAT --token-file JETON
```

`=` inchangé, `+` à créer, `~` à modifier, `!` conflit à régler à la main (un
CNAME au même nom, deux SPF). Pour appliquer exactement ce plan, la commande
affichée porte son empreinte : si la zone ou l’installation a changé depuis,
rien n’est écrit. Après l’écriture, l’outil attend que deux résolveurs publics
voient chaque enregistrement.

```sh
node infra/server/dns.mjs apply --state ETAT --token-file JETON --review-hash EMPREINTE
node infra/server/dns.mjs verify --state ETAT
```

La politique DMARC n’est jamais changée implicitement : sans option, celle déjà
publiée est gardée (`quarantine` s’il n’y en a pas). Pour la durcir, quand les
semaines d’observation sont concluantes, c’est un choix explicite :

```sh
node infra/server/dns.mjs plan --state ETAT --token-file JETON --dmarc reject
```

### Refus du relais vu d’Internet

L’installateur, puis `doctor.mjs` à chaque diagnostic (contrôle `smtp-relay`),
vérifient le refus du relais à l’adresse exacte que le VPS ou la box transmet :
STARTTLS avec le certificat installé, aucun expéditeur sans TLS, aucune
authentification annoncée, relais refusé en 5xx. La règle de relais de Stalwart
ne dépend pas de l’adresse IP du client, et la translation du VPS est la même
que pour le courrier reçu d’Internet. Une vérification depuis Internet même exige une machine hors du
réseau de la maison (le fournisseur bloque souvent le port 25) et autre que le
VPS (qui ne se joint pas lui-même par son adresse publique). Depuis une telle
machine, avec Node, sans rien envoyer :

```sh
node infra/server/smtp-receive-check.mjs check-receipt IP_PUBLIQUE 25 NOM_SMTP EMPREINTE_SHA256_DU_CERTIFICAT
```

### Publication des enregistrements préparés (ancien outil)

Renseigner `cloudflare.zoneId` dans le profil privé et placer un jeton API
limité à l’édition DNS de cette zone dans un fichier privé (`chmod 600`).
Inspecter d’abord la zone, sans rien écrire :

```sh
node infra/server/cloudflare-dns.mjs check \
  --profile /CHEMIN_PRIVE/profile.json \
  --plan /CHEMIN_PRIVE/plan.json \
  --token-file /CHEMIN_PRIVE/cloudflare-token
```

Le résultat liste, pour chaque enregistrement préparé (TXT DKIM, DMARC en
observation, A/AAAA SMTP sans proxy), l’action `create`, `keep` ou `conflict`,
ainsi qu’une empreinte `reviewHash`. Après relecture, publier avec cette
empreinte exacte :

```sh
node infra/server/cloudflare-dns.mjs publish-staged \
  --profile /CHEMIN_PRIVE/profile.json \
  --plan /CHEMIN_PRIVE/plan.json \
  --token-file /CHEMIN_PRIVE/cloudflare-token \
  --review-hash EMPREINTE
```

La publication relit la zone, refuse toute modification depuis la revue et
n’écrase jamais un enregistrement existant : un conflit doit être résolu à la
main. Elle crée seulement les enregistrements manquants, puis vérifie l’état via
l’API. Le MX et le SPF restent retenus, et la propagation doit encore être
vérifiée auprès des serveurs DNS faisant autorité.

## Relais facultatif

Si la connexion ne permet pas l’envoi direct, le profil peut préparer une route
de relais :

```json
{
  "mode": "relay",
  "relay": {
    "host": "smtp.provider.example",
    "port": 587,
    "tls": "starttls",
    "username": "COMPTE",
    "passwordFile": "/etc/stalwart/relay-secret"
  }
}
```

Ce bloc remplace `outbound`. Le chemin du secret doit être accessible à Stalwart
lors de l’application future du plan ; aucun mot de passe n’est incorporé au
profil. Un relais d’envoi ne résout pas le chemin entrant. Les routes préparées
gardent les messages locaux sur le pont authentifié et sélectionnent une
politique TLS vérifiée pour les autres domaines, sans repli vers des certificats
invalides ou vers du SMTP en clair. Cette politique peut différer la livraison
vers un serveur incompatible ; les erreurs doivent rester visibles et durables.

## État de cette tranche

Le 1er décembre 2026, le test sur installations jetables a couvert l'envoi dans
les deux transports avec Stalwart 1.2.1 : fermé, préparé, refus faute de DNS,
ouvert, refus d'un message lisible, présence de la signature DKIM sur un message
OpenPGP livré localement, et retour chiffré d'un avis d'échec. L'état ouvert y
est simulé, car le DNS public de test est incomplet. **Aucun message n'a encore
été livré à un vrai serveur de courriel externe.**

Le générateur, la préparation Stalwart et leurs contrôles sont disponibles.
La préparation a été rejouée sur Stalwart 1.2.1 sans changer la clé ni la
stratégie de routage. Une signature DKIM RSA-SHA256 réelle, son sélecteur et son
empreinte de corps ont été vérifiés hors ligne après déchiffrement OpenPGP sur
l’appareil. Le parcours navigateur signé avec pièce jointe continuait à passer.
Le script de vérification explicite est `apps/web/e2e/staged-dkim.mjs` ; il utilise
des messages et clés de comptes de test jetables, sans envoyer les clés privées
OpenPGP au serveur.

La publication Cloudflare des enregistrements préparés (`cloudflare-dns.mjs`)
est disponible, avec ses contrôles hors ligne ; elle n’a pas encore été rejouée
contre une zone réelle. Le backend natif soumet désormais ses courriels
transactionnels (invitations, réinitialisations, notifications) au Stalwart de
l’installation, sur l’écoute locale `127.0.0.1:1587` avec le compte
`pgmailcryp-transport` ; seuls les expéditeurs du domaine installé sont acceptés.
Les tests avec un serveur SMTP local vérifient l'authentification, l'absence
d'en-tête Bcc transmis et la distinction entre refus temporaires (4xx) et
définitifs (5xx), y compris lorsqu'une partie des destinataires a été acceptée.
Une livraison partielle reste une erreur pour l'appelant ; relancer le message
entier peut donc produire un doublon chez les destinataires déjà acceptés.
Le 29 novembre 2026, le raccordement a été vérifié sur Stalwart 1.2.1 réel dans
une installation HTTPS isolée : authentification, refus d'un mauvais mot de
passe, livraison à deux comptes jetables dont un en Bcc, stockage OpenPGP et
déchiffrement sur l'appareil avec récupération exacte de la pièce jointe.
L'en-tête Bcc était absent des deux copies. Le pont ayant différé le second
destinataire avec un 452, Stalwart a conservé puis livré cette copie lors de sa
nouvelle tentative, deux minutes plus tard. L'installation isolée bloque les
destinataires transactionnels externes avant soumission SMTP, dans To, Cc et Bcc.
L’application automatique complète des plans et la vérification du réseau public
restent à terminer. Les restrictions de test du pont restent actives tant que le
transport Internet n’a pas été validé.

Sources : [Cloudflare — dépannage mail](https://developers.cloudflare.com/dns/troubleshooting/email-issues/),
[ASUS — redirection et NAT](https://www.asus.com/us/support/faq/1037906/),
[Stalwart — routage](https://stalw.art/docs/mta/outbound/routing/),
[Stalwart — DKIM](https://stalw.art/docs/mta/authentication/dkim/sign/).
