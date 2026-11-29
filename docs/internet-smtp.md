# Préparer une installation pour SMTP Internet

Stalwart est le serveur SMTP de l’installation. Il peut fonctionner sur la même
machine que PgMailCryP : réception, file durable, envoi, nouvelles tentatives et
signature DKIM. Un relais ou un VPS n’est pas une dépendance obligatoire. La
connexion Internet de la machine doit cependant permettre le transport choisi.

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

### Publication des enregistrements préparés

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
