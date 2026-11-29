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
- Webmail uniquement par VPN ; aucun proxy web ou transport de courriels
  Cloudflare. DNS Cloudflare possible. Journaux minimaux sans contenu de mail
  ni secrets, contenus distants bloqués par défaut.
- Installation et configuration des composants automatisées, suivies de tests
  de livraison Internet, refus du relais, indisponibilité, reprise, restauration
  et déchiffrement réel sur l'appareil. Ces critères restent à terminer.

Les clés TLS, DKIM et WireGuard nécessaires aux serveurs sont distinctes des
clés privées OpenPGP. Ce contrat ne promet pas l'invisibilité des métadonnées
SMTP ni la confidentialité rétroactive d'un courriel reçu sans OpenPGP.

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
l'adresse privée du tunnel. Il exige un certificat publiquement reconnu et
un contrôle réel du hook authentifié des destinataires avant de modifier
Stalwart. Le TLS se termine dans Stalwart. Les connexions sans STARTTLS ne
peuvent pas dépasser MAIL FROM ; certains anciens expéditeurs sans TLS ne
pourront donc pas livrer. Le port 25 n'annonce pas d'authentification SASL.

Seules les adresses actives du domaine possédant une clé OpenPGP utilisable
sont acceptées. Une clé manquante ou un hook indisponible produit un refus
temporaire ; les inconnus et le relais vers d'autres domaines sont refusés.
L'identifiant du certificat est conservé dans un fichier privé pour permettre
son renouvellement sans créer de doublon. Ce module ne renouvelle pas lui-même
les certificats, ne choisit pas le transport sortant et ne publie pas de MX.
Son raccordement à l'installateur reste à terminer avant une activation gérée.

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

- Installation isolée : HTTP ou HTTPS sur une adresse locale, aucun SMTP public ni DNS
  configuré, destinataires limités au domaine de test.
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
