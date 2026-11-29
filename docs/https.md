# HTTPS dans l’installation groupée

Le serveur natif peut servir le webmail directement en HTTPS, sans proxy
supplémentaire. Le domaine de messagerie et l’origine du webmail sont propres
à chaque installation. Aucun DNS, compte Cloudflare, certificat public ou
accès Internet n’est configuré automatiquement par ce jalon.

## Essai local sans DNS

Sur une nouvelle installation de test :

```sh
node infra/server/install.mjs --domain example.test \
  --state /CHEMIN/ETAT_HTTPS --port 18807 --https
```

L’option `--https` crée un certificat autosigné pour `localhost`, `127.0.0.1`
et `::1`, valable 30 jours. Elle nécessite OpenSSL sur la machine exécutant
l’installateur. L’origine devient `https://localhost:18807` et le lien privé de
premier démarrage utilise cette origine. Les fichiers `tls/server.crt` et
`tls/server.key` sont conservés dans le dossier d’état ; la clé TLS est privée
(`chmod 600`) et n’est pas affichée dans les journaux.

Pour une machine distante, utiliser un tunnel, avec le même port côté client :

```sh
ssh -N -L 18807:127.0.0.1:18807 UTILISATEUR@SERVEUR
```

Le navigateur ne fait pas spontanément confiance à un certificat autosigné.
Comparer son empreinte avec `tls.fingerprint` dans `installation.json`, obtenu
par le canal SSH de confiance, avant d’accepter le certificat pour ce test.
Ne pas désactiver globalement la vérification TLS. Pour un contrôle en ligne
de commande, copier uniquement le certificat public sur l’appareil client :

```sh
curl --cacert /CHEMIN/server.crt https://localhost:18807/healthz
```

Les relancements conservent le certificat et son empreinte. Pour renouveler le
certificat local, relancer la même commande avec `--renew-local-tls`. L’empreinte
change ; la confiance accordée par le navigateur doit être revue. L’application
est redémarrée lorsque l’empreinte change.

## Certificat fourni pour son propre domaine

L’administrateur peut fournir un certificat et sa chaîne PEM, avec la clé
correspondante, déjà obtenus pour son domaine :

```sh
node infra/server/install.mjs --domain example.net \
  --state /CHEMIN/ETAT_HTTPS \
  --origin https://mail.example.net \
  --tls-cert /CHEMIN/fullchain.pem --tls-key /CHEMIN/privkey.pem
```

Le nom du webmail doit appartenir au domaine de cette installation. Le serveur
vérifie la correspondance du nom et de la clé, la période de validité et la
configuration TLS avant de démarrer. La confiance dans l’autorité et la chaîne
reste vérifiée par le client. Le certificat complet et la clé sont copiés dans
le dossier d’état ; ils sont chargés au démarrage du serveur.

Le port reste publié uniquement sur l’adresse locale de la machine. Ce mode
prépare HTTPS avec un certificat fourni ; il n’ouvre pas le serveur au public.
L’obtention et le renouvellement automatiques d’un certificat public, ainsi que
l’accès public, restent des étapes distinctes. Pour renouveler un certificat
fourni, relancer l’installateur avec le même domaine, dossier, port et origine,
en fournissant la nouvelle paire certificat/clé.

## Canaux et protection des connexions

En mode HTTPS, seul le port TLS du webmail est publié. Le serveur conserve un
port HTTP dans l’espace réseau privé du groupe pour `/healthz` et le POST
authentifié `/ingress/stalwart`. Ce port refuse les autres routes, dont la
connexion, même si un client fournit `X-Forwarded-Proto: https`.

TLS 1.2 est le minimum accepté. Les sessions restent protégées par des cookies
`Secure` et `HttpOnly`. Le mode avec certificat fourni applique HSTS à son hôte,
sans imposer cette politique aux sous-domaines. Le mode local n’installe pas
de politique HSTS sur `localhost`, afin de préserver les autres instances de
test utilisant ce nom.

La clé privée TLS appartient au serveur : elle est nécessaire à HTTPS. Elle
est distincte de la **clé privée OpenPGP**, qui reste sur l’appareil. HTTPS
protège l’accès au webmail ; il ne masque pas au serveur les courriels SMTP
ordinaires reçus avant leur chiffrement OpenPGP.

## Comptes existants et récupération

Un changement d’origine change aussi l’espace de stockage du navigateur et
peut affecter les passkeys liées à un nom de site. L’installateur refuse donc
de convertir silencieusement une installation HTTP existante en HTTPS. Ce
jalon utilise une installation distincte. Exporter les clés privées OpenPGP
protégées avant toute future migration de l’origine ; elles ne sont pas
récupérables depuis le serveur.

Les [sauvegardes groupées](backup-restore.md) incluent les fichiers TLS. Une
restauration conserve le mode TLS et, pour un certificat fourni, l’origine
publique. Le mode local adapte le port à la nouvelle instance. Si le certificat
archivé est expiré, passer `--renew-local-tls` à la restauration locale, ou
`--tls-cert` et `--tls-key` pour fournir une nouvelle paire correspondant au
nom public. Un certificat invalide ne provoque jamais un repli HTTP du webmail.

## Vérifications

```sh
pnpm check
pnpm test
```

Les tests établissent une connexion HTTPS avec vérification du certificat,
exercent le canal HTTP privé et refusent les certificats invalides. Les tests
navigateurs explicites utilisent une installation jetable :

- `apps/web/e2e/pgmailcryp.mjs` couvre les échanges OpenPGP et pièces jointes ;
- `apps/web/e2e/tls-auth.mjs` couvre TOTP, les cookies et une vraie cérémonie
  WebAuthn avec un authentificateur virtuel Chromium. Il nécessite
  `PGP_TEST_AUTH_ENROLL=1` et retire ses inscriptions de test à la fin ;
- `PGP_TEST_LOCAL_TLS=1` autorise le certificat local uniquement dans le
  navigateur isolé de ces scripts. Cette option ne change pas le serveur.

Les API cryptographiques et HTTPS utilisées sont celles de
[Node.js](https://nodejs.org/docs/latest-v24.x/api/crypto.html#class-x509certificate).

Validation du 28 novembre 2026 : installation HTTPS avec Stalwart réel,
vérification du certificat avec `curl --cacert`, échanges OpenPGP dans Firefox,
TOTP et passkey dans Chromium, puis sauvegarde et restauration dans une instance
distincte. L’historique déchiffré, les nouveaux échanges et l’authentification
fonctionnaient aussi après restauration. Le certificat public de la source
restait valable pour vérifier la connexion à la copie sur son nouveau port.
Le renouvellement du certificat local a également été vérifié : nouvelle
empreinte et connexion validée avec le nouveau certificat après redémarrage.
