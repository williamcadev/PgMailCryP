<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/pgmailcryp/svg/logotype-dark.svg">
    <img src="assets/brand/pgmailcryp/svg/logotype.svg" alt="PgMailCryP" width="420">
  </picture>
</p>

<p align="center">
  <strong>Messagerie OpenPGP auto-hébergée, anonyme et accessible par Tor.</strong><br>
  Le chiffrement se fait sur ton appareil. Ta clé privée n’en sort jamais.
</p>

<p align="center">
  <img src="assets/brand/pgmailcryp/export/ios/icon-180.png" alt="" width="72">
</p>

> **État : version de test en développement.** Ne l’utilise pas encore pour du
> courrier important. Voir [Ce que le serveur peut encore voir](#ce-que-le-serveur-peut-encore-voir).

---

## En bref

| | |
| --- | --- |
| 🔐 **Chiffré sur l’appareil** | Objet, texte et pièces jointes sont chiffrés en OpenPGP dans le navigateur avant d’être envoyés. Brouillons et copies envoyées restent chiffrés. |
| 🕶️ **Comptes anonymes** | Aucun courriel externe demandé. Le serveur tire un identifiant aléatoire, qui sert à la connexion et d’adresse (`identifiant@ton-domaine`). Tu choisis seulement un pseudo, placé à l’intérieur du message chiffré. |
| 🧅 **Webmail par Tor** | Adresse `.onion` avec autorisation client obligatoire : une clé d’accès par personne, retirable seule. Aucun port web ni DNS web publié. |
| 🏠 **Auto-hébergé** | Application, serveur courriel [Stalwart](https://stalw.art), files d’envoi et données restent sur ton serveur, installés et vérifiés ensemble. |
| 📮 **Deux transports SMTP** | Port 25 ouvert sur ta box, ou VPS externe relié par WireGuard si ton fournisseur bloque le port 25. TLS se termine sur ton serveur. |
| 👥 **Serveur partageable** | Inscription sur code d’invitation à usage unique. L’administrateur décide si les membres écrivent seulement en interne ou aussi vers d’autres serveurs. |
| 🚫 **Aucun courriel en clair** | Un courriel venu d’Internet qui n’est pas chiffré en PGP/MIME est refusé pendant la transaction SMTP (code 550), jamais accepté puis renvoyé. |
| 📇 **Contacts vérifiés** | Tu n’écris qu’aux clés dont tu as comparé l’empreinte. Le carnet est gardé sur l’appareil et, chiffré et signé par ta clé, sur le serveur. |

## Comment ça marche

```mermaid
flowchart LR
  subgraph Appareil["Ton appareil (Tor Browser)"]
    K["Clé privée OpenPGP<br/>+ phrase de passe"]
    C["Écrire, chiffrer, signer<br/>Déchiffrer, vérifier"]
  end
  subgraph Serveur["Ton serveur"]
    T["Service onion Tor<br/>(clé d’accès client)"]
    A["Application PgMailCryP"]
    S["Stalwart<br/>SMTP + TLS"]
  end
  V["VPS facultatif<br/>(tunnel WireGuard)"]
  I(("Internet<br/>SMTP"))
  C -- "messages déjà chiffrés" --> T --> A --> S
  S <-- "port 25 direct" --> I
  S <-. "ou par tunnel" .-> V <-.-> I
```

Le serveur stocke et transporte des messages qu’il ne peut pas lire. Par défaut,
il n’accepte d’Internet que des messages déjà chiffrés en PGP/MIME ; ils sont
déchiffrés seulement sur ton appareil.

## Installer

Prérequis : un serveur Linux avec Docker Engine et Compose, Node.js 20.19+ pour
l’installateur, et quelques Gio de mémoire pour la construction.

```sh
git clone https://github.com/williamcadev/PgMailCryP.git
cd PgMailCryP
node infra/server/install.mjs --domain TON_DOMAINE --state "$HOME/.pgmailcryp" \
  --web-access tor --smtp-mode vps --registration closed
```

L’installateur construit et démarre tout, vérifie l’adresse `.onion` sur le
vrai réseau Tor, puis écrit dans le dossier d’état :

- `setup-url.txt` : le lien privé de première configuration ;
- `tor/client/access-key.txt` : ta clé d’accès Tor, à saisir dans Tor Browser.

Ouvre le lien dans Tor Browser, choisis un pseudo et une phrase de passe
(12 caractères minimum). Ton navigateur crée ta clé OpenPGP ; télécharge sa
sauvegarde chiffrée, **note l’identifiant affiché**, puis active le TOTP.

Il n’y a pas de mot de passe. On se connecte avec son **identifiant** et la
**phrase de passe de sa clé** : le navigateur ouvre la clé (sur l’appareil, ou
depuis le fichier de sauvegarde) et signe un défi à usage unique du serveur,
qui le vérifie avec la clé publique publiée. La phrase de passe et la clé
privée ne quittent jamais l’appareil. Perdre à la fois la sauvegarde et la
phrase de passe, c’est perdre le compte : personne ne peut les recréer.

| Option | Rôle |
| --- | --- |
| `--smtp-mode direct\|vps\|local` | Transport SMTP Internet ([guide](docs/internet-smtp.md)) |
| `--smtp-receive on` | Ouvre la réception Internet (certificat requis) |
| `--smtp-send prepare`, puis `on` | Prépare l’envoi externe, puis l’ouvre une fois le DNS publié |
| `--web-access tor` | Webmail par service onion ([détails](docs/native-server.md#accès-au-webmail-par-tor)) |
| `--registration open\|closed` | Ouvre ou ferme `/inscription` (fermé par défaut) |

### Inviter quelqu’un

```sh
node infra/server/tor-access.mjs add NOM --state "$HOME/.pgmailcryp"     # crée sa clé Tor
node infra/server/tor-access.mjs list --state "$HOME/.pgmailcryp"
node infra/server/tor-access.mjs revoke NOM --state "$HOME/.pgmailcryp"  # lui retire l’accès
```

Remets-lui sa clé (`tor/client/NOM.key`) par un canal privé, avec l’adresse
`.onion` et un code d’invitation à usage unique (*Administration → Installation
→ Invitations*). Si les inscriptions sont ouvertes, la personne crée son compte
avec le bouton « Créer un compte ». Dans *Administration → Installation*, tu choisis
si les membres peuvent écrire hors de ton serveur.

### Sauvegarder et mettre à jour

Une tâche quotidienne (`infra/server/routine.sh`) fait une sauvegarde chiffrée,
garde les plus récentes, en envoie une copie hors site (`offsite-setup`), en
teste une par semaine en l’ouvrant, vérifie les mises à jour de Stalwart, Node et
Tor, et renouvelle le certificat SMTP par DNS-01. Le renouvellement automatique
demande un jeton Cloudflare limité à *Zone → DNS → Edit* sur ta seule zone ;
sans lui, la tâche t’avertit 30 jours avant l’expiration. `doctor.mjs`
diagnostique toute l’installation et un moniteur t’alerte (coffre resté fermé,
certificat, disque, sauvegardes). Une seule commande `upgrade` teste d’abord la
nouvelle version sur une installation jetable, sauvegarde, installe, puis
revient seule en arrière en cas d’échec ([détails](docs/backup-restore.md),
[exploitation](docs/native-server.md)). Les clés privées OpenPGP ne sont jamais sur le serveur : chaque
personne exporte sa propre sauvegarde chiffrée.

## Ce que le serveur peut encore voir

PgMailCryP ne promet ni un chiffrement parfait ni un accès « zéro » global :

- **Courriel ordinaire entrant :** refusé par défaut. Si l’administrateur
  l’accepte (*Administration → Installation*), le serveur qui le reçoit le voit
  en clair avant de le chiffrer. TLS protège la liaison, pas contre ce serveur.
- **Métadonnées :** expéditeur et destinataires de l’enveloppe SMTP, taille et
  horaires restent visibles des serveurs. Le pseudo, lui, est dans la partie
  chiffrée.
- **Code web :** le code de chiffrement est livré par le serveur. Il reste un
  point de confiance tant qu’aucun client vérifiable indépendamment n’existe.
  Compare toujours les empreintes de clés par un autre canal.
- **Tor Browser** efface la clé de l’appareil à la fermeture : réimporte ta
  sauvegarde chiffrée à chaque session.

## Développer

Node.js 22.18+ et pnpm 11 :

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm test
```

Les tests d’intégration et de navigateur s’exécutent sur des installations
jetables, jamais avec de vrais comptes. Ne commite jamais de domaine d’instance,
d’adresse IP, de token, de mot de passe, de clé privée ni de phrase de passe.

Documentation : [serveur natif](docs/native-server.md) ·
[SMTP Internet](docs/internet-smtp.md) · [HTTPS](docs/https.md) ·
[sauvegarde](docs/backup-restore.md) · [OpenPGP](docs/pgmailcryp.md) ·
[identité visuelle](assets/brand/pgmailcryp/README.md)

## Origine et licence

PgMailCryP est dérivé de Doota, projet d’Ethercorps sous licence Apache-2.0
([documentation d’origine](DOOTA_UPSTREAM_README.md)). Les fonctions et
garanties historiques de Doota ne décrivent pas automatiquement PgMailCryP.

[Stalwart](https://github.com/stalwartlabs/stalwart) reste un composant distinct,
téléchargé depuis son image officielle. Sa version Community est sous AGPL-3.0.
