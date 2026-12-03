# Identité visuelle PgMailCryP

Le symbole est un cadenas dont le corps est une enveloppe scellée. Le guide
(couleurs, usages, marges) est dans [`guide.html`](guide.html).

## Régénérer

```bash
node assets/brand/pgmailcryp/scripts/build.mjs          # écrit svg/ et export/
node assets/brand/pgmailcryp/scripts/build.mjs --web    # recopie aussi dans apps/web
```

Le script n'a besoin que de `sharp`, déjà présent dans `apps/web`. Il est
déterministe pour une version donnée de `sharp`. `svg/` et `export/` sont
entièrement réécrits : ne modifiez pas ces fichiers à la main, modifiez la
palette et la géométrie dans `scripts/build.mjs`.

Le logotype est vectorisé une seule fois par `scripts/outline-wordmark.mjs`, à
partir de Liberation Sans Bold (SIL OFL 1.1, fournie par `pdfjs-dist`). Le
résultat est `src/wordmark-paths.json`.

## Contenu

| Dossier | Fichiers |
| --- | --- |
| `svg/` | `symbol*.svg` (clair, sombre, mono noir/blanc, small ≤ 24 px), `logotype*.svg` (clair, sombre, mono), `app-icon*.svg`, `android-adaptive-*.svg`, `favicon.svg` |
| `export/favicon/` | `favicon.svg` (suit le thème clair/sombre), `favicon.ico` (16/32/48), `apple-touch-icon.png` 180×180 opaque |
| `export/pwa/` | `icon-192/512.png` (any), `icon-192/512-maskable.png` (zone de sécurité de 40 %), `badge-96.png` (notification, monochrome) |
| `export/android/` | `mipmap-*dpi/` : `ic_launcher.png`, couches adaptive 108 dp (premier plan + arrière-plan), `mipmap-anydpi-v26/ic_launcher.xml`, icônes Play Store 512 |
| `export/ios/` | `icon-1024.png` opaque et tailles courantes (180 → 20), `AppIcon.appiconset/` pour Xcode |
| `export/splash/` | écrans de lancement iOS référencés par `apps/web/src/app.html` |
| `export/site.webmanifest` | manifeste PWA (couleur de thème `#0B1220`) |

## Zones de sécurité

- Maskable : le symbole tient dans 56 % du côté. Sa demi-diagonale vaut
  environ 30 % du côté, sous le rayon de 40 % garanti visible.
- Adaptive Android : le symbole tient dans 54 dp sur un canevas de 108 dp. Sa
  demi-diagonale vaut environ 29 dp, sous le cercle sûr de 33 dp.
- iOS et apple-touch : carrés pleins sans transparence ; le système applique
  ses propres coins.
