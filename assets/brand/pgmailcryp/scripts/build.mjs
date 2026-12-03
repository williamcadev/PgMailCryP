// SPDX-License-Identifier: Apache-2.0
// PgMailCryP brand kit generator.
//
//   node assets/brand/pgmailcryp/scripts/build.mjs          # write the kit
//   node assets/brand/pgmailcryp/scripts/build.mjs --web    # also refresh apps/web
//
// Single source of truth: the palette and symbol geometry below, plus the
// outlined wordmark in src/wordmark-paths.json (see outline-wordmark.mjs).
// The script writes every SVG, then rasterizes PNGs with sharp (librsvg) and
// packs favicon.ico itself. Output is deterministic for a given sharp version.
import { createRequire } from 'node:module';
import { mkdirSync, readFileSync, writeFileSync, rmSync, readdirSync, copyFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url)); // assets/brand/pgmailcryp/
const REPO = fileURLToPath(new URL('../../../../', import.meta.url));
const WEB = join(REPO, 'apps/web');
const sharp = createRequire(join(WEB, 'package.json'))('sharp');

// ─── Palette ────────────────────────────────────────────────────────────────
export const C = {
	night: '#0B1220', // Nuit — tiles, dark UI, theme colour
	night2: '#18233A', // Nuit 2 — dark surfaces, mono shadow
	seal: '#14B8A6', // Sceau — envelope body, accent on dark
	sealDeep: '#0F766E', // Sceau profond — accent text on light (5.5:1 on white)
	sealLight: '#5EEAD4', // Sceau clair — accent text on dark
	paper: '#F6F8FB', // Papier — light background, shackle on dark
	white: '#FFFFFF',
	black: '#000000'
};

// ─── Symbol: a padlock whose body is a sealed envelope ──────────────────────
// 64×64 grid, artwork bbox x 9→55, y 7→57 (46×50), optical centre (32,32).
// `detail` adds the keyhole seal at the flap tip; it is dropped below 24 px.
// `micro` is a pixel-fitted variant for 16 px (heavier strokes, no keyhole).
function symbolParts({ shackle, body, cut, detail = true, micro = false }) {
	if (micro) {
		return [
			`<path d="M21.5 30V20.5a10.5 10.5 0 0 1 21 0V30" fill="none" stroke="${shackle}" stroke-width="8" stroke-linecap="round"/>`,
			`<rect x="8" y="27" width="48" height="31" rx="6" fill="${body}"/>`,
			`<path d="M15 33l17 12 17-12" fill="none" stroke="${cut}" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>`
		].join('');
	}
	return [
		`<path d="M21 31V21a11 11 0 0 1 22 0v10" fill="none" stroke="${shackle}" stroke-width="6" stroke-linecap="round"/>`,
		`<rect x="9" y="28" width="46" height="29" rx="6" fill="${body}"/>`,
		`<path d="M15 33.5l17 12 17-12" fill="none" stroke="${cut}" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>`,
		detail
			? `<circle cx="32" cy="46" r="4.2" fill="${cut}"/><rect x="30.4" y="46" width="3.2" height="6.5" rx="1.6" fill="${cut}"/>`
			: ''
	].join('');
}

// Monochrome: one ink, flap and keyhole knocked out (true transparency).
let maskSeq = 0;
function symbolMono(ink, opts = {}) {
	const id = `pmc-knock-${maskSeq++}`;
	const parts = symbolParts({ shackle: ink, body: ink, cut: '#000', ...opts });
	// Rebuild with a mask so the cut-outs are holes, not black strokes.
	const [shackle, body, ...cuts] = parts.split(/(?=<)/);
	return (
		`<defs><mask id="${id}" maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">` +
		`<rect width="64" height="64" fill="#fff"/>${cuts.join('')}</mask></defs>` +
		`${shackle}<g mask="url(#${id})">${body}</g>`
	);
}

const THEMES = {
	light: { shackle: C.night, body: C.seal, cut: C.night },
	dark: { shackle: C.paper, body: C.seal, cut: C.night }
};

const svg = (w, h, inner, label = 'PgMailCryP', vb = `0 0 ${w} ${h}`) =>
	`<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="${vb}" role="img" aria-label="${label}">` +
	`<title>${label}</title>${inner}</svg>\n`;

// Place the 64-grid symbol so it spans `size` px (symbol box), centred at cx,cy.
const place = (inner, cx, cy, size) =>
	`<g transform="translate(${cx - size / 2} ${cy - size / 2}) scale(${size / 64})">${inner}</g>`;

// ─── Wordmark ───────────────────────────────────────────────────────────────
const WM = JSON.parse(readFileSync(join(ROOT, 'src/wordmark-paths.json'), 'utf8'));
function logotype(colors, mono) {
	// Symbol 64 tall, wordmark baseline aligned to the envelope bottom.
	const gap = 14;
	const scale = 1.05; // wordmark 40px → 42px; cap height ≈ 29 ≈ envelope height
	const wmW = WM.width * scale;
	const W = Math.ceil(64 + gap + wmW + 4);
	const H = 64;
	const mark = mono ? symbolMono(colors.ink) : symbolParts(colors.symbol);
	const words = WM.parts
		.map((p) => `<path d="${p.d}" fill="${mono ? colors.ink : colors[p.role]}"/>`)
		.join('');
	return svg(W, H, `${mark}<g transform="translate(${64 + gap} 57) scale(${scale})">${words}</g>`);
}

// ─── Icon compositions ──────────────────────────────────────────────────────
const tile = (n, { rounded = true, symbolRatio = 0.66, micro = false } = {}) =>
	svg(
		n,
		n,
		`<rect width="${n}" height="${n}" ${rounded ? `rx="${n * 0.225}"` : ''} fill="${C.night}"/>` +
			place(symbolParts({ ...THEMES.dark, detail: !micro && n >= 24, micro }), n / 2, n / 2, n * symbolRatio)
	);

// Maskable: full bleed; artwork bbox half-diagonal ≈ 34 units must stay inside
// the 40 % radius safe circle → symbol box 0.56·n gives 0.30·n, well inside.
const maskable = (n) =>
	svg(n, n, `<rect width="${n}" height="${n}" fill="${C.night}"/>` + place(symbolParts(THEMES.dark), n / 2, n / 2, n * 0.56));

// Android adaptive icon, 108 dp canvas: keep artwork inside the 66 dp safe
// circle (radius 33 dp). Box 0.5·108 = 54 dp → half-diagonal ≈ 28.7 dp.
const adaptiveFg = (n) => svg(n, n, place(symbolParts(THEMES.dark), n / 2, n / 2, n * 0.5), 'PgMailCryP foreground');
const adaptiveBg = (n) => svg(n, n, `<rect width="${n}" height="${n}" fill="${C.night}"/>`, 'PgMailCryP background');

// Favicon SVG: bare symbol that follows the browser colour scheme.
const faviconSvg =
	`<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64" role="img" aria-label="PgMailCryP">` +
	`<style>.s{stroke:${C.night}}.c{stroke:${C.night};fill:${C.night}}@media (prefers-color-scheme:dark){.s{stroke:${C.paper}}}</style>` +
	`<path class="s" d="M21.5 30V20.5a10.5 10.5 0 0 1 21 0V30" fill="none" stroke-width="7" stroke-linecap="round"/>` +
	`<rect x="8" y="27" width="48" height="31" rx="6" fill="${C.seal}"/>` +
	`<path d="M15 33.5l17 12 17-12" fill="none" stroke="${C.night}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>` +
	`</svg>\n`;

// ─── Output helpers ─────────────────────────────────────────────────────────
const OUT = join(ROOT, 'export');
const write = (rel, data) => {
	const p = join(rel.startsWith('/') ? '' : ROOT, rel);
	mkdirSync(dirname(p), { recursive: true });
	writeFileSync(p, data);
	return p;
};
const png = async (svgText, n, rel, { flatten = false } = {}) => {
	let img = sharp(Buffer.from(svgText), { density: 72 }).resize(n, n);
	if (flatten) img = img.flatten({ background: C.night });
	const buf = await img.png({ compressionLevel: 9, palette: false }).toBuffer();
	write(rel, buf);
	return buf;
};

// ICO with embedded PNG images (supported by every browser since IE Vista era).
function ico(images) {
	const header = Buffer.alloc(6);
	header.writeUInt16LE(0, 0);
	header.writeUInt16LE(1, 2);
	header.writeUInt16LE(images.length, 4);
	const dir = Buffer.alloc(16 * images.length);
	let offset = 6 + dir.length;
	images.forEach(({ size, data }, i) => {
		const o = i * 16;
		dir.writeUInt8(size >= 256 ? 0 : size, o);
		dir.writeUInt8(size >= 256 ? 0 : size, o + 1);
		dir.writeUInt8(0, o + 2);
		dir.writeUInt8(0, o + 3);
		dir.writeUInt16LE(1, o + 4);
		dir.writeUInt16LE(32, o + 6);
		dir.writeUInt32LE(data.length, o + 8);
		dir.writeUInt32LE(offset, o + 12);
		offset += data.length;
	});
	return Buffer.concat([header, dir, ...images.map((i) => i.data)]);
}

// ─── Build ──────────────────────────────────────────────────────────────────
rmSync(join(ROOT, 'svg'), { recursive: true, force: true });
rmSync(OUT, { recursive: true, force: true });

const S = {
	'svg/symbol.svg': svg(64, 64, symbolParts(THEMES.light)),
	'svg/symbol-dark.svg': svg(64, 64, symbolParts(THEMES.dark)),
	'svg/symbol-mono-black.svg': svg(64, 64, symbolMono(C.black)),
	'svg/symbol-mono-white.svg': svg(64, 64, symbolMono(C.white)),
	'svg/symbol-small.svg': svg(64, 64, symbolParts({ ...THEMES.light, micro: true })),
	'svg/symbol-small-dark.svg': svg(64, 64, symbolParts({ ...THEMES.dark, micro: true })),
	'svg/logotype.svg': logotype({ symbol: THEMES.light, ink: C.night, accent: C.sealDeep }),
	'svg/logotype-dark.svg': logotype({ symbol: THEMES.dark, ink: C.paper, accent: C.sealLight }),
	'svg/logotype-mono-black.svg': logotype({ ink: C.black }, true),
	'svg/logotype-mono-white.svg': logotype({ ink: C.white }, true),
	'svg/app-icon.svg': tile(1024, { rounded: false }),
	'svg/app-icon-rounded.svg': tile(1024),
	'svg/app-icon-maskable.svg': maskable(1024),
	'svg/android-adaptive-foreground.svg': adaptiveFg(432),
	'svg/android-adaptive-background.svg': adaptiveBg(432),
	'svg/favicon.svg': faviconSvg
};
for (const [rel, text] of Object.entries(S)) write(rel, text);

// Favicons. 16 px uses the pixel-fitted tile; 32/48 the regular tile.
const f16 = await png(tile(16, { micro: true, symbolRatio: 0.92 }), 16, 'export/favicon/favicon-16.png');
const f32 = await png(tile(32, { micro: true, symbolRatio: 0.84 }), 32, 'export/favicon/favicon-32.png');
const f48 = await png(tile(48, { symbolRatio: 0.72 }), 48, 'export/favicon/favicon-48.png');
write('export/favicon/favicon.ico', ico([
	{ size: 16, data: f16 },
	{ size: 32, data: f32 },
	{ size: 48, data: f48 }
]));
write('export/favicon/favicon.svg', faviconSvg);
await png(tile(180, { rounded: false }), 180, 'export/favicon/apple-touch-icon.png', { flatten: true });

// PWA / web manifest.
for (const n of [192, 512]) await png(tile(n), n, `export/pwa/icon-${n}.png`);
for (const n of [192, 512]) await png(maskable(n), n, `export/pwa/icon-${n}-maskable.png`, { flatten: true });

// Android launcher (legacy mipmaps + adaptive layers, 108 dp at each density).
const DENSITIES = { mdpi: 1, hdpi: 1.5, xhdpi: 2, xxhdpi: 3, xxxhdpi: 4 };
for (const [d, k] of Object.entries(DENSITIES)) {
	await png(tile(48 * k), 48 * k, `export/android/mipmap-${d}/ic_launcher.png`);
	await png(adaptiveFg(108 * k), 108 * k, `export/android/mipmap-${d}/ic_launcher_foreground.png`);
	await png(adaptiveBg(108 * k), 108 * k, `export/android/mipmap-${d}/ic_launcher_background.png`);
}
write(
	'export/android/mipmap-anydpi-v26/ic_launcher.xml',
	`<?xml version="1.0" encoding="utf-8"?>\n<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n` +
		`    <background android:drawable="@mipmap/ic_launcher_background"/>\n` +
		`    <foreground android:drawable="@mipmap/ic_launcher_foreground"/>\n` +
		`    <monochrome android:drawable="@mipmap/ic_launcher_foreground"/>\n</adaptive-icon>\n`
);
await png(adaptiveFg(512), 512, 'export/android/play-store-foreground-512.png');
await png(tile(512, { rounded: false }), 512, 'export/android/play-store-512.png', { flatten: true });

// iOS: opaque squares (the OS applies its own corner mask).
const IOS = [1024, 180, 167, 152, 120, 87, 80, 76, 60, 58, 40, 29, 20];
for (const n of IOS) await png(tile(n, { rounded: false, micro: n < 40 }), n, `export/ios/icon-${n}.png`, { flatten: true });
await png(tile(1024, { rounded: false }), 1024, 'export/ios/AppIcon.appiconset/icon-1024.png', { flatten: true });
write(
	'export/ios/AppIcon.appiconset/Contents.json',
	JSON.stringify(
		{
			images: [{ filename: 'icon-1024.png', idiom: 'universal', platform: 'ios', size: '1024x1024' }],
			info: { author: 'xcode', version: 1 }
		},
		null,
		2
	) + '\n'
);

// Notification badge: white silhouette on transparency (Android status bar).
await png(svg(96, 96, place(symbolMono(C.white), 48, 48, 84)), 96, 'export/pwa/badge-96.png');

// Web manifest.
const manifest = {
	name: 'PgMailCryP',
	short_name: 'PgMailCryP',
	description: 'Courriel chiffré de bout en bout avec OpenPGP, sur votre appareil.',
	lang: 'fr',
	start_url: '/app',
	scope: '/',
	display: 'standalone',
	background_color: C.night,
	theme_color: C.night,
	icons: [
		{ src: '/icon-192.png', sizes: '192x192', type: 'image/png', purpose: 'any' },
		{ src: '/icon-512.png', sizes: '512x512', type: 'image/png', purpose: 'any' },
		{ src: '/icon-192-maskable.png', sizes: '192x192', type: 'image/png', purpose: 'maskable' },
		{ src: '/icon-512-maskable.png', sizes: '512x512', type: 'image/png', purpose: 'maskable' }
	]
};
write('export/site.webmanifest', JSON.stringify(manifest, null, '\t') + '\n');

// iOS launch images referenced by apps/web/src/app.html.
const appHtml = readFileSync(join(WEB, 'src/app.html'), 'utf8');
const splashSizes = [...appHtml.matchAll(/splash\/apple-splash-(\d+)x(\d+)\.png/g)].map((m) => [+m[1], +m[2]]);
for (const [w, h] of splashSizes) {
	const s = Math.round(Math.min(w, h) * 0.22);
	const text = svg(w, h, `<rect width="${w}" height="${h}" fill="${C.night}"/>` + place(symbolParts(THEMES.dark), w / 2, h / 2, s));
	const buf = await sharp(Buffer.from(text)).png({ compressionLevel: 9 }).toBuffer();
	write(`export/splash/apple-splash-${w}x${h}.png`, buf);
}

console.log(`brand kit written to ${ROOT}`);

// ─── Optional: refresh apps/web ─────────────────────────────────────────────
if (process.argv.includes('--web')) {
	const STATIC = join(WEB, 'static');
	const copies = {
		'export/favicon/favicon.svg': 'static/favicon.svg',
		'export/favicon/favicon.ico': 'static/favicon.ico',
		'export/favicon/apple-touch-icon.png': 'static/apple-touch-icon.png',
		'export/pwa/icon-192.png': 'static/icon-192.png',
		'export/pwa/icon-512.png': 'static/icon-512.png',
		'export/pwa/icon-192-maskable.png': 'static/icon-192-maskable.png',
		'export/pwa/icon-512-maskable.png': 'static/icon-512-maskable.png',
		'export/pwa/badge-96.png': 'static/badge-96.png',
		'export/site.webmanifest': 'static/site.webmanifest',
		'export/favicon/favicon.svg#lib': 'src/lib/assets/favicon.svg'
	};
	for (const [from, to] of Object.entries(copies)) copyFileSync(join(ROOT, from.split('#')[0]), join(WEB, to));
	for (const f of readdirSync(join(ROOT, 'export/splash'))) copyFileSync(join(ROOT, 'export/splash', f), join(STATIC, 'splash', f));
	console.log(`apps/web refreshed (${Object.keys(copies).length} files + ${splashSizes.length} splash screens)`);
}
