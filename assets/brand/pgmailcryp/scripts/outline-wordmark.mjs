// SPDX-License-Identifier: Apache-2.0
// One-off helper: converts the "PgMailCryP" wordmark to SVG outlines so the
// logo never depends on installed fonts. Font: Liberation Sans Bold (SIL OFL
// 1.1), shipped by pdfjs-dist. Output is pasted into src/wordmark-paths.json.
// Run from the repo root:  node assets/brand/pgmailcryp/scripts/outline-wordmark.mjs
import { createRequire } from 'node:module';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const webRequire = createRequire(new URL('../../../../apps/web/package.json', import.meta.url));
const pdfjsDir = webRequire.resolve('pdfjs-dist/package.json').replace(/package\.json$/, '');
const fontBytes = readFileSync(`${pdfjsDir}standard_fonts/LiberationSans-Bold.ttf`);

// opentype.js is only a transitive dependency (satori's fork); find it in the
// pnpm store rather than adding a direct dependency for a one-off script.
const store = new URL('../../../../node_modules/.pnpm/', import.meta.url);
const otDir = readdirSync(store).find((d) => d.startsWith('@shuding+opentype.js@'));
if (!otDir) throw new Error('@shuding/opentype.js not found in node_modules/.pnpm');
const opentype = createRequire(new URL(`${otDir}/node_modules/@shuding/opentype.js/package.json`, store))('@shuding/opentype.js');
const font = opentype.parse(fontBytes.buffer.slice(fontBytes.byteOffset, fontBytes.byteOffset + fontBytes.length));

const SIZE = 40; // px cap-height ≈ 29
const TRACK = -0.6; // slight tightening
const parts = [
	{ text: 'PgMail', role: 'ink' },
	{ text: 'CryP', role: 'accent' }
];
let x = 0;
const out = [];
for (const part of parts) {
	let d = '';
	for (const ch of part.text) {
		const glyph = font.charToGlyph(ch);
		d += glyph.getPath(x, 0, SIZE).toPathData(2);
		x += (glyph.advanceWidth / font.unitsPerEm) * SIZE + TRACK;
	}
	out.push({ role: part.role, d });
}
const result = { font: 'Liberation Sans Bold (SIL OFL 1.1)', size: SIZE, width: +x.toFixed(2), parts: out };
const target = fileURLToPath(new URL('../src/wordmark-paths.json', import.meta.url));
writeFileSync(target, JSON.stringify(result, null, '\t') + '\n');
console.log(`wordmark width ${result.width}px → ${target}`);
