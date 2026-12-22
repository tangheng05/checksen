// Draws every icon from Sen: node scripts/icons.mjs
import { writeFileSync } from 'node:fs';
import sharp from 'sharp';
import { sen } from '../src/art/sen.js';

const out = process.argv[2] ?? new URL('../public/assets/', import.meta.url).pathname;
const TINY = [
  '....oooooooo....',
  '..oollllllaaoo..',
  '.olhhaaaaaaaado.',
  '.olhaaaaaaaaado.',
  'olaaaaaaaaaaaado',
  'olaKKaaaaaaKKado',
  'olaKWaaaaaaKWado',
  'olaKKaaaaaaKKado',
  'olaKKaaaaaaKKado',
  'opaaaKaaaaKaaapo',
  'oaaaaaKKKKaaaado',
  '.oaaaaaaaaaaado.',
  '.rwrwrwrwrwrwrr.',
  '.rrwrwrwrwrwrwr.',
  '..rrrrrrrrrwrr..',
  '.........rwr....',
];
const TINT = { o: '#075A52', l: '#74E8CF', h: '#D6FFF3', a: '#1FBFAB', d: '#109384', K: '#10201E', W: '#FFFFFF', p: '#FF8F7E', r: '#D22F24', w: '#FFF6E6' };
const cells = TINY.flatMap((row, y) => [...row].map((c, x) => (TINT[c] ? `<path fill="${TINT[c]}" d="M${x} ${y}h1v1h-1z"/>` : ''))).join('');
const tiny = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" shape-rendering="crispEdges">${cells}</svg>`;

const bust = sen({ face: 'smile', legs: false })
  .replace(/<g class="hat[^>]*>.*?<\/g>/gs, '')
  .replace(/<g transform="translate\(-?9\.1[^>]*>.*?<\/g>/gs, '')
  .replace(/<g class="f f-(\w+)">(?:<g class="glint">.*?<\/g>|.)*?<\/g>/gs, (all, name) => (name === 'smile' ? all : ''));
const badge = (x, y, size) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${x} ${y} ${size} ${size}"><rect x="${x}" y="${y}" width="${size}" height="${size}" fill="#0C8077"/><circle cx="-.5" cy="-16.5" r="20" fill="#FFD93B" stroke="#10201E" stroke-width="1.6"/>${bust}</svg>`;
const app = badge(-22.5, -38.5, 44);
const photo = badge(-24, -40, 47);

const png = (svg, size) => sharp(Buffer.from(svg), { density: 1200 }).resize(size, size, { kernel: svg === tiny ? 'nearest' : 'lanczos3' }).png({ compressionLevel: 9 }).toBuffer();
const save = (name, data) => writeFileSync(`${out}/${name}`, data);

save('favicon.svg', tiny);
save('checksen-symbol.svg', app);
save('checksen-bot-photo.svg', photo);
for (const [name, svg, size] of [['favicon-16', tiny, 16], ['favicon-32', tiny, 32], ['apple-touch-icon-180', app, 180], ['icon-192', app, 192], ['icon-512', app, 512], ['telegram-bot-photo-640', photo, 640]]) save(`${name}.png`, await png(svg, size));

const sizes = [16, 32, 48], images = await Promise.all(sizes.map((s) => png(tiny, s)));
const head = Buffer.alloc(6 + 16 * sizes.length);
head.writeUInt16LE(1, 2); head.writeUInt16LE(sizes.length, 4);
let at = head.length;
sizes.forEach((s, i) => {
  const e = 6 + 16 * i;
  head[e] = s; head[e + 1] = s; head.writeUInt16LE(1, e + 4); head.writeUInt16LE(32, e + 6); head.writeUInt32LE(images[i].length, e + 8); head.writeUInt32LE(at, e + 12);
  at += images[i].length;
});
save('favicon.ico', Buffer.concat([head, ...images]));
