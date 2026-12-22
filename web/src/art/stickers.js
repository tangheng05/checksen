// Pixel stickers with a security meaning, drawn like Sen: one character is one pixel.
const INK = '#10201E';
const COLOURS = { k: INK, y: '#FFD93B', o: '#E5A91F', s: '#C9DCE6', w: '#fff', r: '#E5432F', d: '#A8281A', t: '#1FBFAB', g: '#0C8077' };

function draw(rows, dy = 0) {
  const by = {};
  let all = '';
  rows.forEach((row, y) => [...row].forEach((c, x) => {
    if (c === '.') return;
    const d = `M${x} ${y + dy}h1.05v1.05h-1.05z`;
    by[c] = (by[c] ?? '') + d;
    all += d;
  }));
  return { edge: `<path d="${all}" fill="#fff" stroke="#fff" stroke-width="2.4" stroke-linejoin="round"/>`, ink: Object.entries(by).map(([c, d]) => `<path d="${d}" fill="${COLOURS[c]}"/>`).join('') };
}
const wrap = (w, h, body, cls) => `<svg class="px ${cls}" viewBox="-2 -2 ${w + 4} ${h + 4}" aria-hidden="true">${body}</svg>`;

const SHACKLE = ['...kkkkkkk...', '..ksssssssk..', '..kskkkkksk..', '..ksk...ksk..', '..ksk...ksk..', '..ksk...ksk..', '..ksk...ksk..'];
const LOCK = ['kkkkkkkkkkkkk', 'kyyyyyyyyyyyk', 'kyyyyyyyyyyok', 'kyyyykkkyyyok', 'kyyyykkkyyyok', 'kyyyyykyyyyok', 'kyyyyykyyyyok', 'kyyyyyyyyyyok', 'koooooooooook', 'kkkkkkkkkkkkk'];
export function padlock() {
  const s = draw(SHACKLE), b = draw(LOCK, 6);
  return wrap(13, 16, `<g class="shackle">${s.edge}</g>${b.edge}<g class="shackle">${s.ink}</g>${b.ink}`, 'padlock');
}

const HOOK = ['...kkk.....', '...k.k.....', '...kkk.....', ...Array(7).fill('....ks.....'), '....ks...k.', '....ks..kk.', '....ks.kkk.', '....ks..sk.', '....kss.sk.', '.....kkssk.', '......kkk..'];
export const hook = () => { const h = draw(HOOK); return wrap(11, 17, h.edge + h.ink, 'hook'); };

const BUG = ['...k.....k...', '....k...k....', '....kkkkk....', '...kwkkkwk...', 'k..kkkkkkk..k', '.krrrrkrrrdk.', '..rrdrkrdrd..', 'kkrrrrkrrrdkk', '..rdrrkrrdd..', '.krrrrkrrrdk.', 'k..rrrkrrd..k', '....rrkrd....'];
export const bug = () => { const b = draw(BUG); return wrap(13, 12, b.edge + b.ink, 'bug'); };

const simple = (rows, cls) => { const d = draw(rows); return wrap(rows[0].length, rows.length, d.edge + d.ink, cls); };
export const code = () => simple(['kkkkkkkkkkkkk', 'kwwwwwwwwwwwk', 'kwwwwwwwwwwwk', 'kwrrwrrwrrwwk', 'kwrrwrrwrrwwk', 'kwwwwwwwwwwwk', 'kwwwwwwwwwwwk', 'kkkkkwwkkkkkk', '....kwk......', '....kk.......'], 'code');
export const coin = () => simple(['...kkkkkk...', '.kkyyyyyykk.', '.kyyykkyyok.', 'kyykkkkkkyok', 'kyykkyyyyyok', 'kyyykkkkyyok', 'kyyyyyykkyok', 'kyykkkkkkyok', '.kyyykkyyok.', '.kkoooookkk.', '...kkkkkk...'], 'coin');
export const mic = () => simple(['...kkkkk...', '..kttttgk..', '..kttttgk..', '..kttttgk..', 'k.kttttgk.k', 'k.kttttgk.k', 'kk.kgggk.kk', '.kkkkkkkkk.', '....kkk....', '....kkk....', '..kkkkkkk..'], 'mic');

export const question = () => simple(['..kkkkkkk..', '.kyyyyyyok.', 'kyyykkkyyok', 'kyyk...kyok', 'kkk...kyyok', '.....kyyok.', '....kyyok..', '...kyyok...', '...kyyok...', '...kkkkk...', '...........', '...kkkkk...', '...kyyok...', '...kyyok...', '...kkkkk...'], 'question');

const SHIELD = Array.from({ length: 19 }, (_, y) => {
  const half = y < 9 ? 8 : Math.round(8 * Math.sqrt(1 - ((y - 8) / 11) ** 2));
  return Array.from({ length: 17 }, (_, x) => {
    const d = Math.abs(x - 8);
    if (d > half) return '.';
    if (d === half || y === 0 || y === 18 || (y > 8 && d >= half - 1 && d > 8 * Math.sqrt(Math.max(0, 1 - ((y - 7) / 11) ** 2)))) return 'k';
    if ((x === 8 || x === 7 || x === 9) && ((y > 3 && y < 11) || y === 13 || y === 12)) return '!';
    return x > 8 ? '2' : '1';
  }).join('');
});
const paint = (a, b, mark) => SHIELD.map((r) => r.replaceAll('1', a).replaceAll('2', b).replaceAll('!', mark));
// `.level` is slid up as reports come in.
export function shield() {
  const empty = draw(paint('s', 's', 'w')), full = draw(paint('y', 'o', 'k'));
  return wrap(17, 19, `<clipPath id="shield-level"><rect class="level" x="-1" y="0" width="19" height="19"/></clipPath>${empty.edge}${empty.ink}<g clip-path="url(#shield-level)">${full.ink}</g>`, 'shield');
}
