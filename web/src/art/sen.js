// Sen, the pixel mascot. One grid cell = 1 SVG unit; 0,0 is the ground between the feet.
const INK = '#10201E';
const TONES = { o: '#075A52', a: '#1FBFAB', l: '#74E8CF', h: '#D6FFF3', d: '#109384', f: '#0B6F65' };

function shape(inside, x0, y0, x1, y1, tone) {
  const cells = [];
  for (let y = y0; y <= y1; y++) {
    for (let x = x0; x <= x1; x++) {
      if (!inside(x, y)) continue;
      const edge = !inside(x - 1, y) || !inside(x + 1, y) || !inside(x, y - 1) || !inside(x, y + 1);
      cells.push([x, y, TONES[edge ? 'o' : tone(x, y, (n) => !inside(x - n, y - n), (n) => !inside(x + n, y + n))]]);
    }
  }
  return cells;
}

const inBody = (x, y) => {
  const X = Math.abs(x + 0.5), Y = Math.abs(y + 16.5);
  return X <= 14 && Y <= 13.5 && X ** 1.5 + Y ** 1.5 <= 15.6 ** 1.5;
};
const BODY = shape(inBody, -16, -32, 15, -2, (x, y, hi, lo) => (lo(3) || (lo(5) && x + y > -10) ? 'd' : hi(2) ? 'l' : 'a'));
for (const cell of BODY) {
  const [x, y] = cell;
  if ((x === -8 && y >= -25 && y <= -24) || (x === -7 && y >= -26 && y <= -25) || (x === -5 && y === -27) || (x === -6 && y === -26)) cell[2] = TONES.h;
}
const FEET = [-9, 2].flatMap((f) => shape((x, y) => x >= f && x <= f + 6 && y >= -5 && y <= -1 && !((x === f || x === f + 6) && y === -1), f, -5, f + 6, -1, () => 'f'));
const limb = (len) => shape(
  (x, y) => Math.hypot(x + 0.5, y + 0.5 - Math.min(Math.max(y + 0.5, 0), len)) <= (y > len - 5 ? 3.6 : 2.7),
  -5, -4, 4, len + 4, (x, y, hi, lo) => (hi(1) && y > 1 ? 'l' : lo(1) ? 'd' : 'a'));

const check = (x, y) => {
  const a = ((x + 60) >> 1) % 2, b = ((y + 60) >> 1) % 2;
  return a && b ? '#D22F24' : a || b ? '#F08A7C' : '#FFF6E6';
};
const KRAMA = (() => {
  const g = new Map(), dot = (x, y, c) => g.set(`${x},${y}`, c), E = '#7E1710';
  const box = (x0, y0, x1, y1) => {
    for (let y = y0; y <= y1; y++) for (let x = x0; x <= x1; x++) dot(x, y, x === x0 || x === x1 || y === y0 || y === y1 ? E : check(x, y));
  };
  for (let x = -14; x <= 13; x++) {
    const top = -11 - Math.round((x + 0.5) ** 2 / 62);
    for (let i = 0; i <= 5; i++) dot(x, top + i, i === 0 || i === 5 || x === -14 || x === 13 ? E : check(x, top + i));
  }
  box(8, -8, 12, -5);
  box(4, -8, 8, -3);
  for (const [x0, x1, y] of [[8, 12, -4], [4, 8, -2]]) for (let x = x0; x <= x1; x += 2) { dot(x, y, '#FFF6E6'); dot(x, y + 1, '#D22F24'); }
  box(5, -12, 10, -7);
  return [...g].map(([k, c]) => [...k.split(',').map(Number), c]);
})();

const SANTA = (() => {
  const g = new Map(), dot = (x, y, c) => g.set(`${x},${y}`, c);
  const rows = { '-31': [-9, 8], '-32': [-9, 8], '-33': [-9, 7], '-34': [-9, 6], '-35': [-10, 5], '-36': [-11, 4], '-37': [-13, 3], '-38': [-14, 1], '-39': [-14, -1], '-40': [-12, -4] };
  for (const [k, [a, b]] of Object.entries(rows)) {
    const y = Number(k), up = rows[y - 1];
    for (let x = a; x <= b; x++) dot(x, y, x === a || x === b || !up || x < up[0] || x > up[1] ? '#7E1710' : x > b - 4 ? '#B3231A' : x < a + 3 ? '#F2604F' : '#DB2B20');
  }
  for (let y = -30; y <= -27; y++) for (let x = -12; x <= 11; x++) if (!((y === -30 || y === -27) && (x === -12 || x === 11))) dot(x, y, y === -27 || x > 8 ? '#C9DCE6' : '#fff');
  for (let y = -38; y <= -32; y++) for (let x = -19; x <= -13; x++) if (Math.hypot(x + 16, y + 35) <= 3.4) dot(x, y, x - 16 + y > -66 || y === -32 ? '#C9DCE6' : '#fff');
  return [...g].map(([k, c]) => [...k.split(',').map(Number), c]);
})();

const PARTY = (() => {
  const cells = [];
  for (let y = -42; y <= -28; y++) {
    const half = Math.round((y + 43) * 0.5);
    for (let x = -half; x < half; x++) cells.push([x, y, x === -half || x === half - 1 || y === -28 ? '#8A6400' : ((x + y * 2 + 200) >> 2) % 2 ? '#FFD93B' : '#FFFFFF']);
  }
  for (let y = -45; y <= -42; y++) for (let x = -2; x <= 1; x++) cells.push([x, y, '#E5432F']);
  return cells;
})();

// Joins neighbouring cells of one colour into runs, which keeps the markup small.
function paint(cells) {
  const by = new Map();
  for (const [x, y, c] of cells) (by.get(c) ?? by.set(c, []).get(c)).push([x, y]);
  return [...by].map(([c, list]) => `<path fill="${c}" d="${runs(list)}"/>`).join('');
}
function runs(list) {
  const sorted = [...list].sort((a, b) => a[1] - b[1] || a[0] - b[0]);
  let d = '', i = 0;
  while (i < sorted.length) {
    const [x, y] = sorted[i];
    let n = 1;
    while (i + n < sorted.length && sorted[i + n][1] === y && sorted[i + n][0] === x + n) n++;
    d += `M${x} ${y}h${n + 0.06}v1.06h${-n - 0.06}z`;
    i += n;
  }
  return d;
}
const edge = (cells) => `<path d="${runs(cells)}" fill="#fff" stroke="#fff" stroke-width="3" stroke-linejoin="round"/>`;
const px = (list, c) => `<path fill="${c}" d="${list.map(([x, y, w = 1, h = 1]) => `M${x} ${y}h${w}v${h}h${-w}z`).join('')}"/>`;

const eyes = [-8, 3].map((x) => px([[x + 1, -24, 3, 7], [x, -23, 5, 5]], INK) + `<g class="glint">${px([[x + 1, -23, 2, 2]], '#fff')}${px([[x + 3, -19]], '#74E8CF')}</g>`).join('');
const happy = [-8, 3].map((x) => px([[x, -20, 1, 2], [x + 1, -21, 1, 2], [x + 2, -22, 1, 2], [x + 3, -21, 1, 2], [x + 4, -20, 1, 2]], INK)).join('');
const FACE = {
  open: eyes + px([[-3, -16, 6, 3], [-2, -13, 4, 1]], INK) + px([[-1.5, -14, 3, 1.4]], '#FF6F61'),
  smile: eyes + px([[-3, -16], [-2, -15, 4], [2, -16]], INK),
  happy: happy + px([[-3, -16], [-2, -15, 4], [2, -16]], INK),
  oh: eyes + px([[-7, -27, 2], [-5, -28, 2], [3, -28, 2], [5, -27, 2]], INK) + px([[-1.5, -16, 3, 3]], INK),
};
FACE.shut = [-8, 3].map((x) => px([[x, -20, 5]], INK)).join('') + px([[-3, -16], [-2, -15, 4], [2, -16]], INK);
// One hat per season; CSS shows the one that matches <html data-season>.
const HATS = { christmas: SANTA, newyear: PARTY };
const RIGHT = limb(12), LEFT = limb(9), SHOULDER = [9.1, -15.6];

// right / left: arm angle in degrees (0 hangs down, 90 points sideways, 150 is up).
export function sen({ face = 'open', right = 30, left = 30, legs = true, hold = '' } = {}) {
  const arm = (cells, side, deg, fn) => `<g transform="translate(${side * SHOULDER[0]} ${SHOULDER[1]}) rotate(${-side * deg})">${fn(cells)}</g>`;
  const feet = legs ? FEET : [];
  return `<g class="sen" data-face="${face}">
    ${arm(RIGHT, 1, right, edge)}${arm(LEFT, -1, left, edge)}${edge([...BODY, ...feet, ...KRAMA])}${Object.entries(HATS).map(([k, c]) => `<g class="hat hat-${k}">${edge(c)}</g>`).join('')}
    ${hold ? `<g transform="translate(${SHOULDER[0]} ${SHOULDER[1]}) rotate(${-right})">${hold}</g>` : ''}${arm(RIGHT, 1, right, paint)}${arm(LEFT, -1, left, paint)}
    ${paint(feet)}${paint(BODY)}${paint(KRAMA)}
    <g class="face">${Object.entries(FACE).map(([k, v]) => `<g class="f f-${k}">${v}</g>`).join('')}${px([[-12, -17, 3, 2], [9, -17, 3, 2]], '#FF8F7E')}</g>
    ${Object.entries(HATS).map(([k, c]) => `<g class="hat hat-${k}">${paint(c)}</g>`).join('')}</g>`;
}

export const GLASS = '<path d="M0 8V24" stroke="#10201E" stroke-width="4.4" stroke-linecap="round"/><path d="M0 8V24" stroke="#FFD93B" stroke-width="2.4" stroke-linecap="round"/><circle cy="31" r="7.4" fill="none" stroke="#10201E" stroke-width="4"/><circle cy="31" r="7.4" fill="none" stroke="#FFD93B" stroke-width="2"/><circle class="lens" cy="31" r="6.4" fill="#D6FFF3"/><path d="M3.4 33a4 4 0 0 1-3.2 2.4" stroke="#fff" stroke-width="1.5" stroke-linecap="round" fill="none"/>';
