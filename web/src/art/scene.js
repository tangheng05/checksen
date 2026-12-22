const INK = '#10201E';
const f = (n) => +n.toFixed(1);

// A string of bulbs. `alt` bulbs are the ones that change colour with the background.
export function lightString(w, drop, n) {
  const y = (t) => 6 + 4 * drop * t * (1 - t);
  const bulbs = Array.from({ length: n }, (_, i) => {
    const t = (i + 0.5) / n;
    return `<g transform="translate(${f(w * t)} ${f(y(t))})"><g class="bulb"><circle r="7" fill="${INK}"/><path d="M-7 0h14v13h-14z" fill="${INK}"/><path class="${i % 2 ? '' : 'alt'}" d="M-8 13h16c8 9 9 14 9 19a17 17 0 0 1-34 0c0-5 1-10 9-19z" fill="${i % 2 ? '#fff' : '#FFD93B'}" stroke="${INK}" stroke-width="4.5" stroke-linejoin="round"/></g></g>`;
  }).join('');
  return `<svg viewBox="0 0 ${w} ${drop * 2 + 50}" aria-hidden="true"><path d="M0 6Q${w / 2} ${6 + 2 * drop} ${w} 6" stroke="${INK}" stroke-width="5" fill="none"/>${bulbs}</svg>`;
}
