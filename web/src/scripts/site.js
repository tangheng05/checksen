import { gsap } from 'gsap';
import { ScrollTrigger } from 'gsap/ScrollTrigger';
gsap.registerPlugin(ScrollTrigger);
const $ = (s) => document.querySelector(s);
const portrait = () => matchMedia('(max-width: 700px) and (min-height: 501px), (orientation: portrait)').matches;
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const senEl = $('.sen-box .sen'), sun = $('.sun'), stage = $('.stage');
let mood = 'open', busy = false;
const face = (f) => { senEl.dataset.face = f; };
const setMood = (m) => { if (m === mood) return; mood = m; if (!busy) face(m); };

const fill = () => {
  const r = sun.offsetWidth / 2, x = sun.offsetLeft + r, y = sun.offsetTop + r;
  return (Math.hypot(Math.max(x, stage.offsetWidth - x), Math.max(y, stage.offsetHeight - y)) / r) * 1.06;
};
gsap.set('.pool', { scale: 0 });
gsap.set('.two .pop, .two .say, .two .btn', { autoAlpha: 0, y: 50 });
gsap.set('.verdict', { autoAlpha: 0, scale: 2.2, rotation: 8 });
document.documentElement.classList.add('ready');
const tl = gsap.timeline({ paused: calm, defaults: { ease: 'none' } })
  .to({}, { duration: 0.12 })
  .to('.sen-box', { xPercent: -6, duration: 0.5, ease: 'sine.inOut' }, 0.12)
  .to(sun, { scale: fill, duration: 0.5, ease: 'power2.in' }, 0.12)
  .to('.bar', { color: '#10201E', duration: 0.04 }, 0.38)
  .to('.bar .small', { backgroundColor: '#fff', duration: 0.04 }, 0.38)
  .to('.hero .alt', { fill: '#E5432F', duration: 0.1 }, 0.45)
  .set('.one', { autoAlpha: 0 }, 0.62)
  .to('.pool', { scale: 1, duration: 0.28, ease: 'back.out(1.5)' }, 0.6)
  .to('.two .pop, .two .say, .two .btn', { autoAlpha: 1, y: 0, duration: 0.16, stagger: 0.04, ease: 'back.out(1.6)' }, 0.66)
  .to('.hero mark', { backgroundSize: '100% 100%', duration: 0.14 }, 0.72)
  .to('.hero .lens', { fill: '#E5432F', duration: 0.05 }, 0.84)
  .to('.verdict', { autoAlpha: 1, scale: 1, rotation: -5, duration: 0.1, ease: 'back.out(2)' }, 0.85)
  .to({}, { duration: 0.15 });
const at = (p) => setMood(p > 0.74 ? 'oh' : 'open');
ScrollTrigger.create({
  trigger: '.hero', start: 'top top', end: 'bottom bottom', invalidateOnRefresh: true,
  ...(calm ? {} : { animation: tl, scrub: 0.6 }),
  onUpdate: ({ progress }) => { if (calm) tl.progress(progress > 0.4 ? 1 : 0); at(progress); },
});

// Phones set to large text: let long titles wrap, and shrink Sen until the card is off the button.
const fit = () => {
  const msg = $('.msg'), box = $('.sen-box'), one = $('.one'), btn = $('.one .btn');
  document.querySelectorAll('.title .pop, .one .mid').forEach((p) => { p.classList.remove('wrap'); p.classList.toggle('wrap', p.offsetWidth > innerWidth - 16); });
  stage.style.removeProperty('--w');
  stage.style.removeProperty('--d');
  msg.style.removeProperty('--mw');
  stage.classList.remove('tight');
  if (!portrait()) return;
  // Offsets ignore the pop-in animation; the card's tilt lifts one corner.
  const space = () => msg.offsetTop - msg.offsetWidth * 0.035 - (one.offsetTop + btn.offsetTop + btn.offsetHeight + 7);
  const full = box.offsetWidth;
  if (space() < 2) msg.style.setProperty('--mw', `${Math.min(innerWidth - 64, msg.offsetWidth * 1.35)}px`);
  for (let i = 0; i < 4 && space() < 2 && box.offsetWidth > full * 0.5; i++) stage.style.setProperty('--w', `${Math.max(full * 0.5, box.offsetWidth - (6 - space()) / 0.68)}px`);
  stage.classList.toggle('tight', space() < 0);
  const over = one.offsetTop + btn.offsetTop + btn.offsetHeight + 16 - sun.offsetTop;
  if (over > 0) { stage.style.setProperty('--d', `${sun.offsetWidth - over}px`); ScrollTrigger.refresh(); }
};
const refit = new ResizeObserver(() => { if (scrollY < 40) fit(); });
refit.observe($('.one'));
refit.observe($('.paper'));
let fitWidth = innerWidth;
addEventListener('resize', () => { if (innerWidth !== fitWidth) { fitWidth = innerWidth; fit(); } });

// Eyes: whole pixels only, so he stays pixel art.
const look = (e) => {
  const b = senEl.getBoundingClientRect(), dx = e.clientX - (b.left + b.width * 0.42), dy = e.clientY - (b.top + b.height * 0.55), d = Math.hypot(dx, dy) || 1;
  senEl.querySelector('.face').setAttribute('transform', d < 40 ? '' : `translate(${Math.round((dx / d) * 2)} ${Math.round((dy / d) * 1.4)})`);
};
addEventListener('pointermove', look, { passive: true });
addEventListener('pointerdown', look, { passive: true });

const blink = () => { if (!busy && mood === 'open') { face('shut'); setTimeout(() => !busy && face(mood), 130); } setTimeout(blink, 2600 + Math.random() * 3200); };
if (!calm) {
  setTimeout(blink, 2400);
  document.querySelectorAll('.bulb').forEach((b) => b.addEventListener('pointerenter', (e) => {
    if (gsap.isTweening(b)) return;
    gsap.timeline().to(b, { '--swing': e.movementX < 0 ? '26deg' : '-26deg', duration: 0.16, ease: 'power2.out' }).to(b, { '--swing': '0deg', duration: 1.6, ease: 'elastic.out(1, .28)' });
  }));
}

// ---- tap Sen to make him hop
const hop = (box, el, after) => {
  if (box.dataset.busy) return;
  box.dataset.busy = 1;
  const before = el.dataset.face;
  el.dataset.face = 'happy';
  const done = () => { delete box.dataset.busy; el.dataset.face = before; after?.(); };
  if (calm) { setTimeout(done, 900); return; }
  const body = box.querySelector('.hop');
  gsap.timeline({ onComplete: done })
    .to(body, { scaleY: 0.86, scaleX: 1.08, duration: 0.1 })
    .to(body, { yPercent: -24, scaleY: 1.06, scaleX: 0.96, duration: 0.24, ease: 'power2.out' })
    .to(body, { yPercent: 0, duration: 0.2, ease: 'power2.in' })
    .to(body, { scaleY: 0.88, scaleX: 1.08, duration: 0.07 })
    .to(body, { scaleY: 1, scaleX: 1, duration: 0.4, ease: 'elastic.out(1, .5)' });
};
$('.sen-box').addEventListener('click', () => { if (busy) return; wake(); busy = true; hop($('.sen-box'), senEl, () => { busy = false; face(mood); }); });
$('.waver').addEventListener('click', () => hop($('.waver'), $('.waver .sen')));

// ---- he falls asleep when nobody moves
let napTimer;
const wake = () => {
  clearTimeout(napTimer);
  if (mood === 'shut') { stage.classList.remove('nap'); mood = 'open'; if (!busy) face('open'); }
  if (!calm) napTimer = setTimeout(() => { if (mood === 'open' && !busy) { mood = 'shut'; face('shut'); stage.classList.add('nap'); } }, 25000);
};
['pointermove', 'pointerdown', 'scroll', 'keydown'].forEach((e) => addEventListener(e, wake, { passive: true }));
wake();

// ---- examples: the sticker flies into the phone, Sen reads it, the circle takes the colour of the answer
const examples = $('.examples'), picks = [...document.querySelectorAll('.pick')], threads = [...document.querySelectorAll('.thread')];
const buddy = $('.buddy .sen'), disc4 = $('.disc4');
let shown = -1, answerTimer, nextTimer, auto = !calm, inView = false;
const answer = (i) => {
  disc4.dataset.level = threads[i].dataset.level;
  buddy.dataset.face = 'oh';
  if (!calm) gsap.fromTo('.buddy .hop', { yPercent: 0 }, { yPercent: -9, duration: 0.13, yoyo: true, repeat: 1, ease: 'power2.out' });
};
const queue = () => { clearTimeout(nextTimer); if (auto && inView) nextTimer = setTimeout(() => (document.hidden ? queue() : play((shown + 1) % picks.length)), 7000); };
const play = (i) => {
  shown = i;
  examples.classList.toggle('auto', auto);
  picks.forEach((x, k) => x.setAttribute('aria-pressed', k === i));
  threads.forEach((x, k) => { x.hidden = k !== i; });
  $('.picked').textContent = picks[i].textContent;
  clearTimeout(answerTimer);
  delete disc4.dataset.level;
  buddy.dataset.face = 'smile';
  answerTimer = setTimeout(answer, calm ? 0 : 1500, i);
  queue();
  if (calm) return;
  const icon = picks[i].querySelector('.px'), from = icon.getBoundingClientRect(), to = threads[i].querySelector('.out').getBoundingClientRect(), home = examples.getBoundingClientRect();
  const fly = icon.cloneNode(true);
  fly.classList.add('fly');
  fly.style.width = `${from.width}px`;
  examples.append(fly);
  gsap.timeline({ onComplete: () => fly.remove() })
    .set(fly, { x: from.left - home.left, y: from.top - home.top })
    .to(fly, { x: to.left + to.width / 2 - home.left, duration: 0.42, ease: 'power1.in' })
    .to(fly, { y: to.top + 20 - home.top, duration: 0.42, ease: 'back.in(1.6)' }, 0)
    .to(fly, { scale: 1.9, rotation: 200, duration: 0.42 }, 0)
    .to(fly, { scale: 0, duration: 0.1 });
};
const showReply = (i) => {
  const over = threads[i].getBoundingClientRect().bottom + 16 - innerHeight;
  if (over > 0) glide(scrollY + Math.min(over, Math.max(0, $('.chat').getBoundingClientRect().top - 8)));
};
picks.forEach((p, i) => p.addEventListener('click', () => { auto = false; $('.threads').setAttribute('aria-live', 'polite'); play(i); showReply(i); }));
ScrollTrigger.create({ trigger: '.demo', start: 'top 70%', end: 'bottom 20%', onToggle: ({ isActive }) => { inView = isActive; if (isActive && shown < 0) play(0); else if (isActive) queue(); else clearTimeout(nextTimer); } });

// ---- what it checks: scrolling deals the cards one by one, and each deal washes in a new colour
const checks = $('.checks'), helper = $('.helper .sen'), wash = $('.wash');
const cards = [...checks.querySelectorAll('.card')], kinds = [...checks.querySelectorAll('.kinds li')], bits = [...checks.querySelectorAll('.bits i')];
const COLOURS = ['mint', 'yellow', 'teal'];
let dealt = 0, stampTimer;
const react = (i) => {
  const stamp = cards[i].querySelector('.stamp'), scam = !!stamp;
  checks.classList.toggle('mild', scam && stamp.classList.contains('sus'));
  cards[i].classList.toggle('stamped', scam);
  checks.classList.toggle('alarm', scam);
  helper.dataset.face = scam ? 'oh' : 'smile';
};
const deal = (i) => {
  if (i === dealt) return;
  const colour = COLOURS[i % COLOURS.length];
  dealt = i;
  cards.forEach((c, k) => { c.classList.remove('stamped'); c.classList.toggle('on', k === i); c.classList.toggle('gone', k < i); c.classList.toggle('next', k === i + 1); c.classList.toggle('later', k === i + 2); });
  [kinds, bits].forEach((set) => set.forEach((x, k) => x.classList.toggle('on', k === i)));
  checks.classList.remove('alarm');
  helper.dataset.face = 'smile';
  clearTimeout(stampTimer);
  stampTimer = setTimeout(react, calm ? 0 : 520, i);
  gsap.killTweensOf(wash);
  if (calm) { checks.dataset.wash = colour; return; }
  wash.dataset.colour = colour;
  gsap.fromTo(wash, { scale: 0 }, { scale: 1, duration: 0.6, ease: 'power2.inOut', onComplete: () => { checks.dataset.wash = colour; gsap.set(wash, { scale: 0 }); } });
};
cards[1].classList.add('next');
cards[2].classList.add('later');
const run = ScrollTrigger.create({
  trigger: checks, start: 'top top', end: 'bottom bottom',
  onEnter: () => react(dealt),
  onUpdate: ({ progress }) => deal(Math.min(cards.length - 1, Math.floor(progress * cards.length))),
});
const spotOf = (i) => run.start + ((i + 0.5) / cards.length) * (run.end - run.start);
kinds.forEach((li, i) => {
  const button = li.querySelector('button');
  button.addEventListener('click', () => glide(spotOf(i)));
  button.addEventListener('focus', () => { if ((i !== dealt || !run.isActive) && button.matches(':focus-visible')) scrollTo({ top: spotOf(i), behavior: 'instant' }); });
});
// Turning the phone changes the scene's height, so go back to the card that was open.
let held = null, width = innerWidth;
addEventListener('resize', () => { if (innerWidth !== width) { width = innerWidth; if (run.isActive) held ??= dealt; } });
ScrollTrigger.addEventListener('refresh', () => { if (held === null) return; const i = held; held = null; scrollTo({ top: spotOf(i), behavior: 'instant' }); });

// ---- scroll cues, where the page is pinned and could look stuck
const glide = (top) => scrollTo({ top, behavior: calm ? 'auto' : 'smooth' });
const topOf = (el) => el.getBoundingClientRect().top + scrollY;
$('.stage .cue').addEventListener('click', () => { const end = $('.hero').offsetHeight - innerHeight; glide(scrollY < end * 0.9 ? end : topOf(examples)); });
$('.scene .cue').addEventListener('click', () => glide(dealt < cards.length - 1 ? run.start + ((dealt + 1.5) / cards.length) * (run.end - run.start) : topOf($('.reports'))));

// ---- the next colour opens as a circle
if (!calm) document.querySelectorAll('.bloom').forEach((b) => {
  const sec = b.firstElementChild;
  const set = (p) => { sec.style.clipPath = p >= 1 ? '' : `circle(${Math.hypot(innerWidth / 2, innerHeight) * 1.05 * p}px at 50% 12vh)`; };
  ScrollTrigger.create({ trigger: b, start: 'top 85%', end: 'top 5%', onUpdate: (s) => set(s.progress), onRefresh: (s) => set(s.progress) });
});

// ---- reports: the shield fills as three people report
const count = $('.count span'), digits = [...$('.count').dataset.digits];
const level = (n) => { gsap.to('.level', { attr: { y: 19 - (19 * n) / 3 }, duration: calm ? 0 : 0.5, ease: 'back.out(1.6)' }); count.textContent = digits[n]; $('.shield').classList.toggle('full', n === 3); $('.guard .sen').dataset.face = n === 3 ? 'happy' : 'smile'; };
const people = [...document.querySelectorAll('.three li')];
gsap.set('.level', { attr: { y: 19 } });
ScrollTrigger.create({ trigger: '.report-row', start: 'top 80%', end: 'top 25%', onUpdate: ({ progress: p }) => { const n = Math.min(3, Math.floor(p * 3.6)); if (digits[n] !== count.textContent) level(n); people.forEach((x, i) => x.classList.toggle('on', p * 3.6 >= i + 0.4)); }, onRefresh: ({ progress: p }) => { level(Math.min(3, Math.floor(p * 3.6))); people.forEach((x, i) => x.classList.toggle('on', p * 3.6 >= i + 0.4)); } });

// ---- privacy: the padlock closes
ScrollTrigger.create({ trigger: '.lock-row', start: 'top 45%', onToggle: (s) => $('.padlock').classList.toggle('shut', s.isActive || s.progress === 1) });

// ---- Sen peeks out from behind something on screen now and then
if (!calm && document.documentElement.dataset.season !== 'quiet') {
  const narrow = matchMedia('(max-width: 900px)'), spots = [...document.querySelectorAll('[data-peek]')], tpl = $('#peeker');
  let last;
  const peek = () => {
    const free = spots.filter((s) => { if (s.dataset.peek === (narrow.matches ? 'wide' : 'narrow')) return false; const r = s.getBoundingClientRect(); return r.top > 115 && r.top < innerHeight * 0.9; });
    const fresh = free.filter((s) => s !== last), from = fresh.length ? fresh : free;
    const spot = from[Math.floor(Math.random() * from.length)];
    if (!spot || document.hidden) { setTimeout(peek, 2500); return; }
    last = spot;
    const el = tpl.content.firstElementChild.cloneNode(true), sen = el.querySelector('.sen');
    el.style.setProperty('--at', `${12 + Math.random() * 60}%`);
    spot.prepend(el);
    const art = el.firstElementChild;
    let left = false;
    const leave = () => { if (left) return; left = true; gsap.killTweensOf(art); gsap.to(art, { yPercent: 105, duration: 0.25, ease: 'power2.in', onComplete: () => { el.remove(); setTimeout(peek, 9000 + Math.random() * 12000); } }); };
    el.addEventListener('click', () => { if (left) return; sen.dataset.face = 'happy'; gsap.fromTo(art, { yPercent: 0 }, { yPercent: -14, yoyo: true, repeat: 1, duration: 0.14, onComplete: leave }); }, { once: true });
    gsap.fromTo(art, { yPercent: 105 }, { yPercent: 0, duration: 0.5, ease: 'back.out(1.7)', onComplete: () => gsap.delayedCall(2.6, () => art.isConnected && !gsap.isTweening(art) && leave()) });
  };
  setTimeout(peek, 3000);
}

