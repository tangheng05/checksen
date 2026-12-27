for (const player of document.querySelectorAll('[data-player]')) {
  const steps = [...player.querySelectorAll('.steps li')], screens = [...player.querySelectorAll('.screen')], ticks = [...player.querySelectorAll('.ticks i')];
  const toggle = player.querySelector('.toggle'), label = toggle.querySelector('span');
  let at = 0, playing = false, done = false;

  const show = (i) => {
    at = i; done = false;
    steps.forEach((li, k) => {
      li.classList.toggle('on', k === i);
      k === i ? li.firstElementChild.setAttribute('aria-current', 'step') : li.firstElementChild.removeAttribute('aria-current');
    });
    screens.forEach((s, k) => s.classList.toggle('on', k === i));
    ticks.forEach((b, k) => { b.classList.toggle('on', k === i); b.classList.toggle('past', k < i); });
  };
  const play = (on) => {
    playing = on;
    player.classList.toggle('playing', on);
    label.textContent = on ? toggle.dataset.pause : done ? toggle.dataset.again : toggle.dataset.play;
  };
  player.addEventListener('animationend', (e) => {
    if (e.animationName !== 'fill') return;
    if (at < steps.length - 1) return show(at + 1);
    done = true;
    play(false);
  });
  toggle.addEventListener('click', () => {
    if (done) show(0);
    play(!playing);
  });
  steps.forEach((li, i) => li.firstElementChild.addEventListener('click', () => { show(i); play(false); }));
  new IntersectionObserver(([entry]) => { if (!entry.isIntersecting && playing) play(false); }).observe(player);
}

for (const box of document.querySelectorAll('[data-examples]')) {
  const picks = [...box.querySelectorAll('[role=tab]')], panels = [...box.querySelectorAll('[role=tabpanel]')];
  const choose = (i, focus) => {
    picks.forEach((b, k) => { b.setAttribute('aria-selected', k === i); b.tabIndex = k === i ? 0 : -1; });
    panels.forEach((p, k) => { p.hidden = k !== i; });
    if (focus) picks[i].focus();
  };
  picks.forEach((b, i) => {
    b.addEventListener('click', () => choose(i));
    b.addEventListener('keydown', (e) => {
      const to = { ArrowDown: i + 1, ArrowRight: i + 1, ArrowUp: i - 1, ArrowLeft: i - 1, Home: 0, End: picks.length - 1 }[e.key];
      if (to === undefined) return;
      e.preventDefault();
      choose((to + picks.length) % picks.length, true);
    });
  });
}

const menu = document.querySelector('.menu');
document.addEventListener('click', (e) => { if (menu?.open && (!menu.contains(e.target) || e.target.closest('a'))) menu.open = false; });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && menu?.open) menu.open = false; });

for (const play of document.querySelectorAll('[data-quiz]')) {
  const list = JSON.parse(play.dataset.quiz), $ = (s) => play.querySelector(s);
  const asked = $('.asked'), pick = $('.pick'), told = $('.told'), hint = $('.hint'), next = told.querySelector('button'), open = told.querySelector('a');
  const face = play.closest('.quiz').querySelector('.sen'), dots = [...play.querySelectorAll('.count i')];
  let at = 0, right = 0;

  const show = () => {
    asked.textContent = list[at][1];
    pick.hidden = false; told.hidden = open.hidden = true; hint.textContent = '';
    face.dataset.face = 'open';
    dots.forEach((d, i) => d.classList.toggle('on', i === at));
  };
  pick.addEventListener('click', (e) => {
    const button = e.target.closest('button');
    if (!button) return;
    const good = (button.dataset.pick === 'true') === list[at][0], last = at === list.length - 1, title = told.querySelector('b');
    right += good;
    dots[at].className = good ? 'good' : 'bad';
    face.dataset.face = good ? 'happy' : 'oh';
    title.textContent = title.dataset[good ? 'right' : 'wrong'];
    title.className = good ? 'good' : 'bad';
    told.querySelector('p').textContent = list[at][2];
    next.textContent = last ? next.dataset.again : next.dataset.next;
    hint.textContent = last ? `${play.dataset.score.replace('{n}', right)}. ${$('[data-more]').innerHTML}` : '';
    pick.hidden = true; told.hidden = false; open.hidden = !last;
    next.focus({ preventScroll: true });
  });
  next.addEventListener('click', () => {
    if (at === list.length - 1) { at = right = 0; dots.forEach((d) => { d.className = ''; }); } else at++;
    show();
  });
}

// The browser's own smooth scroll covers long distances in rough jumps.
let gliding = 0;
const stopGliding = () => cancelAnimationFrame(gliding);
for (const type of ['wheel', 'touchstart', 'keydown']) addEventListener(type, stopGliding, { passive: true });
document.addEventListener('click', (e) => {
  const link = e.target.closest('a[href*="#"]');
  if (!link || e.metaKey || e.ctrlKey || e.shiftKey || link.pathname !== location.pathname || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const target = document.getElementById(link.hash.slice(1));
  if (!target) return;
  e.preventDefault();
  stopGliding();
  link.closest('details.menu')?.removeAttribute('open');
  const from = scrollY, to = Math.min(from + target.getBoundingClientRect().top - 68, document.documentElement.scrollHeight - innerHeight);
  const time = Math.min(1100, 450 + Math.abs(to - from) / 6);
  let last = performance.now(), spent = 0;
  const step = (now) => {
    spent += Math.min(20, Math.max(0, now - last)); // a slow frame pauses the glide instead of skipping ahead
    last = now;
    const k = Math.min(1, spent / time);
    scrollTo({ top: from + (to - from) * (k < 0.5 ? 4 * k ** 3 : 1 - (2 - 2 * k) ** 3 / 2), behavior: 'instant' });
    if (k < 1) gliding = requestAnimationFrame(step);
    else location.hash = link.hash;
  };
  gliding = requestAnimationFrame(step);
});

if (document.querySelector('.hero')) {
  const links = [...document.querySelectorAll('.bar nav a')];
  const watch = new IntersectionObserver((entries) => {
    for (const { isIntersecting, target } of entries) {
      if (!isIntersecting) continue;
      for (const a of links) a.hash === `#${target.id}` ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current');
    }
  }, { rootMargin: '-50% 0px -50% 0px' });
  document.querySelectorAll('main > section').forEach((s) => watch.observe(s));
}
