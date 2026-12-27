const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;

for (const player of document.querySelectorAll('[data-player]')) {
  const steps = [...player.querySelectorAll('.steps li')], screens = [...player.querySelectorAll('.screen')], ticks = [...player.querySelectorAll('.ticks i')];
  const toggle = player.querySelector('.toggle'), label = toggle.querySelector('span');
  let at = 0, playing = false, held = calm, done = false;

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
    done = held = true;
    play(false);
  });
  toggle.addEventListener('click', () => {
    if (done) show(0);
    held = playing;
    play(!playing);
  });
  steps.forEach((li, i) => li.firstElementChild.addEventListener('click', () => { show(i); held = true; play(false); }));
  new IntersectionObserver(([entry]) => {
    if (entry.intersectionRatio < 0.2 && playing) play(false);
    else if (entry.intersectionRatio >= 0.6 && !held) play(true);
  }, { threshold: [0.2, 0.6] }).observe(player.querySelector('.phone'));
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

for (const wall of document.querySelectorAll('[data-wall]')) {
  const glass = wall.querySelector('.glass'), inside = wall.querySelector('.rows-in'), say = wall.querySelector('.found em');
  const hero = wall.parentElement, ZOOM = 1.32;
  let W, H, R, spots = [], from = 0, at = { x: 0, y: 0 }, to = at, turn = 0, timer, seen = false, running = false;

  const draw = () => {
    glass.style.transform = `translate(${at.x - R}px, ${at.y - R}px)`;
    inside.style.transform = `translate(${R - at.x * ZOOM}px, ${R - at.y * ZOOM}px) scale(${ZOOM})`;
  };
  const step = () => {
    at = { x: at.x + (to.x - at.x) * 0.085, y: at.y + (to.y - at.y) * 0.085 };
    draw();
    running = seen && Math.hypot(to.x - at.x, to.y - at.y) > 0.3;
    if (running) requestAnimationFrame(step);
  };
  const go = (spot) => {
    to = spot;
    if (spot.say) say.textContent = spot.say;
    if (calm) { at = to; draw(); } else if (!running) { running = true; requestAnimationFrame(step); }
  };
  const tour = () => {
    clearTimeout(timer);
    if (!seen || !spots.length) return;
    go(spots[turn++ % spots.length]);
    if (!calm) timer = setTimeout(tour, 3400);
  };
  const measure = () => {
    const box = wall.getBoundingClientRect();
    [W, H, R] = [box.width, box.height, glass.offsetWidth / 2];
    inside.style.width = `${W}px`;
    const pitch = hero.querySelector('.pitch').getBoundingClientRect(), wide = innerWidth > 860;
    from = wide ? pitch.right - box.left + R * 1.06 : R * 1.05;
    const until = Math.max(from, W - R * (wide ? 0.85 : 1.05)), copies = inside.children;
    spots = [];
    // Slide each line until one of its giveaways sits where the glass can reach it.
    [...wall.querySelector('.rows-out').children].forEach((row, i) => {
      const marks = [...row.querySelectorAll('b')].map((b) => ({ x: b.offsetLeft - row.offsetLeft + b.offsetWidth / 2, w: b.offsetWidth, say: b.dataset.say }));
      const middle = marks.slice(marks.length / 3, (marks.length / 3) * 2), fits = middle.filter((m) => m.w * ZOOM < R * 1.86);
      const mark = (fits.length ? fits : middle)[i % (fits.length || middle.length)];
      const x = from + ((i * 0.618) % 1) * (until - from), y = row.offsetTop + row.parentElement.offsetTop + row.offsetHeight / 2;
      row.style.marginLeft = copies[i].style.marginLeft = `${x - mark.x}px`;
      if (fits.length && y > R * 1.12 && y < H - R * 1.2) spots.push({ x, y, say: mark.say });
    });
    spots = spots.map((spot, i) => [(i * 0.618) % 1, spot]).sort((a, b) => a[0] - b[0]).map(([, spot]) => spot);
    at = to = spots[0];
    say.textContent = at.say;
    turn = 0;
    draw();
    wall.classList.add('ready');
  };
  const follow = (e) => {
    if (e.pointerType !== 'mouse') return;
    const box = wall.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
    if (x < from - R) return;
    clearTimeout(timer);
    const near = [...wall.querySelectorAll('[data-say]')].map((b) => {
      const r = b.getBoundingClientRect();
      return { d: Math.hypot(Math.max(r.left - e.clientX, 0, e.clientX - r.right), r.top + r.height / 2 - e.clientY), say: b.dataset.say };
    }).sort((a, b) => a.d - b.d)[0];
    go({ x: Math.max(x, from), y, say: near.d < R * 0.6 ? near.say : undefined });
    timer = setTimeout(tour, 2600);
  };
  document.fonts.ready.then(() => {
    measure();
    new IntersectionObserver(([entry]) => { seen = entry.isIntersecting; tour(); }).observe(wall);
  });
  let width = innerWidth;
  addEventListener('resize', () => { if (innerWidth !== width) { width = innerWidth; measure(); tour(); } });
  hero.addEventListener('pointermove', follow);
}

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
