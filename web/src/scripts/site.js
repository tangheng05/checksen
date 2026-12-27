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
