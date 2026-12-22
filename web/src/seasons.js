// First match wins; dates are month-day in Cambodia time, both ends included. Preview any of them with ?season=<id>.
export const SEASONS = [
  { id: 'christmas', from: '12-01', to: '12-26' },
  { id: 'newyear', from: '12-27', to: '01-03' },
  { id: 'quiet', from: '01-07', to: '01-07' }, // Victory over Genocide Day: no mascot, no lights
];
export const DEFAULT_SEASON = 'normal';
