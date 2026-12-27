import en from './text/en.json';
import km from './text/km.json';

export const SITE = 'https://checksen.horizxon.tech';
export const BOT = 'https://t.me/CheckSen_bot';
export const COMMUNITY = 'https://t.me/CheckSenAlerts';
export const TIKTOK = 'https://www.tiktok.com/@checksen';
// When the pages last changed, for search engines.
export const UPDATED = '2026-12-27';
export const REPO = 'https://github.com/tangheng05/checksen';
export const TEXT = { en, km };

// `page` is '' for home, or a page like 'guide/qr'. English is at the root, Khmer under /km.
export const href = (lang, page = '') => `/${[lang === 'km' && 'km', page].filter(Boolean).join('/')}`;
