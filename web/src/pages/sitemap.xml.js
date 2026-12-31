import { SITE, TEXT, UPDATED, film, href } from '../site.js';
import { guides } from '../text/guide.js';
import { SCAMS } from '../text/scams.js';

const pages = ['', 'guide', ...guides('en').map((g) => `guide/${g.id}`), 'scams', ...SCAMS.map((s) => `scams/${s.id}`), 'features', 'privacy'];
const alternates = (page) => [['km', 'km'], ['en', 'en'], ['x-default', 'en']]
  .map(([tag, lang]) => `<xhtml:link rel="alternate" hreflang="${tag}" href="${SITE}${href(lang, page)}"/>`).join('');

const escape = (text) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const video = (page, lang) => {
  const guide = guides(lang).find((g) => `guide/${g.id}` === page && g.video);
  if (!guide) return '';
  const file = SITE + film(guide.id, lang), [title, description] = TEXT[lang].seo[guide.id].map(escape);
  return `<video:video><video:thumbnail_loc>${file}.jpg</video:thumbnail_loc><video:title>${title}</video:title><video:description>${description}</video:description><video:content_loc>${file}.mp4</video:content_loc><video:duration>${guide.video}</video:duration></video:video>`;
};

export const GET = () => new Response(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml" xmlns:video="http://www.google.com/schemas/sitemap-video/1.1">
${pages.flatMap((page) => ['en', 'km'].map((lang) => `<url><loc>${SITE}${href(lang, page)}</loc><lastmod>${UPDATED}</lastmod>${alternates(page)}${video(page, lang)}</url>`)).join('\n')}
</urlset>
`);
