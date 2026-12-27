import { SITE, UPDATED, href } from '../site.js';
import { guides } from '../text/guide.js';
import { SCAMS } from '../text/scams.js';

const pages = ['', 'guide', ...guides('en').map((g) => `guide/${g.id}`), 'scams', ...SCAMS.map((s) => `scams/${s.id}`), 'features', 'privacy'];
const alternates = (page) => [['km', 'km'], ['en', 'en'], ['x-default', 'en']]
  .map(([tag, lang]) => `<xhtml:link rel="alternate" hreflang="${tag}" href="${SITE}${href(lang, page)}"/>`).join('');

export const GET = () => new Response(`<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${pages.flatMap((page) => ['en', 'km'].map((lang) => `<url><loc>${SITE}${href(lang, page)}</loc><lastmod>${UPDATED}</lastmod>${alternates(page)}</url>`)).join('\n')}
</urlset>
`);
