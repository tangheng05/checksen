import { defineConfig } from 'astro/config';

export default defineConfig({
  site: 'https://checksen.horizxon.tech',
  trailingSlash: 'never',
  build: { format: 'file' },
  devToolbar: { enabled: false },
});
