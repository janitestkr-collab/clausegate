import { readFileSync } from 'node:fs';
import { PUBLISHED_BUNDLE } from './src/bundle-manifest';
import { defineConfig } from 'vite';

export default defineConfig({
  base: '/',
  define: {
    __CI_EVIDENCE__: JSON.stringify(PUBLISHED_BUNDLE.url ?
      readFileSync('public' + PUBLISHED_BUNDLE.url, 'utf8') : ''),
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
    minify: 'esbuild',
  },
});
