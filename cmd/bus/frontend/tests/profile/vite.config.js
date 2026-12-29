import { svelte } from '@sveltejs/vite-plugin-svelte';
import { contentSecurityPolicy } from '../../vite.config.js';

export default {
  root: 'tests/profile',
  publicDir: false,
  plugins: [svelte({ configFile: false }), contentSecurityPolicy()],
  build: { outDir: '../dist/profile', emptyOutDir: true },
};
