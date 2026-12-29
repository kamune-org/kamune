import { execFileSync } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import { build } from 'vite';

const cases = execFileSync(
  'go',
  ['run', '-tags', 'kamune_v3_integration', '../../../internal/clienttest/comparison'],
  { encoding: 'utf8' }
);
const [bundle] = await build({
  configFile: false,
  plugins: [svelte()],
  publicDir: false,
  define: { SCENARIOS: cases, 'process.env.NODE_ENV': '"production"' },
  build: {
    write: false,
    lib: { entry: 'tests/comparison/main.ts', name: 'trial', formats: ['iife'] },
  },
});
const js = bundle.output.find((file) => file.type === 'chunk').code;
const css = bundle.output.find((file) => file.fileName.endsWith('.css')).source;
const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
  content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Kamune fingerprint comparison trial</title><style>${css}</style>
</head><body><script>${js.replaceAll('</script', '<\\/script')}</script></body></html>`;
await mkdir('tests/dist', { recursive: true });
await writeFile('tests/dist/kamune-comparison.html', page);
