import { mkdir } from 'node:fs/promises';
import { build } from 'esbuild';

await mkdir('app/static/vendor', { recursive: true });
await build({
  entryPoints: ['@vercel/blob/client'],
  bundle: true,
  platform: 'browser',
  format: 'esm',
  target: ['es2020'],
  outfile: 'app/static/vendor/vercel-blob-client.js',
  minify: true,
  sourcemap: false,
});
console.log('Built local Vercel Blob browser client.');
