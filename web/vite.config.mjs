import { defineConfig } from 'vite';
import path from 'node:path';

export default defineConfig({
  root: path.resolve('web'),
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'esnext',
  },
  worker: {
    format: 'es',
  },
  optimizeDeps: {
    exclude: ['@nymproject/mix-tunnel', '@nymproject/mix-fetch', '@nymproject/mix-dns', '@nymproject/mix-websocket'],
  },
});
