import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const root = path.dirname(fileURLToPath(import.meta.url));
export default defineConfig({
  logLevel: 'error',
  build: {
    ssr: path.join(root, 'src/worker/asset-discovery/traversal-cli.ts'),
    target: 'node22',
    outDir: 'dist-traversal',
    emptyOutDir: true,
    minify: false,
    rollupOptions: { external: [/^node:/], output: { format: 'cjs', entryFileNames: 'traversal-test.cjs' } },
  },
});
