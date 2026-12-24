import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  define: {
    __AGENTSEC_BUILD_ANALYZER_PUBKEY__: JSON.stringify(process.env.AGENTSEC_EPHEMERAL_ANALYZER_PUBKEY ?? ''),
  },
  ssr: {
    noExternal: ['zod', 'web-tree-sitter', '@huggingface/tokenizers'],
  },
  build: {
    ssr: path.resolve(projectRoot, 'src/cli/scan-cli.ts'),
    target: 'node22',
    outDir: 'dist-worker',
    emptyOutDir: false,
    sourcemap: true,
    minify: false,
    rollupOptions: {
      external: [/^node:/, 'onnxruntime-node'],
      output: {
        format: 'cjs',
        entryFileNames: 'cli.cjs',
      },
    },
  },
});
