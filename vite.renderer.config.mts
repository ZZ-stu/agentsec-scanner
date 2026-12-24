import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vite';

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig(({ command }) => ({
  plugins: [
    vue(),
    {
      name: 'agentsec-csp',
      transformIndexHtml: (html) => html.replace(
        '__AGENTSEC_CONNECT_SRC__',
        command === 'serve'
          ? "connect-src 'self' ws://127.0.0.1:5173 ws://localhost:5173 http://127.0.0.1:5173 http://localhost:5173"
          : "connect-src 'self'",
      ),
    },
  ],
  resolve: {
    alias: {
      '@': path.resolve(projectRoot, 'src'),
    },
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
  },
  build: {
    sourcemap: true,
  },
}));
