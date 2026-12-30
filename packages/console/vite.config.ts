import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      '/admin/api': 'http://127.0.0.1:4780',
      '/api': 'http://127.0.0.1:4780',
      '/mcp': 'http://127.0.0.1:4780',
      '/openapi.json': 'http://127.0.0.1:4780',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
