import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'path';
import { buildSync } from 'esbuild';

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'bundle-content-script-iife',
      closeBundle() {
        buildSync({
          entryPoints: [resolve(__dirname, 'src/content/content-script.ts')],
          bundle: true,
          outfile: resolve(__dirname, 'dist/content-script.js'),
          format: 'iife',
          minify: false,
          sourcemap: false,
        });
      },
    },
  ],
  resolve: {
    alias: {
      '@': resolve(__dirname, './src'),
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      input: {
        popup: resolve(__dirname, 'popup.html'),
        warning: resolve(__dirname, 'warning.html'),
        settings: resolve(__dirname, 'settings.html'),
        'service-worker': resolve(__dirname, 'src/background/service-worker.ts'),
      },
      output: {
        entryFileNames: (chunkInfo) => {
          if (chunkInfo.name === 'service-worker') {
            return 'service-worker.js';
          }
          return 'assets/[name]-[hash].js';
        },
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash].[ext]',
      },
    },
  },
});
