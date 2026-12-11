import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { loadEnv } from 'vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  const emulators = env.VITE_USE_FIREBASE_EMULATORS === 'true';
  const projectId = env.VITE_FIREBASE_PROJECT_ID;
  return {
    plugins: [react()],
    server: emulators && projectId ? {
      proxy: {
        '/api': {
          target: 'http://127.0.0.1:5001',
          changeOrigin: true,
          rewrite: (path) => `/${projectId}/us-central1/api${path.replace(/^\/api/, '')}`
        }
      }
    } : undefined
  };
});
