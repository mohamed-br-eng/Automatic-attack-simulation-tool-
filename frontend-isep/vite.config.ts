import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  css: {
    preprocessorOptions: {
      scss: {
        // Boosted/Bootstrap still use legacy Sass APIs; these warnings are harmless.
        silenceDeprecations: ['import', 'mixed-decls', 'color-functions', 'global-builtin'],
        quietDeps: true,
      },
    },
  },
})
