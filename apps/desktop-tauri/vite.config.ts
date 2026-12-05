import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// No proxy, no remote asset fetching: the WebView CSP sets connect-src 'none'.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    strictPort: true,
    port: 5173,
  },
  build: {
    target: "es2022",
    sourcemap: false,
    assetsInlineLimit: 0,
  },
});
