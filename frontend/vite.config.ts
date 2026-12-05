import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// `npm run build` writes the dashboard into the Python package, which serves it.
// `npm run dev` serves the UI on :5173 and forwards /api to `agent-guard serve` on :8765.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "../src/agent_guard/static", emptyOutDir: true },
  server: { proxy: { "/api": "http://127.0.0.1:8765" } },
});
