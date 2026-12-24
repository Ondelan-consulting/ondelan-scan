import { defineConfig } from "vite";
import { resolve } from "node:path";

export default defineConfig({
  // Relative URLs so the site works at /ondelan-scan/ on github.io and at the
  // root of scan.ondelan.com after the custom domain is attached.
  base: "./",
  build: {
    rollupOptions: {
      input: {
        main: resolve(__dirname, "index.html"),
        terms: resolve(__dirname, "terms.html"),
        privacy: resolve(__dirname, "privacy.html"),
      },
    },
  },
});
