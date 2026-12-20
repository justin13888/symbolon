import { defineConfig } from "vite";

// The server's content security policy allows only files, so nothing may end up inside the HTML.
export default defineConfig({
  build: { target: "es2023", assetsInlineLimit: 0, modulePreload: { polyfill: false } },
});
