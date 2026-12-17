import { defineConfig } from "tsdown";

export default defineConfig({
  entry: { "headless-auth": "src/index.ts" },
  format: ["esm"],
  clean: true,
  minify: true,
});
