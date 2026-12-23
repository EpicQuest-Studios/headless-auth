import { defineConfig } from "tsdown";

export default defineConfig([
  // The npm package: readable, for apps with their own build.
  { entry: "src/index.ts", format: "esm", outDir: "dist/npm", platform: "neutral", dts: { sourcemap: false } },
  // One small file that the server hands out at /v1/elements.js.
  {
    entry: { "headless-auth": "src/index.ts" },
    format: "esm",
    outDir: "dist/browser",
    platform: "browser",
    dts: false,
    minify: true,
  },
]);
