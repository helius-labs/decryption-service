import { defineConfig } from "tsup";

export default defineConfig({
  entry: { index: "src/index.ts" },
  // ESM only: `@heliuslabs/spr`, which the client imports, ships no CommonJS.
  format: ["esm"],
  dts: true,
  clean: true,
  sourcemap: true,
  treeshake: true,
  external: ["@heliuslabs/spr", "@solana/kit"],
});
