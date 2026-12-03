import { defineConfig } from "tsup";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    wire: "src/wire.ts",
  },
  // ESM only: `@heliuslabs/spr`, which the client imports, ships no CommonJS.
  format: ["esm"],
  dts: true,
  clean: true,
  sourcemap: true,
  // Shared code is hoisted into chunks instead of being copied into each entry.
  splitting: true,
  treeshake: true,
  external: ["@heliuslabs/spr", "@solana/kit"],
});
