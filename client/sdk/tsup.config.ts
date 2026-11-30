import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { defineConfig } from "tsup";

const PACKAGE_ROOT = dirname(fileURLToPath(import.meta.url));

function verifyProductionBoundary(): void {
  const roots = ["dist/index.js", "dist/wire.js", "dist/release.js"];
  // Names that exist only in the testkit: its unattested connector and its
  // pinned key fixture.
  const localTestkitMarkers =
    /connectLocalUnattestedTvc|local-unattested-do-not-deploy|SPR_DECRYPTION_SERVICE_LOCAL_UNATTESTED_/;
  // `@turnkey/crypto`'s `verifyCoseSign1Sig` imports `cbor-js` via CJS default export and fails under native Node ESM.
  const brokenTurnkeyEsmMarkers = /\bverifyCoseSign1Sig\b/;
  const relativeModule = /\.\.?\/[A-Za-z0-9/_-]+\.js/g;
  const visited = new Set<string>();

  const inspect = (path: string): void => {
    const file = resolve(PACKAGE_ROOT, path);
    if (visited.has(file)) return;
    visited.add(file);
    const source = readFileSync(file, "utf8");
    if (localTestkitMarkers.test(source)) {
      throw new Error(`local testkit code is reachable from a production entry: ${path}`);
    }
    if (brokenTurnkeyEsmMarkers.test(source)) {
      throw new Error(`broken cbor-js verifier verifyCoseSign1Sig is reachable from a production entry: ${path}`);
    }
    for (const specifier of source.match(relativeModule) ?? []) {
      inspect(resolve(dirname(file), specifier));
    }
  };

  for (const root of roots) inspect(root);
}

export default defineConfig({
  entry: {
    index: "src/index.ts",
    wire: "src/wire.ts",
    release: "src/release.ts",
    testing: "tests/local-service.ts",
  },
  // ESM only: `@heliuslabs/spr`, which the client imports, ships no CommonJS.
  format: ["esm"],
  dts: true,
  clean: true,
  sourcemap: true,
  // Shared code is hoisted into chunks instead of being copied into each of the
  // entry points. Shared symbols are reachable from more than one entry,
  // so without this an app importing from two of them ships the client core and
  // the crypto stack twice.
  splitting: true,
  treeshake: true,
  external: ["@heliuslabs/spr", "@solana/kit"],
  onSuccess: async () => {
    verifyProductionBoundary();
  },
});
