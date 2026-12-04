import { defineConfig, globalIgnores } from "eslint/config";
import { FlatCompat } from "@eslint/eslintrc";

/*
 * `eslint-config-next` is version-locked to `next` (15.5.29 here) and ships
 * eslintrc-style (CommonJS `extends`) configs, not flat-config exports, so the
 * Next.js rule sets are bridged into flat config with `FlatCompat`.
 *
 * `baseDirectory` is the app root: `bun run lint` always runs from this
 * directory, which is also where `node_modules` (and therefore
 * `eslint-config-next`) resolves from.
 */
const compat = new FlatCompat({ baseDirectory: process.cwd() });

const eslintConfig = defineConfig([
  // Next.js + React + React Hooks + core-web-vitals + TypeScript rule sets.
  ...compat.extends("next/core-web-vitals", "next/typescript"),

  /*
   * DriftGuard is 100% TypeScript: ESLint only enumerates `.js`/`.mjs`/`.cjs`
   * files by default, so TS sources are matched explicitly. This also covers
   * `next.config.ts` and any future TS file added under `apps/web`.
   */
  {
    files: ["**/*.ts", "**/*.tsx"],
  },

  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Never lint dependencies.
    "node_modules/**",
  ]),
]);

export default eslintConfig;