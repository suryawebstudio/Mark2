import tseslint from "@typescript-eslint/eslint-plugin";
import tsparser from "@typescript-eslint/parser";

export default [
  {
    files: ["**/*.ts", "**/*.tsx"],
    languageOptions: {
      parser: tsparser,
      parserOptions: {
        ecmaVersion: 2022,
        sourceType: "module",
      },
    },
    plugins: {
      "@typescript-eslint": tseslint,
    },
    rules: {
      // Core correctness (syntactic, no type info needed)
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_" }],

      // NOTE: no-explicit-any is intentionally OFF during Phase 0 baseline.
      // The codebase uses `as any` extensively; Phase 3 replaces these with
      // real Zod/runtime validation. Re-enable once schemas are authoritative.
    },
  },
  {
    ignores: ["node_modules/", "dist/", "coverage/", "artifacts/", "*.config.js"],
  },
];
