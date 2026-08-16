import js from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

export default [
  {
    ignores: [
      "node_modules/**",
      "worker-configuration.d.ts",
      "eslint.config.js",
      ".wrangler/**",
      "dist/**",
      "coverage/**",
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.strictTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      "@typescript-eslint/restrict-template-expressions": [
        "error",
        { allowNumber: true, allowBoolean: true },
      ],
      // The router's context type carries `any` in the framework's own generic
      // positions, so this rule fires on every handler that hands its context to
      // a helper. It reports the framework's typing, not anything unchecked
      // here; `strict` and `noUncheckedIndexedAccess` still do the real work.
      "@typescript-eslint/no-unsafe-argument": "off",
      "@typescript-eslint/no-unnecessary-condition": "off",
      // Every promise is awaited, returned, or handed to `waitUntil()`. This
      // rule is what keeps it that way.
      "@typescript-eslint/no-floating-promises": "error",
      "@typescript-eslint/no-misused-promises": "error",
      "no-console": ["error", { allow: ["log", "error"] }],
    },
  },
  {
    // Operator tooling: plain Node, outside the Worker's tsconfig project.
    files: ["scripts/**/*.mjs"],
    ...tseslint.configs.disableTypeChecked,
    languageOptions: {
      // Merged rather than replaced: `disableTypeChecked` turns off the project
      // service here, and overwriting `languageOptions` wholesale would turn it
      // back on for a file the tsconfig deliberately does not include.
      ...tseslint.configs.disableTypeChecked.languageOptions,
      globals: globals.node,
    },
  },
  {
    files: ["test/**/*.ts", "*.config.ts"],
    rules: {
      "@typescript-eslint/no-non-null-assertion": "off",
      "@typescript-eslint/no-unsafe-assignment": "off",
      "@typescript-eslint/no-unsafe-member-access": "off",
    },
  },
];
