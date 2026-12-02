import { defineConfig, globalIgnores } from "eslint/config";
import nextCoreWebVitals from "eslint-config-next/core-web-vitals";
import nextTypescript from "eslint-config-next/typescript";
import prettier from "eslint-config-prettier";

// Next 16 removed `next lint`. These are the same two shareable configs the
// previous `.eslintrc.json` extended, plus Prettier so stylistic rules stay off.
export default defineConfig([
  ...nextCoreWebVitals,
  ...nextTypescript,
  prettier,
  globalIgnores([".next/**", "out/**", "build/**", "next-env.d.ts", "coverage/**"]),
  {
    rules: {
      // eslint-plugin-react-hooks 7 (pulled in by eslint-config-next 16) turns the
      // React Compiler rules on as errors. The Next 14 gate did not run them.
      // Applying them means changing render behavior across the console, which
      // is outside this dependency update.
      "react-hooks/set-state-in-effect": "off",
      "react-hooks/purity": "off",
      "react-hooks/refs": "off",
      "react-hooks/immutability": "off",
      "react-hooks/preserve-manual-memoization": "off",
      "react-hooks/incompatible-library": "off",
    },
  },
]);
