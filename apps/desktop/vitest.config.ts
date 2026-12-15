import { defineConfig } from "vitest/config";

export default defineConfig({
  cacheDir: ".local/vitest",
  test: {
    include: ["src/**/*.test.ts", "tests/**/*.test.mjs"],
    environment: "node",
  },
});
