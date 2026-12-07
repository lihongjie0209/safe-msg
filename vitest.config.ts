import { defineConfig } from "vitest/config";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
export default defineConfig({
  test: { testTimeout: 20000 },
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.toml" },
      miniflare: { bindings: { BOOTSTRAP_TOKEN: "test-bootstrap" } },
    }),
  ],
});
