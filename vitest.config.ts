import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const fromRoot = (relativePath: string) => fileURLToPath(new URL(relativePath, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@agent-mapae/core": fromRoot("./packages/core/src/index.ts"),
      "@agent-mapae/providers-mock": fromRoot("./packages/providers-mock/src/index.ts"),
      "@agent-mapae/provider-email": fromRoot("./packages/provider-email/src/index.ts"),
      "@agent-mapae/provider-verification": fromRoot(
        "./packages/provider-verification/src/index.ts",
      ),
      "@agent-mapae/provider-phone": fromRoot("./packages/provider-phone/src/index.ts"),
      "@agent-mapae/provider-wallet": fromRoot("./packages/provider-wallet/src/index.ts"),
      "@agent-mapae/provider-auth": fromRoot("./packages/provider-auth/src/index.ts"),
      "@agent-mapae/agent-socket": fromRoot("./packages/agent-socket/src/index.ts"),
      "@agent-mapae/mcp": fromRoot("./packages/mcp/src/index.ts"),
      "@agent-mapae/cli": fromRoot("./packages/cli/src/demo.ts"),
    },
  },
  test: {
    environment: "node",
    include: ["packages/*/src/**/*.test.ts", "src/**/*.test.ts"],
    coverage: {
      provider: "v8",
      reporter: ["text", "html", "json-summary"],
      include: ["packages/*/src/**/*.ts"],
      exclude: ["packages/*/src/**/*.test.ts", "packages/*/src/bin.ts"],
    },
  },
});
