import { defineConfig } from "vitest/config";

// Password hashing is slow by design: on a busy machine a test with several
// sign-ins can take longer than the default 5 seconds.
export default defineConfig({ test: { testTimeout: 20_000 } });
