// The container's health check. The image has no shell or wget, and the port
// may come from the config file, so this reads the settings the server reads.
import { loadEnv } from "@headless-auth/config";
import { healthUrl } from "./lib/health-url.js";

const response = await fetch(healthUrl(loadEnv()), { signal: AbortSignal.timeout(3000) });
process.exit(response.ok ? 0 : 1);
